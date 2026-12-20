//! # XDP Wire Shield LPM Trie Engine & Ethernet Frame Evaluator

use super::types::{
    BpfXdpBanValue, XdpAction, XdpBanReason, XdpMapStore, XdpShieldConfig, XdpTelemetryMetrics,
    XdpVerdict,
};
use crate::autonomous_quarantine::AutonomousQuarantine;
use crate::threat_harvester::{SubnetKey, ThreatHarvesterEngine};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use parking_lot::RwLock;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct XdpWireShield {
    pub(crate) config: XdpShieldConfig,
    pub(crate) store: Arc<RwLock<XdpMapStore>>,
    pub(crate) evaluated_packets: Arc<AtomicU64>,
    pub(crate) dropped_packets: Arc<AtomicU64>,
    pub(crate) dropped_bytes: Arc<AtomicU64>,
    pub(crate) aborted_packets: Arc<AtomicU64>,
}

impl Default for XdpWireShield {
    fn default() -> Self {
        Self::new(XdpShieldConfig::default())
    }
}

impl XdpWireShield {
    pub fn new(config: XdpShieldConfig) -> Self {
        Self {
            config,
            store: Arc::new(RwLock::new(XdpMapStore::default())),
            evaluated_packets: Arc::new(AtomicU64::new(0)),
            dropped_packets: Arc::new(AtomicU64::new(0)),
            dropped_bytes: Arc::new(AtomicU64::new(0)),
            aborted_packets: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn config(&self) -> &XdpShieldConfig {
        &self.config
    }

    pub fn upsert_ban(&self, net: IpNet, expires_at_ms: u64, reason: XdpBanReason) -> bool {
        if !self.config.enabled {
            return false;
        }
        let safe_net = match net {
            IpNet::V4(v4) => {
                let addr = v4.addr();
                if self.config.protect_loopback && addr.is_loopback() {
                    return false;
                }
                let is_cgnat = addr.octets()[0] == 100 && (addr.octets()[1] & 0xC0) == 64;
                if addr.is_private() || addr.is_link_local() || is_cgnat {
                    IpNet::V4(Ipv4Net::new(addr, 32).unwrap())
                } else {
                    IpNet::V4(v4.trunc())
                }
            }
            IpNet::V6(v6) => {
                let addr = v6.addr();
                if self.config.protect_loopback && addr.is_loopback() {
                    return false;
                }
                let is_ula = (addr.segments()[0] & 0xFE00) == 0xFC00;
                let is_ll = (addr.segments()[0] & 0xFFC0) == 0xFE80;
                if is_ula || is_ll {
                    IpNet::V6(Ipv6Net::new(addr, 128).unwrap())
                } else {
                    IpNet::V6(v6.trunc())
                }
            }
        };

        let mut store = self.store.write();
        match safe_net {
            IpNet::V4(v4) => {
                if store.v4_map.len() >= self.config.max_v4_entries
                    && !store.v4_map.contains_key(&v4)
                {
                    return false;
                }
                store
                    .v4_map
                    .entry(v4)
                    .and_modify(|e| {
                        if expires_at_ms > e.expires_at_ms {
                            e.expires_at_ms = expires_at_ms;
                        }
                        e.reason_code = reason as u32;
                    })
                    .or_insert_with(|| BpfXdpBanValue::new(expires_at_ms, reason));
                store.v4_prefix_mask |= 1u64 << v4.prefix_len();
            }
            IpNet::V6(v6) => {
                if store.v6_map.len() >= self.config.max_v6_entries
                    && !store.v6_map.contains_key(&v6)
                {
                    return false;
                }
                store
                    .v6_map
                    .entry(v6)
                    .and_modify(|e| {
                        if expires_at_ms > e.expires_at_ms {
                            e.expires_at_ms = expires_at_ms;
                        }
                        e.reason_code = reason as u32;
                    })
                    .or_insert_with(|| BpfXdpBanValue::new(expires_at_ms, reason));
                let p = v6.prefix_len();
                if p == 128 {
                    store.v6_has_128 = true;
                } else {
                    store.v6_prefix_mask |= 1u128 << p;
                }
            }
        }
        true
    }

    pub fn remove_ban(&self, net: &IpNet) -> bool {
        let mut store = self.store.write();
        let removed = match net {
            IpNet::V4(v4) => store.v4_map.remove(&v4.trunc()).is_some(),
            IpNet::V6(v6) => store.v6_map.remove(&v6.trunc()).is_some(),
        };
        if removed {
            store.recompute_masks();
        }
        removed
    }

    pub fn sync_from_quarantine(&self, quarantine: &AutonomousQuarantine, now_ms: u64) -> usize {
        quarantine
            .active_bans(now_ms)
            .into_iter()
            .filter(|(net, exp)| self.upsert_ban(*net, *exp, XdpBanReason::AutonomousQuarantine))
            .count()
    }

    pub fn sync_from_harvester(
        &self,
        harvester: &ThreatHarvesterEngine,
        ban_duration_ms: u64,
        now_ms: u64,
    ) -> usize {
        let expires_at_ms = now_ms.saturating_add(ban_duration_ms);
        let mut synced = 0;
        for rec in harvester.promoted_records() {
            for subnet_key in rec.participating_subnets {
                let net_opt = match subnet_key {
                    SubnetKey::V4(oct) => {
                        Ipv4Net::new(Ipv4Addr::new(oct[0], oct[1], oct[2], 0), 24)
                            .ok()
                            .map(IpNet::V4)
                    }
                    SubnetKey::V6(seg) => {
                        Ipv6Net::new(Ipv6Addr::new(seg[0], seg[1], seg[2], 0, 0, 0, 0, 0), 48)
                            .ok()
                            .map(IpNet::V6)
                    }
                };
                if let Some(net) = net_opt {
                    if self.upsert_ban(net, expires_at_ms, XdpBanReason::ThreatHarvesterZeroDay) {
                        synced += 1;
                    }
                }
            }
        }
        synced
    }

    pub(crate) fn pass_verdict(src_ip: Option<IpAddr>) -> XdpVerdict {
        XdpVerdict {
            action: XdpAction::Pass,
            src_ip,
            matched_cidr: None,
            reason: None,
        }
    }

    pub(crate) fn abort_verdict(&self) -> XdpVerdict {
        self.evaluated_packets.fetch_add(1, Ordering::Relaxed);
        self.aborted_packets.fetch_add(1, Ordering::Relaxed);
        XdpVerdict {
            action: XdpAction::Aborted,
            src_ip: None,
            matched_cidr: None,
            reason: None,
        }
    }

    pub fn evaluate_ip(&self, src_ip: IpAddr, packet_len: usize, now_ms: u64) -> XdpVerdict {
        self.evaluated_packets.fetch_add(1, Ordering::Relaxed);
        if !self.config.enabled {
            return Self::pass_verdict(Some(src_ip));
        }
        let mut store = self.store.write();
        match src_ip {
            IpAddr::V4(v4) => {
                let mask = store.v4_prefix_mask;
                if mask == 0 {
                    return Self::pass_verdict(Some(src_ip));
                }
                for prefix in (0..=32u8).rev() {
                    if (mask & (1u64 << prefix)) == 0 {
                        continue;
                    }
                    if let Ok(cand) = Ipv4Net::new(v4, prefix) {
                        let trunc = cand.trunc();
                        if let Some(val) = store.v4_map.get_mut(&trunc) {
                            if val.expires_at_ms > now_ms {
                                val.dropped_packets = val.dropped_packets.saturating_add(1);
                                val.dropped_bytes =
                                    val.dropped_bytes.saturating_add(packet_len as u64);
                                self.dropped_packets.fetch_add(1, Ordering::Relaxed);
                                self.dropped_bytes
                                    .fetch_add(packet_len as u64, Ordering::Relaxed);
                                return XdpVerdict {
                                    action: XdpAction::Drop,
                                    src_ip: Some(src_ip),
                                    matched_cidr: Some(IpNet::V4(trunc)),
                                    reason: Some(XdpBanReason::from_u32(val.reason_code)),
                                };
                            }
                        }
                    }
                }
            }
            IpAddr::V6(v6) => {
                if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                    drop(store);
                    return self.evaluate_ip(IpAddr::V4(mapped_v4), packet_len, now_ms);
                }
                let mask = store.v6_prefix_mask;
                let has_128 = store.v6_has_128;
                if mask == 0 && !has_128 {
                    return Self::pass_verdict(Some(src_ip));
                }
                for prefix in (0..=128u8).rev() {
                    let has = if prefix == 128 {
                        has_128
                    } else {
                        (mask & (1u128 << prefix)) != 0
                    };
                    if !has {
                        continue;
                    }
                    if let Ok(cand) = Ipv6Net::new(v6, prefix) {
                        let trunc = cand.trunc();
                        if let Some(val) = store.v6_map.get_mut(&trunc) {
                            if val.expires_at_ms > now_ms {
                                val.dropped_packets = val.dropped_packets.saturating_add(1);
                                val.dropped_bytes =
                                    val.dropped_bytes.saturating_add(packet_len as u64);
                                self.dropped_packets.fetch_add(1, Ordering::Relaxed);
                                self.dropped_bytes
                                    .fetch_add(packet_len as u64, Ordering::Relaxed);
                                return XdpVerdict {
                                    action: XdpAction::Drop,
                                    src_ip: Some(src_ip),
                                    matched_cidr: Some(IpNet::V6(trunc)),
                                    reason: Some(XdpBanReason::from_u32(val.reason_code)),
                                };
                            }
                        }
                    }
                }
            }
        }
        Self::pass_verdict(Some(src_ip))
    }

    pub fn purge_expired(&self, now_ms: u64) -> usize {
        let mut store = self.store.write();
        let before = store.v4_map.len() + store.v6_map.len();
        store.v4_map.retain(|_, v| v.expires_at_ms > now_ms);
        store.v6_map.retain(|_, v| v.expires_at_ms > now_ms);
        store.recompute_masks();
        before.saturating_sub(store.v4_map.len() + store.v6_map.len())
    }

    pub fn metrics(&self) -> XdpTelemetryMetrics {
        let store = self.store.read();
        XdpTelemetryMetrics {
            total_evaluated_packets: self.evaluated_packets.load(Ordering::Relaxed),
            total_dropped_packets: self.dropped_packets.load(Ordering::Relaxed),
            total_dropped_bytes: self.dropped_bytes.load(Ordering::Relaxed),
            total_aborted_packets: self.aborted_packets.load(Ordering::Relaxed),
            active_v4_prefixes: store.v4_map.len(),
            active_v6_prefixes: store.v6_map.len(),
        }
    }
}
