//! # XDP Wire Shield Types, LPM Keys & Telemetry Counters

use hmac::{Hmac, Mac};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use subtle::ConstantTimeEq;

pub(crate) const SNAPSHOT_MAGIC: &[u8; 8] = b"PHLXBPF1";
pub(crate) const MAX_SNAPSHOT_ENTRIES: usize = 100_000;

/// Compute RFC 2104 HMAC-SHA256 tag over `payload` using `secret`
pub fn sign_hmac_sha256(secret: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret)
        .expect("HMAC-SHA256 accepts keys of any byte length");
    mac.update(payload);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

/// Constant-time verification of RFC 2104 HMAC-SHA256 tag
pub fn verify_hmac_sha256(secret: &[u8], payload: &[u8], expected_tag: &[u8]) -> bool {
    if expected_tag.len() != 32 {
        return false;
    }
    let actual = sign_hmac_sha256(secret, payload);
    bool::from(actual.as_slice().ct_eq(expected_tag))
}

/// Standard Linux kernel XDP action return codes (`enum xdp_action` in `<linux/bpf.h>`)
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum XdpAction {
    Aborted = 0,
    Drop = 1,
    Pass = 2,
    Tx = 3,
    Redirect = 4,
}

/// Cryptographic / forensic reason code stored inside the eBPF map value
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum XdpBanReason {
    AutonomousQuarantine = 1,
    ThreatHarvesterZeroDay = 2,
    MirageCanaryTriggered = 3,
    TlsFingerprintSpoof = 4,
    OperatorManualBan = 5,
    FleetMeshSync = 6,
}

impl XdpBanReason {
    pub fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::AutonomousQuarantine,
            2 => Self::ThreatHarvesterZeroDay,
            3 => Self::MirageCanaryTriggered,
            4 => Self::TlsFingerprintSpoof,
            5 => Self::OperatorManualBan,
            6 => Self::FleetMeshSync,
            _ => Self::AutonomousQuarantine,
        }
    }
}

/// Linux kernel `struct bpf_lpm_trie_key` for IPv4 (`8` bytes total)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BpfLpmKeyV4 {
    pub prefixlen: u32,
    pub data: [u8; 4],
}

impl BpfLpmKeyV4 {
    pub fn from_ipv4_net(net: Ipv4Net) -> Self {
        let trunc = net.trunc();
        Self {
            prefixlen: trunc.prefix_len() as u32,
            data: trunc.network().octets(),
        }
    }

    pub fn to_ipv4_net(self) -> Option<Ipv4Net> {
        if self.prefixlen > 32 {
            return None;
        }
        Ipv4Net::new(Ipv4Addr::from(self.data), self.prefixlen as u8)
            .ok()
            .map(|n| n.trunc())
    }

    pub fn to_le_bytes(self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0..4].copy_from_slice(&self.prefixlen.to_le_bytes());
        out[4..8].copy_from_slice(&self.data);
        out
    }

    pub fn from_le_bytes(buf: &[u8; 8]) -> Option<Self> {
        let prefixlen = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if prefixlen > 32 {
            return None;
        }
        let mut data = [0u8; 4];
        data.copy_from_slice(&buf[4..8]);
        Some(Self { prefixlen, data })
    }
}

/// Linux kernel `struct bpf_lpm_trie_key` for IPv6 (`20` bytes total)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BpfLpmKeyV6 {
    pub prefixlen: u32,
    pub data: [u8; 16],
}

impl BpfLpmKeyV6 {
    pub fn from_ipv6_net(net: Ipv6Net) -> Self {
        let trunc = net.trunc();
        Self {
            prefixlen: trunc.prefix_len() as u32,
            data: trunc.network().octets(),
        }
    }

    pub fn to_ipv6_net(self) -> Option<Ipv6Net> {
        if self.prefixlen > 128 {
            return None;
        }
        Ipv6Net::new(Ipv6Addr::from(self.data), self.prefixlen as u8)
            .ok()
            .map(|n| n.trunc())
    }

    pub fn to_le_bytes(self) -> [u8; 20] {
        let mut out = [0u8; 20];
        out[0..4].copy_from_slice(&self.prefixlen.to_le_bytes());
        out[4..20].copy_from_slice(&self.data);
        out
    }

    pub fn from_le_bytes(buf: &[u8; 20]) -> Option<Self> {
        let prefixlen = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if prefixlen > 128 {
            return None;
        }
        let mut data = [0u8; 16];
        data.copy_from_slice(&buf[4..20]);
        Some(Self { prefixlen, data })
    }
}

/// Fixed 32-byte eBPF map value tracking expiration and per-subnet drop counters
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BpfXdpBanValue {
    pub expires_at_ms: u64,
    pub dropped_packets: u64,
    pub dropped_bytes: u64,
    pub reason_code: u32,
    pub flags: u32,
}

impl BpfXdpBanValue {
    pub fn new(expires_at_ms: u64, reason: XdpBanReason) -> Self {
        Self {
            expires_at_ms,
            dropped_packets: 0,
            dropped_bytes: 0,
            reason_code: reason as u32,
            flags: 1,
        }
    }

    pub fn to_le_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.expires_at_ms.to_le_bytes());
        out[8..16].copy_from_slice(&self.dropped_packets.to_le_bytes());
        out[16..24].copy_from_slice(&self.dropped_bytes.to_le_bytes());
        out[24..28].copy_from_slice(&self.reason_code.to_le_bytes());
        out[28..32].copy_from_slice(&self.flags.to_le_bytes());
        out
    }

    pub fn from_le_bytes(buf: &[u8; 32]) -> Self {
        Self {
            expires_at_ms: u64::from_le_bytes(buf[0..8].try_into().unwrap()),
            dropped_packets: u64::from_le_bytes(buf[8..16].try_into().unwrap()),
            dropped_bytes: u64::from_le_bytes(buf[16..24].try_into().unwrap()),
            reason_code: u32::from_le_bytes(buf[24..28].try_into().unwrap()),
            flags: u32::from_le_bytes(buf[28..32].try_into().unwrap()),
        }
    }
}

/// Detailed XDP evaluation verdict returned on packet or IP inspection
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XdpVerdict {
    pub action: XdpAction,
    pub src_ip: Option<IpAddr>,
    pub matched_cidr: Option<IpNet>,
    pub reason: Option<XdpBanReason>,
}

/// Configuration for the XDP Wire Shield
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XdpShieldConfig {
    pub enabled: bool,
    pub max_v4_entries: usize,
    pub max_v6_entries: usize,
    pub protect_loopback: bool,
}

impl Default for XdpShieldConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_v4_entries: 65_536,
            max_v6_entries: 65_536,
            protect_loopback: true,
        }
    }
}

/// Snapshot of XDP Wire Shield hardware/kernel counters
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct XdpTelemetryMetrics {
    pub total_evaluated_packets: u64,
    pub total_dropped_packets: u64,
    pub total_dropped_bytes: u64,
    pub total_aborted_packets: u64,
    pub active_v4_prefixes: usize,
    pub active_v6_prefixes: usize,
}

#[derive(Debug, Default)]
pub(crate) struct XdpMapStore {
    pub(crate) v4_map: HashMap<Ipv4Net, BpfXdpBanValue>,
    pub(crate) v6_map: HashMap<Ipv6Net, BpfXdpBanValue>,
    pub(crate) v4_prefix_mask: u64,
    pub(crate) v6_prefix_mask: u128,
    pub(crate) v6_has_128: bool,
}

impl XdpMapStore {
    pub(crate) fn recompute_masks(&mut self) {
        self.v4_prefix_mask = 0;
        for net in self.v4_map.keys() {
            self.v4_prefix_mask |= 1u64 << net.prefix_len();
        }
        self.v6_prefix_mask = 0;
        self.v6_has_128 = false;
        for net in self.v6_map.keys() {
            let p = net.prefix_len();
            if p == 128 {
                self.v6_has_128 = true;
            } else {
                self.v6_prefix_mask |= 1u128 << p;
            }
        }
    }
}
