//! # Autonomous CIDR Quarantine Engine
//!
//! Automatically expands repeat offender IPs into their surrounding `/24` (IPv4)
//! or `/48` (IPv6) subnet boundaries, imposing an autonomous quarantine with configurable TTL.

use ipnet::IpNet;
use parking_lot::RwLock;
use std::collections::HashMap;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;

/// Configuration for autonomous quarantine
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuarantineConfig {
    /// Number of severe infractions required to trigger autonomous CIDR quarantine
    pub infraction_threshold: u32,
    /// Duration of quarantine in milliseconds (e.g. 24 hours)
    pub quarantine_duration_ms: u64,
    /// Maximum number of active quarantined subnets to track
    pub max_tracked_subnets: usize,
}

impl Default for QuarantineConfig {
    fn default() -> Self {
        Self {
            infraction_threshold: 3,
            quarantine_duration_ms: 24 * 60 * 60 * 1000, // 24 hours
            max_tracked_subnets: 5000,
        }
    }
}

/// Autonomous Quarantine Manager
#[derive(Debug, Clone)]
pub struct AutonomousQuarantine {
    config: QuarantineConfig,
    active_bans: Arc<RwLock<HashMap<IpNet, u64>>>,
    ip_infractions: Arc<RwLock<HashMap<String, (u32, u64)>>>,
}

impl AutonomousQuarantine {
    pub fn new(config: QuarantineConfig) -> Self {
        Self {
            config,
            active_bans: Arc::new(RwLock::new(HashMap::new())),
            ip_infractions: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Derive the /24 (IPv4) or /48 (IPv6) subnet string for a given IP.
    /// Private RFC 1918, Loopback, Link-Local, and CGNAT (100.64.0.0/10) ranges
    /// are strictly contained at single-host /32 (IPv4) or /128 (IPv6) granularity
    /// to eliminate collateral damage on shared local networks.
    pub fn derive_quarantine_cidr(ip_str: &str) -> Option<String> {
        let addr = IpAddr::from_str(ip_str).ok()?;
        match addr {
            IpAddr::V4(v4) => {
                let is_cgnat = v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64;
                if v4.is_loopback() || v4.is_private() || v4.is_link_local() || is_cgnat {
                    Some(format!("{}/32", v4))
                } else {
                    let net = ipnet::Ipv4Net::new(v4, 24).ok()?.trunc();
                    Some(format!("{}/24", net.network()))
                }
            }
            IpAddr::V6(v6) => {
                let is_unique_local = (v6.segments()[0] & 0xFE00) == 0xFC00;
                let is_unicast_link_local = (v6.segments()[0] & 0xFFC0) == 0xFE80;
                if v6.is_loopback() || is_unique_local || is_unicast_link_local {
                    Some(format!("{}/128", v6))
                } else {
                    let net = ipnet::Ipv6Net::new(v6, 48).ok()?.trunc();
                    Some(format!("{}/48", net.network()))
                }
            }
        }
    }

    /// Record an infraction from an IP. If threshold is met, auto-quarantine its subnet.
    /// Returns true if autonomous quarantine was activated.
    pub fn record_and_check(&self, ip: &str, now_ms: u64) -> bool {
        let mut infractions = self.ip_infractions.write();
        if !infractions.contains_key(ip) && infractions.len() >= self.config.max_tracked_subnets {
            let cutoff = now_ms.saturating_sub(self.config.quarantine_duration_ms);
            infractions.retain(|_, (_, last_ts)| *last_ts > cutoff);
            if infractions.len() >= self.config.max_tracked_subnets {
                if let Some(oldest_key) = infractions
                    .iter()
                    .min_by_key(|(_, (_, ts))| *ts)
                    .map(|(k, _)| k.clone())
                {
                    infractions.remove(&oldest_key);
                }
            }
        }
        let entry = infractions.entry(ip.to_string()).or_insert((0, now_ms));
        entry.0 += 1;
        entry.1 = now_ms;

        if entry.0 >= self.config.infraction_threshold {
            if let Some(cidr_str) = Self::derive_quarantine_cidr(ip) {
                if let Ok(net) = IpNet::from_str(&cidr_str) {
                    let mut bans = self.active_bans.write();
                    if !bans.contains_key(&net) && bans.len() >= self.config.max_tracked_subnets {
                        bans.retain(|_, exp| *exp > now_ms);
                        if bans.len() >= self.config.max_tracked_subnets {
                            if let Some(oldest_net) = bans
                                .iter()
                                .min_by_key(|(_, exp)| *exp)
                                .map(|(k, _)| *k)
                            {
                                bans.remove(&oldest_net);
                            }
                        }
                    }
                    bans.insert(net, now_ms + self.config.quarantine_duration_ms);
                    return true;
                }
            }
        }

        false
    }

    /// Check if an IP falls within any currently active quarantined CIDR block
    pub fn is_quarantined(&self, ip: &str, now_ms: u64) -> bool {
        let addr = match IpAddr::from_str(ip) {
            Ok(a) => a,
            Err(_) => return false,
        };

        let bans = self.active_bans.read();
        for (net, expires_at) in bans.iter() {
            if *expires_at > now_ms && net.contains(&addr) {
                return true;
            }
        }

        false
    }

    /// Remove expired bans and stale infractions to keep memory lean.
    /// Returns the number of expired subnet bans pruned.
    pub fn purge_expired(&self, now_ms: u64) -> usize {
        let mut bans = self.active_bans.write();
        let before_bans = bans.len();
        bans.retain(|_, expires_at| *expires_at > now_ms);
        let pruned_bans = before_bans.saturating_sub(bans.len());

        let mut infractions = self.ip_infractions.write();
        let cutoff = now_ms.saturating_sub(self.config.quarantine_duration_ms);
        infractions.retain(|_, (_, last_ts)| *last_ts > cutoff);

        pruned_bans
    }

    /// Current count of active quarantined CIDR blocks
    pub fn active_bans_count(&self) -> usize {
        self.active_bans.read().len()
    }

    /// Manually insert a quarantine ban (e.g. during startup rehydration from persistent store)
    pub fn add_ban(&self, net: IpNet, expires_at: u64) {
        let mut bans = self.active_bans.write();
        bans.insert(net, expires_at);
    }

    /// Unquarantine a specific IP or CIDR subnet.
    /// If an IP is provided, removes any quarantined subnet containing that IP.
    /// Also clears any pending infraction counter.
    /// Returns true if at least one active ban was removed.
    pub fn unban(&self, ip_or_cidr: &str) -> bool {
        let mut removed = false;

        // 1. Try exact CIDR match first
        if let Ok(target_net) = IpNet::from_str(ip_or_cidr) {
            let mut bans = self.active_bans.write();
            if bans.remove(&target_net).is_some() {
                removed = true;
            }
        }

        // 2. If not already removed, check if input is an IP and matches any containing subnet
        if !removed {
            if let Ok(target_addr) = IpAddr::from_str(ip_or_cidr) {
                let mut bans = self.active_bans.write();
                let keys_to_remove: Vec<IpNet> = bans
                    .keys()
                    .filter(|net| net.contains(&target_addr))
                    .cloned()
                    .collect();

                for key in keys_to_remove {
                    bans.remove(&key);
                    removed = true;
                }
            }
        }

        // 3. Also check if derived CIDR matches
        if !removed {
            if let Some(derived_cidr) = Self::derive_quarantine_cidr(ip_or_cidr) {
                if let Ok(derived_net) = IpNet::from_str(&derived_cidr) {
                    let mut bans = self.active_bans.write();
                    if bans.remove(&derived_net).is_some() {
                        removed = true;
                    }
                }
            }
        }

        // 4. Clear infractions for this IP or matching subnet
        let mut infractions = self.ip_infractions.write();
        if let Ok(target_net) = IpNet::from_str(ip_or_cidr) {
            infractions.retain(|ip_str, _| {
                if let Ok(addr) = IpAddr::from_str(ip_str) {
                    !target_net.contains(&addr)
                } else {
                    true
                }
            });
        } else if let Ok(target_addr) = IpAddr::from_str(ip_or_cidr) {
            infractions.remove(&target_addr.to_string());
        }

        removed
    }

    /// Unquarantine all currently active subnets and wipe infraction counters.
    /// Returns the total number of subnets unbanned.
    pub fn unban_all(&self) -> usize {
        let mut bans = self.active_bans.write();
        let count = bans.len();
        bans.clear();

        let mut infractions = self.ip_infractions.write();
        infractions.clear();

        count
    }

    /// Retrieve a snapshot of all currently active (unexpired) quarantined subnets and their expiry timestamps (ms)
    pub fn active_bans(&self, now_ms: u64) -> Vec<(IpNet, u64)> {
        let bans = self.active_bans.read();
        bans.iter()
            .filter(|(_, expires_at)| **expires_at > now_ms)
            .map(|(net, expires_at)| (*net, *expires_at))
            .collect()
    }
}


#[cfg(test)]
mod tests;
