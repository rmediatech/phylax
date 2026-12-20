use super::subnet::SubnetKey;
use crate::DecoyCategory;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatHarvesterConfig {
    pub enabled: bool,
    pub promotion_subnet_threshold: usize,
    pub window_duration_ms: u64,
    pub max_tracked_candidates: usize,
    pub max_paths_per_subnet: usize,
}

impl Default for ThreatHarvesterConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            promotion_subnet_threshold: 3,
            window_duration_ms: 3_600_000, // 1 hour
            max_tracked_candidates: 10_000,
            max_paths_per_subnet: 25,
        }
    }
}

/// In-memory forensic record for an anomalous candidate path under observation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidatePathRecord {
    pub path: String,
    pub category: DecoyCategory,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    pub hit_count: u64,
    pub participating_subnets: HashSet<SubnetKey>,
    pub promoted: bool,
}

/// Verdict returned when an anomalous path reaches threshold and is elevated to active decoy traps
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromotionVerdict {
    pub path: String,
    pub category: DecoyCategory,
    pub distinct_subnets: usize,
    pub total_hits: u64,
    pub first_seen_ms: u64,
    pub promoted_at_ms: u64,
}
