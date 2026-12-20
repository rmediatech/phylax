//! # Layer 16: Synthetic Mirage Active Deception & Scanner Poisoning Engine (`mirage.rs`)
//!
//! Single Job: Instead of returning an alerting `403 Forbidden` or dry `404 Not Found` when
//! automated scanners (`fscan`, `cscan`, `nuclei`, `sqlmap`, `dirsearch`, `gobuster`) probe
//! decoy honeyroutes (`/.env`, `/.git/config`, `/wp-login.php`, `/actuator/env`, `/dump.sql`,
//! `/id_rsa`, `/terraform.tfstate`), generate deterministic, cryptographically keyed
//! **Synthetic Mirage Poison Payloads** with realistic decoy headers and attacker-bound
//! HMAC canary tokens.
//!
//! ## Operational Value
//! 1. **Scanner Database Poisoning**: Automated recon pipelines ingest fake `.env` keys,
//!    fake SQL schemas, and fake Terraform states into their C2 loot databases, polluting
//!    attacker triage queues with high-confidence false positives.
//! 2. **Cryptographic Attacker Attribution**: Every generated canary token (`AKIA...`,
//!    `sk_live_...`, `ghp_...`) is deterministically derived from `HMAC-SHA256(secret, client_ip + category)`
//!    so if an attacker replays a harvested credential anywhere on the mesh, their original
//!    reconnaissance IP is mathematically unmasked.
//! 3. **Progressive Tarpit Pacing**: Calculates recommended drip delay (`recommended_drip_delay_ms`)
//!    proportional to offender infraction count to waste scanner socket concurrency.

use crate::decoy_uri::DecoyCategory;
use crate::sanitize::scrub_ansi_and_control;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Configuration for the Synthetic Mirage Deception Engine
mod templates;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MirageConfig {
    /// Whether active mirage payload poisoning is enabled
    pub enabled: bool,
    /// Decoy organization domain embedded into synthetic artifacts
    pub decoy_domain: String,
    /// Base delay (ms) recommended before or during response delivery
    pub base_drip_delay_ms: u64,
    /// Maximum delay ceiling (ms) for repeat offenders
    pub max_drip_delay_ms: u64,
}

impl Default for MirageConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            decoy_domain: "internal-vault.corp.local".to_string(),
            base_drip_delay_ms: 150,
            max_drip_delay_ms: 5_000,
        }
    }
}

/// A fully synthesized deceptive HTTP response payload ready for wire emission
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MiragePayload {
    /// HTTP status code to return (typically 200 OK to fool scanner heuristics)
    pub status_code: u16,
    /// MIME Content-Type matching the probed artifact
    pub content_type: &'static str,
    /// Realistic decoy server header (e.g., `Apache/2.4.58 (Ubuntu)`, `nginx/1.24.0`)
    pub decoy_server_header: &'static str,
    /// Additional deceptive HTTP headers `(Header-Name, Header-Value)`
    pub extra_headers: Vec<(String, String)>,
    /// Deterministic canary fingerprint ID embedded in the payload for forensic attribution
    pub canary_fingerprint: String,
    /// Recommended tarpit drip delay in milliseconds based on infraction count
    pub recommended_drip_delay_ms: u64,
    /// Synthesized response body
    pub body: String,
}

/// Active Deception & Synthetic Mirage Generator
#[derive(Debug, Clone)]
pub struct MirageEngine {
    secret_key: Vec<u8>,
    config: MirageConfig,
}

impl Default for MirageEngine {
    fn default() -> Self {
        Self::new(
            b"phylax-sovereign-mirage-default-seed-2026",
            MirageConfig::default(),
        )
    }
}

impl MirageEngine {
    /// Creates a new `MirageEngine` keyed with a cryptographic master secret.
    pub fn new(secret_key: &[u8], config: MirageConfig) -> Self {
        let key = if secret_key.is_empty() {
            b"phylax-sovereign-mirage-fallback-key".to_vec()
        } else {
            secret_key.to_vec()
        };
        Self {
            secret_key: key,
            config,
        }
    }

    /// Returns a reference to the current `MirageConfig`.
    pub fn config(&self) -> &MirageConfig {
        &self.config
    }

    /// Deterministically derives a hex canary token from `(client_ip, label)`.
    pub fn derive_canary_hex(&self, client_ip: &str, label: &str, len: usize) -> String {
        let clean_ip = scrub_ansi_and_control(client_ip);
        let clean_label = scrub_ansi_and_control(label);
        let mut mac =
            HmacSha256::new_from_slice(&self.secret_key).expect("HMAC accepts any key size");
        mac.update(clean_ip.as_bytes());
        mac.update(b"|");
        mac.update(clean_label.as_bytes());
        let bytes = mac.finalize().into_bytes();
        let mut full_hex = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut full_hex, "{:02x}", b);
        }
        let bounded = len.clamp(4, 64);
        full_hex[..bounded.min(full_hex.len())].to_string()
    }

    /// Computes progressive tarpit delay (quadratic backoff capped at `max_drip_delay_ms`).
    pub fn compute_drip_delay_ms(&self, infraction_count: u32) -> u64 {
        let factor = (infraction_count.max(1) as u64).saturating_pow(2);
        self.config
            .base_drip_delay_ms
            .saturating_mul(factor)
            .min(self.config.max_drip_delay_ms)
    }

    /// Synthesizes a realistic decoy payload tailored to the probed `DecoyCategory` and URI.
    pub fn synthesize(
        &self,
        category: DecoyCategory,
        probed_path: &str,
        client_ip: &str,
        infraction_count: u32,
    ) -> MiragePayload {
        let safe_path = scrub_ansi_and_control(probed_path);
        let canary_id = self.derive_canary_hex(client_ip, &safe_path, 16);
        let delay_ms = self.compute_drip_delay_ms(infraction_count);

        match category {
            DecoyCategory::EnvironmentSecret => {
                self.build_env_mirage(client_ip, &canary_id, delay_ms)
            }
            DecoyCategory::VersionControl => {
                self.build_vcs_mirage(&safe_path, client_ip, &canary_id, delay_ms)
            }
            DecoyCategory::CloudInfrastructure => {
                self.build_cloud_mirage(&safe_path, client_ip, &canary_id, delay_ms)
            }
            DecoyCategory::AdminCmsProbe => {
                self.build_admin_cms_mirage(&safe_path, client_ip, &canary_id, delay_ms)
            }
            DecoyCategory::DatabaseBackup => {
                self.build_db_dump_mirage(client_ip, &canary_id, delay_ms)
            }
            DecoyCategory::PrivateKey => {
                self.build_private_key_mirage(client_ip, &canary_id, delay_ms)
            }
            DecoyCategory::Custom => self.build_canary_trap_mirage(client_ip, &canary_id, delay_ms),
        }
    }

}
