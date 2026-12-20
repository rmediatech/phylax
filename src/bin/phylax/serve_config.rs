use clap::Args;

#[rustfmt::skip]
#[derive(serde::Deserialize, Debug, Default)]
pub(crate) struct ServerConfigToml { pub(crate) listen: Option<String>, pub(crate) upstream: Option<String>, pub(crate) secret_key: Option<String> }

#[rustfmt::skip]
#[derive(serde::Deserialize, Debug, Default)]
pub(crate) struct DefenseConfigToml {
    pub(crate) honeypot_fields: Option<Vec<String>>, pub(crate) timing_min_ms: Option<u64>, pub(crate) pow_difficulty: Option<u8>,
    pub(crate) pow_expiration_ms: Option<u64>, pub(crate) enable_tarpit: Option<bool>, pub(crate) max_concurrent_tarpits: Option<usize>,
    pub(crate) enable_autonomous_quarantine: Option<bool>, pub(crate) quarantine_threshold: Option<u32>, pub(crate) quarantine_duration_ms: Option<u64>,
    pub(crate) enable_mirage: Option<bool>,
}

#[rustfmt::skip]
#[derive(serde::Deserialize, Debug, Default)]
pub(crate) struct MaintenanceConfigToml { pub(crate) sweep_interval_s: Option<u64> }

#[rustfmt::skip]
#[derive(serde::Deserialize, Debug, Default)]
pub(crate) struct AbuseReportingConfigToml {
    pub(crate) enabled: Option<bool>, pub(crate) dry_run: Option<bool>, pub(crate) api_key: Option<String>,
    pub(crate) webhook_url: Option<String>, pub(crate) webhook_auth: Option<String>, pub(crate) syslog_cef: Option<bool>,
}

#[rustfmt::skip]
#[derive(serde::Deserialize, Debug, Default)]
pub(crate) struct PhylaxConfigFile {
    pub(crate) server: Option<ServerConfigToml>, pub(crate) defense: Option<DefenseConfigToml>,
    pub(crate) maintenance: Option<MaintenanceConfigToml>, pub(crate) abuse_reporting: Option<AbuseReportingConfigToml>,
}

#[rustfmt::skip]
#[derive(Args, Debug, Clone)]
pub struct ServeArgs {
    #[arg(short, long, env = "PHYLAX_CONFIG")] pub config: Option<std::path::PathBuf>,
    #[arg(short, long)] pub upstream: Option<String>,
    #[arg(short, long)] pub listen: Option<String>,
    #[arg(long)] pub secret: Option<String>,
    #[arg(long)] pub honeypot_fields: Option<String>,
    #[arg(long)] pub timing_min_ms: Option<u64>,
    #[arg(long)] pub pow_difficulty: Option<u8>,
    #[arg(long, num_args(0..=1), default_missing_value = "true")] pub tarpit: Option<bool>,
    #[arg(long, num_args(0..=1), default_missing_value = "true")] pub quarantine: Option<bool>,
    #[arg(long, num_args(0..=1), default_missing_value = "true")] pub abuse_reporting: Option<bool>,
    #[arg(long, env = "ABUSEIPDB_API_KEY")] pub abuseipdb_key: Option<String>,
    #[arg(long, env = "PHYLAX_WEBHOOK_URL")] pub webhook_url: Option<String>,
    #[arg(long, env = "PHYLAX_WEBHOOK_AUTH")] pub webhook_auth: Option<String>,
    #[arg(long, num_args(0..=1), default_missing_value = "true", env = "PHYLAX_SYSLOG_CEF")] pub syslog_cef: Option<bool>,
    #[arg(long)] pub maintenance_interval_s: Option<u64>,
}
