use super::SurfaceProbeVector;
use crate::DecoyCategory;

pub const CANONICAL_SURFACE_VECTORS: &[SurfaceProbeVector] = &[
    SurfaceProbeVector {
        path: "/.env",
        category: DecoyCategory::EnvironmentSecret,
        description: "Production environment secrets & API keys",
        leak_indicators: &[
            "DB_PASSWORD=",
            "AWS_ACCESS_KEY_ID=",
            "SECRET_KEY=",
            "APP_KEY=",
        ],
    },
    SurfaceProbeVector {
        path: "/.git/config",
        category: DecoyCategory::VersionControl,
        description: "Git repository metadata & remote origin credentials",
        leak_indicators: &["[core]", "repositoryformatversion", "[remote "],
    },
    SurfaceProbeVector {
        path: "/.svn/wc.db",
        category: DecoyCategory::VersionControl,
        description: "Subversion working copy SQLite database",
        leak_indicators: &["SQLite format 3", "NODES", "REPOSITORY"],
    },
    SurfaceProbeVector {
        path: "/terraform.tfstate",
        category: DecoyCategory::CloudInfrastructure,
        description: "Terraform cloud infrastructure state & secrets",
        leak_indicators: &["\"terraform_version\"", "\"resources\"", "\"outputs\""],
    },
    SurfaceProbeVector {
        path: "/.aws/credentials",
        category: DecoyCategory::CloudInfrastructure,
        description: "AWS IAM CLI credential profile",
        leak_indicators: &["aws_access_key_id", "aws_secret_access_key"],
    },
    SurfaceProbeVector {
        path: "/wp-login.php",
        category: DecoyCategory::AdminCmsProbe,
        description: "WordPress authentication & brute-force surface",
        leak_indicators: &["loginform", "user_login", "wp-submit"],
    },
    SurfaceProbeVector {
        path: "/actuator/env",
        category: DecoyCategory::AdminCmsProbe,
        description: "Spring Boot Actuator environment dump",
        leak_indicators: &["propertySources", "activeProfiles", "systemEnvironment"],
    },
    SurfaceProbeVector {
        path: "/phpinfo.php",
        category: DecoyCategory::AdminCmsProbe,
        description: "PHP runtime configuration & environment table",
        leak_indicators: &["PHP Version", "System", "Configure Command"],
    },
    SurfaceProbeVector {
        path: "/dump.sql",
        category: DecoyCategory::DatabaseBackup,
        description: "Unprotected SQL database dump archive",
        leak_indicators: &[
            "CREATE TABLE",
            "INSERT INTO",
            "MySQL dump",
            "PostgreSQL database dump",
        ],
    },
    SurfaceProbeVector {
        path: "/id_rsa",
        category: DecoyCategory::PrivateKey,
        description: "Exposed SSH/TLS private key material",
        leak_indicators: &[
            "PRIVATE KEY-----",
            "BEGIN RSA PRIVATE KEY",
            "BEGIN OPENSSH PRIVATE KEY",
        ],
    },
    SurfaceProbeVector {
        path: "/_sovereign/canary_trap",
        category: DecoyCategory::Custom,
        description: "Sovereign invisible DOM crawler canary trap",
        leak_indicators: &["INTERNAL_NODE_SYNC"],
    },
    SurfaceProbeVector {
        path: "/.DS_Store",
        category: DecoyCategory::VersionControl,
        description: "macOS directory metadata index leak",
        leak_indicators: &["Bud1"],
    },
];
