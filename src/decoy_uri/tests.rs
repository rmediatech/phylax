use super::*;

    use super::*;

    #[test]
    fn test_clean_and_decoy_paths() {
        let sentinel = DecoyUriSentinel::default();
        for path in [
            "/",
            "/auth/login",
            "/downloads",
            "/pricing",
            "/healthz",
            "/assets/main.css",
        ] {
            assert_eq!(sentinel.evaluate(path), DecoyUriVerdict::Clean);
        }
        for (path, expected) in [
            ("/.env", DecoyCategory::EnvironmentSecret),
            ("/.azure/credentials", DecoyCategory::EnvironmentSecret),
            ("/app/terraform.tfstate", DecoyCategory::CloudInfrastructure),
            ("/wp-login.php", DecoyCategory::AdminCmsProbe),
            ("/private.key", DecoyCategory::PrivateKey),
            ("/backup.sql", DecoyCategory::DatabaseBackup),
            ("/.git/config", DecoyCategory::VersionControl),
            ("/.aws/credentials", DecoyCategory::CloudInfrastructure),
        ] {
            assert!(
                matches!(sentinel.evaluate(path), DecoyUriVerdict::Trapped { category, .. } if category == expected)
            );
        }
        assert!(matches!(
            sentinel.evaluate("//.ENV?id=1"),
            DecoyUriVerdict::Trapped { .. }
        ));
    }
