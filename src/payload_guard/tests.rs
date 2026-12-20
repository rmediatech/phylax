use super::*;

    use super::*;

    #[test]
    fn test_payload_guard_poc_and_defenses() {
        assert!(PayloadGuard::inspect("/", "").is_ok());
        assert!(PayloadGuard::inspect("/api/v1/health", "token=safe_123").is_ok());
        assert!(PayloadGuard::inspect(
            "/qr",
            "text=https%3A%2F%2Fapp.example.com%2F%3Froom%3Dlobby%26callsign%3DOperator-1"
        )
        .is_ok());

        // SQLi
        assert!(matches!(
            PayloadGuard::inspect("/login", "q=' UNION SELECT 1"),
            Err(AdversarialPayload::SqlInjection(_))
        ));

        // Traversal
        assert!(matches!(
            PayloadGuard::inspect("/../../etc/shadow", ""),
            Err(AdversarialPayload::PathTraversal(_))
        ));

        // RCE
        assert!(matches!(
            PayloadGuard::inspect("/ping", "ip=1.1.1.1 | whoami"),
            Err(AdversarialPayload::CommandInjection(_))
        ));

        // XSS
        assert!(matches!(
            PayloadGuard::inspect("/search", "q=<script>alert(1)</script>"),
            Err(AdversarialPayload::CrossSiteScripting(_))
        ));

        // Null byte
        assert!(matches!(
            PayloadGuard::inspect("/file.txt\0.exe", ""),
            Err(AdversarialPayload::NullByteInjection)
        ));

        // SSRF
        assert!(matches!(
            PayloadGuard::inspect("/proxy", "url=http://169.254.169.254/latest/meta-data"),
            Err(AdversarialPayload::SsrfProbe(_))
        ));

        // SSTI
        assert!(matches!(
            PayloadGuard::inspect("/render", "name={{7*7}}"),
            Err(AdversarialPayload::TemplateInjection(_))
        ));

        // NoSQL
        assert!(matches!(
            PayloadGuard::inspect("/users", "filter={\"$gt\":\"\"}"),
            Err(AdversarialPayload::NoSqlInjection(_))
        ));
    }
