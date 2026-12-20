use super::*;

    use super::*;

    #[test]
    fn test_clean_fast_path_zero_alloc() {
        let res = Canonicalizer::canonicalize("/api/v1/users");
        assert!(matches!(res.text, Cow::Borrowed(_)));
        assert_eq!(res.decode_rounds, 0);
        assert!(!res.is_evasion_attempt());
    }

    #[test]
    fn test_triple_encoded_traversal_peeling() {
        // %25252e%25252e%25252f -> %252e%252e%252f -> %2e%2e%2f -> ../
        let res = Canonicalizer::canonicalize("/static/%25252e%25252e%25252fetc/passwd");
        assert_eq!(res.text, "/static/../etc/passwd");
        assert_eq!(res.decode_rounds, 3);
        assert!(res.is_evasion_attempt());
    }

    #[test]
    fn test_iis_unicode_and_backslash_normalization() {
        let res = Canonicalizer::canonicalize("/admin\\%u002e%u002e\\%u2215etc\\\\shadow");
        assert_eq!(res.text, "/admin/../etc/shadow");
        assert!(res.used_iis_unicode);
        assert!(res.is_evasion_attempt());
    }

    #[test]
    fn test_html_entity_deobfuscation() {
        let res = Canonicalizer::canonicalize("&#x2e;&#x2e;/&#46;&#46;/etc/passwd");
        assert_eq!(res.text, "../../etc/passwd");
        assert!(res.used_html_entities);
    }
