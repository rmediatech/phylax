use super::*;

    use super::*;

    #[test]
    fn test_obfuscated_imds_and_loopback_ips() {
        // 2852039166 == 169.254.169.254
        assert_eq!(
            SsrfShield::inspect_url_candidate("http://2852039166/latest/meta-data/"),
            SsrfVerdict::ObfuscatedIpEncoding(Ipv4Addr::new(169, 254, 169, 254), "decimal_u32_ip")
        );
        // 0x7f000001 == 127.0.0.1
        assert_eq!(
            SsrfShield::inspect_url_candidate("http://0x7f000001:8080/admin"),
            SsrfVerdict::ObfuscatedIpEncoding(Ipv4Addr::new(127, 0, 0, 1), "hex_u32_ip")
        );
        // 0177.0.0.1 == 127.0.0.1
        assert_eq!(
            SsrfShield::inspect_url_candidate("http://0177.0.0.1/status"),
            SsrfVerdict::ObfuscatedIpEncoding(
                Ipv4Addr::new(127, 0, 0, 1),
                "dotted_octal_or_hex_ip"
            )
        );
        // IPv4-mapped IPv6 IMDS
        assert_eq!(
            SsrfShield::inspect_url_candidate("http://[::ffff:169.254.169.254]/latest/meta-data"),
            SsrfVerdict::CloudMetadataTarget("AWS/GCP/Azure IMDS (169.254.169.254)")
        );
    }

    #[test]
    fn test_dns_rebinding_detection() {
        let shield = SsrfShield::default();
        let pub_ip: IpAddr = "93.184.216.34".parse().unwrap();
        let priv_ip: IpAddr = "169.254.169.254".parse().unwrap();

        assert_eq!(
            shield.verify_and_pin_resolution("webhook.attacker.com", pub_ip),
            SsrfVerdict::Allow
        );
        assert_eq!(
            shield.verify_and_pin_resolution("webhook.attacker.com", priv_ip),
            SsrfVerdict::DnsRebindingDetected {
                host: "webhook.attacker.com".to_string(),
                pinned_ip: pub_ip,
                rebound_ip: priv_ip,
            }
        );
    }
