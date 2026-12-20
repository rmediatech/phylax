use super::*;

    use super::*;

    #[test]
    fn test_purge_expired_cleans_old_bans_and_infractions() {
        let aq = AutonomousQuarantine::new(QuarantineConfig {
            infraction_threshold: 1, // ban on 1st infraction
            quarantine_duration_ms: 1000,
            max_tracked_subnets: 100,
        });

        aq.record_and_check("192.0.2.50", 1000);
        assert_eq!(aq.active_bans_count(), 1);
        assert!(aq.is_quarantined("192.0.2.99", 1500));

        // At t = 2001ms, ban has expired (1000 + 1000 = 2000)
        let pruned = aq.purge_expired(2001);
        assert_eq!(pruned, 1);
        assert_eq!(aq.active_bans_count(), 0);
        assert!(!aq.is_quarantined("192.0.2.99", 2001));
    }

    #[test]
    fn test_unban_by_ip_and_cidr() {
        let aq = AutonomousQuarantine::new(QuarantineConfig {
            infraction_threshold: 1,
            quarantine_duration_ms: 100_000,
            max_tracked_subnets: 100,
        });

        // 1. Trigger ban on 192.0.2.50 (derives to 192.0.2.0/24)
        aq.record_and_check("192.0.2.50", 1000);
        assert!(aq.is_quarantined("192.0.2.99", 1500));

        // 2. Unban by exact IP
        let unbanned = aq.unban("192.0.2.50");
        assert!(unbanned);
        assert!(!aq.is_quarantined("192.0.2.99", 1500));
        assert_eq!(aq.active_bans_count(), 0);

        // 3. Trigger ban on another subnet and unban by CIDR
        aq.record_and_check("198.51.100.10", 1000);
        assert!(aq.is_quarantined("198.51.100.10", 1500));
        let unbanned_cidr = aq.unban("198.51.100.0/24");
        assert!(unbanned_cidr);
        assert!(!aq.is_quarantined("198.51.100.10", 1500));
    }

    #[test]
    fn test_unban_all_and_add_ban_rehydration() {
        let aq = AutonomousQuarantine::new(QuarantineConfig {
            infraction_threshold: 1,
            quarantine_duration_ms: 100_000,
            max_tracked_subnets: 100,
        });

        // Ban two distinct subnets
        aq.record_and_check("192.0.2.1", 1000);
        aq.record_and_check("198.51.100.1", 1000);
        assert_eq!(aq.active_bans_count(), 2);

        // Test active_bans snapshot
        let active = aq.active_bans(1500);
        assert_eq!(active.len(), 2);

        // Test unban_all
        let cleared = aq.unban_all();
        assert_eq!(cleared, 2);
        assert_eq!(aq.active_bans_count(), 0);
        assert!(!aq.is_quarantined("192.0.2.1", 1500));

        // Test add_ban for startup rehydration
        let net: IpNet = "203.0.113.0/24".parse().unwrap();
        aq.add_ban(net, 50_000);
        assert!(aq.is_quarantined("203.0.113.42", 1500));
        assert_eq!(aq.active_bans_count(), 1);
    }

    #[test]
    fn test_private_and_cgnat_cidr_containment() {
        // RFC 1918 Private IPv4 must derive to /32
        assert_eq!(
            AutonomousQuarantine::derive_quarantine_cidr("192.168.1.100").unwrap(),
            "192.168.1.100/32"
        );
        assert_eq!(
            AutonomousQuarantine::derive_quarantine_cidr("10.0.4.50").unwrap(),
            "10.0.4.50/32"
        );
        assert_eq!(
            AutonomousQuarantine::derive_quarantine_cidr("172.16.8.99").unwrap(),
            "172.16.8.99/32"
        );

        // Loopback IPv4 must derive to /32
        assert_eq!(
            AutonomousQuarantine::derive_quarantine_cidr("127.0.0.1").unwrap(),
            "127.0.0.1/32"
        );

        // Carrier-Grade NAT (RFC 6598 100.64.0.0/10) must derive to /32
        assert_eq!(
            AutonomousQuarantine::derive_quarantine_cidr("100.64.1.25").unwrap(),
            "100.64.1.25/32"
        );
        assert_eq!(
            AutonomousQuarantine::derive_quarantine_cidr("100.127.255.254").unwrap(),
            "100.127.255.254/32"
        );

        // Public routable IPv4 must derive to /24
        assert_eq!(
            AutonomousQuarantine::derive_quarantine_cidr("192.0.2.45").unwrap(),
            "192.0.2.0/24"
        );
        assert_eq!(
            AutonomousQuarantine::derive_quarantine_cidr("198.51.100.8").unwrap(),
            "198.51.100.0/24"
        );

        // IPv6 Loopback must derive to /128
        assert_eq!(
            AutonomousQuarantine::derive_quarantine_cidr("::1").unwrap(),
            "::1/128"
        );

        // Public IPv6 must derive to /48
        assert_eq!(
            AutonomousQuarantine::derive_quarantine_cidr("2001:db8::1234").unwrap(),
            "2001:db8::/48"
        );
    }
