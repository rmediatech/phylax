use super::SsrfVerdict;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub fn classify_ip(ip: IpAddr) -> SsrfVerdict {
    match ip {
        IpAddr::V4(v4) => classify_ipv4(v4),
        IpAddr::V6(v6) => classify_ipv6(v6),
    }
}

#[inline]
pub fn classify_ipv4(v4: Ipv4Addr) -> SsrfVerdict {
    let octets = v4.octets();
    let u = u32::from_be_bytes(octets);

    // 1. Cloud Metadata IMDS endpoints
    if octets == [169, 254, 169, 254] {
        return SsrfVerdict::CloudMetadataTarget("AWS/GCP/Azure IMDS (169.254.169.254)");
    }
    if octets == [100, 100, 100, 200] {
        return SsrfVerdict::CloudMetadataTarget("Alibaba Cloud IMDS (100.100.100.200)");
    }
    if octets == [192, 0, 0, 192] {
        return SsrfVerdict::CloudMetadataTarget("Oracle Cloud IMDS (192.0.0.192)");
    }

    // 2. Loopback 127.0.0.0/8 and Unspecified 0.0.0.0/8
    if octets[0] == 127 {
        return SsrfVerdict::PrivateOrLoopbackIp(
            IpAddr::V4(v4),
            "RFC 1122 Loopback (127.0.0.0/8)",
        );
    }
    if octets[0] == 0 {
        return SsrfVerdict::PrivateOrLoopbackIp(
            IpAddr::V4(v4),
            "RFC 1122 Local Network (0.0.0.0/8)",
        );
    }

    // 3. Link-Local 169.254.0.0/16
    if octets[0] == 169 && octets[1] == 254 {
        return SsrfVerdict::PrivateOrLoopbackIp(
            IpAddr::V4(v4),
            "RFC 3927 Link-Local (169.254.0.0/16)",
        );
    }

    // 4. RFC 1918 Private Internals (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
    if octets[0] == 10 {
        return SsrfVerdict::PrivateOrLoopbackIp(
            IpAddr::V4(v4),
            "RFC 1918 Private (10.0.0.0/8)",
        );
    }
    if octets[0] == 172 && (16..=31).contains(&octets[1]) {
        return SsrfVerdict::PrivateOrLoopbackIp(
            IpAddr::V4(v4),
            "RFC 1918 Private (172.16.0.0/12)",
        );
    }
    if octets[0] == 192 && octets[1] == 168 {
        return SsrfVerdict::PrivateOrLoopbackIp(
            IpAddr::V4(v4),
            "RFC 1918 Private (192.168.0.0/16)",
        );
    }

    // 5. RFC 6598 Carrier-Grade NAT (100.64.0.0/10)
    if (u & 0xFFC0_0000) == 0x6440_0000 {
        return SsrfVerdict::PrivateOrLoopbackIp(
            IpAddr::V4(v4),
            "RFC 6598 Carrier-Grade NAT (100.64.0.0/10)",
        );
    }

    // 6. Broadcast & Multicast (224.0.0.0/4+)
    if octets[0] >= 224 {
        return SsrfVerdict::PrivateOrLoopbackIp(
            IpAddr::V4(v4),
            "Multicast / Reserved (224.0.0.0/3)",
        );
    }

    SsrfVerdict::Allow
}

#[inline]
pub fn classify_ipv6(v6: Ipv6Addr) -> SsrfVerdict {
    // Unwrap IPv4-mapped IPv6 (`::ffff:169.254.169.254`)
    if let Some(mapped_v4) = v6.to_ipv4_mapped() {
        return classify_ipv4(mapped_v4);
    }

    let segs = v6.segments();
    // AWS IPv6 IMDS: fd00:ec2::254
    if segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254] {
        return SsrfVerdict::CloudMetadataTarget("AWS IPv6 IMDS (fd00:ec2::254)");
    }

    if v6.is_loopback() || v6.is_unspecified() {
        return SsrfVerdict::PrivateOrLoopbackIp(
            IpAddr::V6(v6),
            "IPv6 Loopback / Unspecified (::1 / ::)",
        );
    }

    // Unique Local (fc00::/7) or Link-Local (fe80::/10)
    if (segs[0] & 0xfe00) == 0xfc00 || (segs[0] & 0xffc0) == 0xfe80 {
        return SsrfVerdict::PrivateOrLoopbackIp(
            IpAddr::V6(v6),
            "IPv6 Unique/Link-Local (fc00::/7 | fe80::/10)",
        );
    }

    SsrfVerdict::Allow
}

/// Inspects a URL string or query parameter value for SSRF schemes, internal hosts,
/// and obfuscated numeric IP addresses (decimal integer, hex, octal).

pub fn try_parse_obfuscated_ipv4(host: &str) -> Option<(Ipv4Addr, &'static str)> {
    // Case 1: Single 32-bit Hex integer `0x...`
    if let Some(hex_str) = host.strip_prefix("0x").or_else(|| host.strip_prefix("0X")) {
        if !hex_str.contains('.') {
            if let Ok(val) = u32::from_str_radix(hex_str, 16) {
                return Some((Ipv4Addr::from(val), "hex_u32_ip"));
            }
        }
    }

    // Case 2: Single 32-bit Decimal integer (e.g. `2852039166`)
    if !host.contains('.') && host.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(val) = host.parse::<u32>() {
            return Some((Ipv4Addr::from(val), "decimal_u32_ip"));
        }
    }

    // Case 3: Dotted octets with Octal (`0177.0.0.1`) or Hex (`0x7f.0.0.1`)
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() == 4 {
        let mut octets = [0u8; 4];
        let mut used_non_decimal = false;
        for (idx, part) in parts.iter().enumerate() {
            if part.is_empty() {
                return None;
            }
            if let Some(h) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
                octets[idx] = u8::from_str_radix(h, 16).ok()?;
                used_non_decimal = true;
            } else if part.len() > 1
                && part.starts_with('0')
                && part.bytes().all(|b| (b'0'..=b'7').contains(&b))
            {
                octets[idx] = u8::from_str_radix(part, 8).ok()?;
                used_non_decimal = true;
            } else {
                octets[idx] = part.parse::<u8>().ok()?;
            }
        }
        if used_non_decimal {
            return Some((Ipv4Addr::from(octets), "dotted_octal_or_hex_ip"));
        }
    }

    None
}
