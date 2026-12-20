//! # XDP Ethernet II / 802.1Q VLAN / IPv4 / IPv6 Raw Frame Evaluator

use super::engine::XdpWireShield;
use super::types::XdpVerdict;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering;

impl XdpWireShield {
    pub fn evaluate_eth_frame(&self, frame: &[u8], now_ms: u64) -> XdpVerdict {
        if frame.len() < 14 {
            return self.abort_verdict();
        }
        let mut offset = 12usize;
        let mut ethertype = u16::from_be_bytes([frame[offset], frame[offset + 1]]);
        offset += 2;
        for _ in 0..2 {
            if ethertype == 0x8100 || ethertype == 0x88A8 {
                if frame.len() < offset + 4 {
                    return self.abort_verdict();
                }
                ethertype = u16::from_be_bytes([frame[offset + 2], frame[offset + 3]]);
                offset += 4;
            } else {
                break;
            }
        }
        match ethertype {
            0x0800 => {
                if frame.len() < offset + 20 {
                    return self.abort_verdict();
                }
                let ver_ihl = frame[offset];
                let ihl = ((ver_ihl & 0x0F) as usize) * 4;
                if (ver_ihl >> 4) != 4 || ihl < 20 || frame.len() < offset + ihl {
                    return self.abort_verdict();
                }
                let src = Ipv4Addr::new(
                    frame[offset + 12],
                    frame[offset + 13],
                    frame[offset + 14],
                    frame[offset + 15],
                );
                self.evaluate_ip(IpAddr::V4(src), frame.len(), now_ms)
            }
            0x86DD => {
                if frame.len() < offset + 40 || (frame[offset] >> 4) != 6 {
                    return self.abort_verdict();
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&frame[offset + 8..offset + 24]);
                self.evaluate_ip(IpAddr::V6(Ipv6Addr::from(octets)), frame.len(), now_ms)
            }
            _ => {
                self.evaluated_packets.fetch_add(1, Ordering::Relaxed);
                Self::pass_verdict(None)
            }
        }
    }
}
