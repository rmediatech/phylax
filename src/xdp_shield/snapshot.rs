//! # XDP Wire Shield SHA-256 Snapshot Export & Import

use super::engine::XdpWireShield;
use super::types::{
    BpfLpmKeyV4, BpfLpmKeyV6, BpfXdpBanValue, XdpBanReason, MAX_SNAPSHOT_ENTRIES, SNAPSHOT_MAGIC,
};
use ipnet::IpNet;
use sha2::{Digest, Sha256};
use std::io;
use std::path::Path;

impl XdpWireShield {
    pub fn export_bpf_snapshot_bytes(&self, now_ms: u64) -> Vec<u8> {
        let store = self.store.read();
        let v4_entries: Vec<(BpfLpmKeyV4, BpfXdpBanValue)> = store
            .v4_map
            .iter()
            .filter(|(_, v)| v.expires_at_ms > now_ms)
            .map(|(k, v)| (BpfLpmKeyV4::from_ipv4_net(*k), *v))
            .collect();
        let v6_entries: Vec<(BpfLpmKeyV6, BpfXdpBanValue)> = store
            .v6_map
            .iter()
            .filter(|(_, v)| v.expires_at_ms > now_ms)
            .map(|(k, v)| (BpfLpmKeyV6::from_ipv6_net(*k), *v))
            .collect();

        let mut buf = Vec::with_capacity(16 + v4_entries.len() * 40 + v6_entries.len() * 52 + 32);
        buf.extend_from_slice(SNAPSHOT_MAGIC);
        buf.extend_from_slice(&(v4_entries.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(v6_entries.len() as u32).to_le_bytes());

        for (k, v) in v4_entries {
            buf.extend_from_slice(&k.to_le_bytes());
            buf.extend_from_slice(&v.to_le_bytes());
        }
        for (k, v) in v6_entries {
            buf.extend_from_slice(&k.to_le_bytes());
            buf.extend_from_slice(&v.to_le_bytes());
        }

        let digest = Sha256::digest(&buf);
        buf.extend_from_slice(&digest);
        buf
    }

    pub fn import_bpf_snapshot_bytes(&self, raw: &[u8], now_ms: u64) -> io::Result<usize> {
        if raw.len() < 16 + 32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "XDP BPF snapshot truncated",
            ));
        }
        if &raw[0..8] != SNAPSHOT_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid XDP BPF snapshot magic header",
            ));
        }
        let payload_end = raw.len() - 32;
        if Sha256::digest(&raw[..payload_end]).as_slice() != &raw[payload_end..] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "XDP BPF snapshot SHA-256 integrity check failed",
            ));
        }
        let v4_count = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
        let v6_count = u32::from_le_bytes(raw[12..16].try_into().unwrap()) as usize;
        if v4_count > MAX_SNAPSHOT_ENTRIES || v6_count > MAX_SNAPSHOT_ENTRIES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "XDP BPF snapshot entry count exceeds safety ceiling",
            ));
        }
        if payload_end != 16 + v4_count * 40 + v6_count * 52 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "XDP BPF snapshot payload size mismatch",
            ));
        }

        let mut offset = 16usize;
        let mut restored = 0usize;
        for _ in 0..v4_count {
            let kb: &[u8; 8] = raw[offset..offset + 8].try_into().unwrap();
            let vb: &[u8; 32] = raw[offset + 8..offset + 40].try_into().unwrap();
            offset += 40;
            let key = BpfLpmKeyV4::from_le_bytes(kb)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Invalid IPv4 prefix"))?;
            let net = key
                .to_ipv4_net()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Invalid IPv4 network"))?;
            let val = BpfXdpBanValue::from_le_bytes(vb);
            if val.expires_at_ms > now_ms
                && self.upsert_ban(
                    IpNet::V4(net),
                    val.expires_at_ms,
                    XdpBanReason::from_u32(val.reason_code),
                )
            {
                restored += 1;
            }
        }
        for _ in 0..v6_count {
            let kb: &[u8; 20] = raw[offset..offset + 20].try_into().unwrap();
            let vb: &[u8; 32] = raw[offset + 20..offset + 52].try_into().unwrap();
            offset += 52;
            let key = BpfLpmKeyV6::from_le_bytes(kb)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Invalid IPv6 prefix"))?;
            let net = key
                .to_ipv6_net()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Invalid IPv6 network"))?;
            let val = BpfXdpBanValue::from_le_bytes(vb);
            if val.expires_at_ms > now_ms
                && self.upsert_ban(
                    IpNet::V6(net),
                    val.expires_at_ms,
                    XdpBanReason::from_u32(val.reason_code),
                )
            {
                restored += 1;
            }
        }
        Ok(restored)
    }

    pub fn save_snapshot_to_file<P: AsRef<Path>>(&self, path: P, now_ms: u64) -> io::Result<()> {
        std::fs::write(path, self.export_bpf_snapshot_bytes(now_ms))
    }

    pub fn load_snapshot_from_file<P: AsRef<Path>>(
        &self,
        path: P,
        now_ms: u64,
    ) -> io::Result<usize> {
        let bytes = std::fs::read(path)?;
        self.import_bpf_snapshot_bytes(&bytes, now_ms)
    }
}
