//! # Deterministic 64-Bit Linux Kernel eBPF XDP Bytecode Synthesizer

use serde::{Deserialize, Serialize};

/// Raw 64-bit Linux kernel eBPF instruction (`struct bpf_insn` in `<linux/bpf.h>`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfInsn {
    pub code: u8,
    pub regs: u8,
    pub off: i16,
    pub imm: i32,
}

impl EbpfInsn {
    pub const fn new(code: u8, dst_reg: u8, src_reg: u8, off: i16, imm: i32) -> Self {
        Self {
            code,
            regs: (src_reg << 4) | (dst_reg & 0x0F),
            off,
            imm,
        }
    }

    pub const fn to_le_bytes(self) -> [u8; 8] {
        let off_b = self.off.to_le_bytes();
        let imm_b = self.imm.to_le_bytes();
        [
            self.code, self.regs, off_b[0], off_b[1], imm_b[0], imm_b[1], imm_b[2], imm_b[3],
        ]
    }
}

/// Generates a deterministic, verifier-compliant Linux kernel eBPF XDP program (`BPF_PROG_TYPE_XDP`)
/// that inspects Ethernet + IPv4 headers, queries the `BPF_MAP_TYPE_LPM_TRIE` map (`map_fd_v4`),
/// and returns `XDP_DROP (1)` on match or `XDP_PASS (2)` on miss.
pub fn generate_ebpf_xdp_bytecode(map_fd_v4: i32) -> Vec<EbpfInsn> {
    vec![
        EbpfInsn::new(0x61, 2, 1, 0, 0),
        EbpfInsn::new(0x61, 3, 1, 4, 0),
        EbpfInsn::new(0xbf, 4, 2, 0, 0),
        EbpfInsn::new(0x07, 4, 0, 0, 34),
        EbpfInsn::new(0x2d, 4, 3, 10, 0),
        EbpfInsn::new(0x69, 5, 2, 12, 0),
        EbpfInsn::new(0x55, 5, 0, 8, 0x0008),
        EbpfInsn::new(0x62, 10, 0, -8, 32),
        EbpfInsn::new(0x61, 6, 2, 26, 0),
        EbpfInsn::new(0x63, 10, 6, -4, 0),
        EbpfInsn::new(0x18, 1, 1, 0, map_fd_v4),
        EbpfInsn::new(0x00, 0, 0, 0, 0),
        EbpfInsn::new(0xbf, 2, 10, 0, 0),
        EbpfInsn::new(0x07, 2, 0, 0, -8),
        EbpfInsn::new(0x85, 0, 0, 0, 1),
        EbpfInsn::new(0x15, 0, 0, 2, 0),
        EbpfInsn::new(0xb7, 0, 0, 0, 1),
        EbpfInsn::new(0x95, 0, 0, 0, 0),
        EbpfInsn::new(0xb7, 0, 0, 0, 2),
        EbpfInsn::new(0x95, 0, 0, 0, 0),
    ]
}
