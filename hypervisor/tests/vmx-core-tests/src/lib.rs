//! Host-side test harness for the pure VMX modules.
//!
//! The included modules use a few hypervisor-internal names; this harness
//! provides the minimal host-side stand-ins for those names so the exact source
//! files can be compiled and tested without hardware or the bare-metal crate.

#![allow(dead_code)]

pub mod error {
    pub use x86::vmx::VmFail;
    pub type VmResult<T> = core::result::Result<T, VmFail>;
}

pub mod arch {
    pub mod x86_64 {
        pub mod guest_context {
            #[repr(u8)]
            #[derive(Clone, Copy, Debug, PartialEq, Eq)]
            pub enum GeneralPurposeRegister {
                Rax = 0,
                Rcx = 1,
                Rdx = 2,
                Rbx = 3,
                Rsp = 4,
                Rbp = 5,
                Rsi = 6,
                Rdi = 7,
                R8 = 8,
                R9 = 9,
                R10 = 10,
                R11 = 11,
                R12 = 12,
                R13 = 13,
                R14 = 14,
                R15 = 15,
            }

            impl GeneralPurposeRegister {
                pub const fn from_raw(raw: u8) -> Self {
                    match raw {
                        0 => Self::Rax,
                        1 => Self::Rcx,
                        2 => Self::Rdx,
                        3 => Self::Rbx,
                        4 => Self::Rsp,
                        5 => Self::Rbp,
                        6 => Self::Rsi,
                        7 => Self::Rdi,
                        8 => Self::R8,
                        9 => Self::R9,
                        10 => Self::R10,
                        11 => Self::R11,
                        12 => Self::R12,
                        13 => Self::R13,
                        14 => Self::R14,
                        15 => Self::R15,
                        _ => panic!("invalid general-purpose register number"),
                    }
                }
            }
        }

        pub mod paging {
            #[repr(u8)]
            #[derive(Clone, Copy, Debug, PartialEq, Eq)]
            pub enum MemoryType {
                WriteBack = 6,
            }
        }

        pub mod addr {
            #[derive(Clone, Copy, Debug, PartialEq, Eq)]
            pub struct PhysAddr(u64);

            impl PhysAddr {
                pub const fn new(raw: u64) -> Self {
                    Self(raw)
                }

                pub const fn as_u64(&self) -> u64 {
                    self.0
                }
            }
        }
    }
}

#[path = "../../../src/arch/x86_64/vmx/exit_info.rs"]
pub mod exit_info;

#[path = "../../../src/arch/x86_64/vmx/ept/types.rs"]
pub mod ept_types;

#[path = "../../../src/arch/x86_64/vmx/instruction.rs"]
pub mod instruction;
