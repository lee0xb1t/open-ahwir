//! Host-side tests for KernelArgs, ABI layout, and initialization arithmetic.

#![allow(dead_code)]

pub mod arch {
    pub mod x86_64 {
        pub mod memory {
            pub const PAGE_SIZE: usize = 0x1000;
        }
    }
}

#[path = "../../../src/error.rs"]
pub mod error;

#[path = "../../../src/kargs.rs"]
pub mod kargs;

#[path = "../../../src/arch/x86_64/memory_plan.rs"]
pub mod memory_plan;

#[cfg(test)]
mod tests {
    use super::error::HvError;
    use super::kargs::{GlobalArgs, KernelArgs, WinOffsets, KARGS_VERSION, MAX_PHYS_RANGES};
    use super::memory_plan::{allocation_end, pages_for};

    fn minimal_args() -> KernelArgs {
        let mut args = unsafe { core::mem::zeroed::<KernelArgs>() };

        args.version = KARGS_VERSION;
        args.num_cpus = 1;
        args.system_cr3 = 0x1234_5000;
        args.win_offsets = zero_offsets();

        args
    }

    fn zero_offsets() -> WinOffsets {
        unsafe { core::mem::zeroed::<WinOffsets>() }
    }

    #[test]
    fn kernel_args_v4_layout_matches_the_driver_abi() {
        assert_eq!(KARGS_VERSION, 4);
        assert_eq!(core::mem::size_of::<KernelArgs>(), 168);
        assert_eq!(core::mem::size_of::<WinOffsets>(), 56);
        assert_eq!(core::mem::offset_of!(KernelArgs, phys_map_base), 0x10);
        assert_eq!(core::mem::offset_of!(KernelArgs, system_cr3), 0x18);
        assert_eq!(core::mem::offset_of!(KernelArgs, kernel_pfn_base), 0x60);
        assert_eq!(core::mem::offset_of!(KernelArgs, win_offsets), 0x70);
    }

    #[test]
    fn minimal_kernel_args_are_accepted() {
        assert!(minimal_args().validate().is_ok());
    }

    #[test]
    fn invalid_initialization_inputs_are_reported() {
        let mut args = minimal_args();
        args.version = KARGS_VERSION + 1;
        assert!(matches!(args.validate(), Err(HvError::UnsupportedKargs)));

        let mut args = minimal_args();
        args.system_cr3 = 0;
        assert!(matches!(args.validate(), Err(HvError::InvalidPrameters)));

        let mut args = minimal_args();
        args.system_cr3 = 0x1001;
        assert!(matches!(args.validate(), Err(HvError::InvalidPrameters)));

        let mut args = minimal_args();
        args.num_cpus = 0;
        assert!(matches!(args.validate(), Err(HvError::InvalidPrameters)));

        let mut args = minimal_args();
        args.phys_map_count = MAX_PHYS_RANGES + 1;
        assert!(matches!(args.validate(), Err(HvError::BadPhysMap)));

        let mut args = minimal_args();
        args.phys_map_count = 1;
        args.phys_map_base = 0;
        assert!(matches!(args.validate(), Err(HvError::BadPhysMap)));
    }

    #[test]
    fn kernel_args_accepts_phys_map_and_win_offsets() {
        let mut args = minimal_args();
        args.phys_map_count = MAX_PHYS_RANGES;
        args.phys_map_base = 0x2000;
        args.win_offsets.build = 19045;
        args.win_offsets.eproc_pid = 0x440;

        assert!(args.validate().is_ok());
        assert_eq!(args.win_offsets.build, 19045);
    }

    #[test]
    fn global_args_initialization_is_monotonic() {
        let global = GlobalArgs::new();
        let first = minimal_args();
        let mut second = minimal_args();
        second.system_cr3 = 0x2000;

        global.init(&first);
        global.init(&second);

        assert_eq!(global.get().system_cr3, first.system_cr3);
    }

    #[test]
    fn allocation_arithmetic_handles_limits_and_overflow() {
        assert_eq!(allocation_end(0, 1, 1), Some(1));
        assert_eq!(allocation_end(0, 2, 1), None);
        assert_eq!(allocation_end(usize::MAX, 1, usize::MAX), None);
        assert_eq!(allocation_end(10, 5, 15), Some(15));
        assert_eq!(allocation_end(10, 6, 15), None);
        assert_eq!(allocation_end(0, 2048, 2048), Some(2048));
    }

    #[test]
    fn failed_allocation_does_not_advance_the_cursor() {
        let next = 10usize;
        let result = allocation_end(next, usize::MAX, 2048);

        assert!(result.is_none());
        assert_eq!(next, 10);
    }

    #[test]
    fn page_count_rounds_up_and_zero_sized_types_take_one_page() {
        assert_eq!(pages_for::<u8>(), 1);
        assert_eq!(pages_for::<[u8; 4096]>(), 1);
        assert_eq!(pages_for::<[u8; 4097]>(), 2);
        assert_eq!(pages_for::<[u8; 0]>(), 1);
    }
}
