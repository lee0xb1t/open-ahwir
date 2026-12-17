use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::SeqCst};

use crate::{
    arch::x86_64::{addr::VirtAddr, guest_memory, paging, sync, svm, vcpu, vendor::Vendor, vmx},
    error::{HvError, HvResult},
    kargs, klog,
};

pub static GLOBAL_VCPU: vcpu::GlobalVcpu = vcpu::GlobalVcpu::new();

pub static GLOBAL_HOST_PAGE: sync::Mutex<paging::HostPageTable> =
    sync::Mutex::new(paging::HostPageTable::new());
pub static GLOBAL_HOST_CR3: AtomicU64 = AtomicU64::new(0);

pub static GLOBAL_ARGS: kargs::GlobalArgs = kargs::GlobalArgs::new();

/// Runtime override set by hypercall `0x203 SET_WIN_OFFSETS`.
///
/// `KernelArgs` is captured once at `_start`; this override lets the loader
/// replace the offset table after virtualization starts. The value is read on
/// VM-exit paths without a lock, so store one atomic slot per field plus an
/// active flag.
static WIN_OFFSETS_OVERRIDE: [AtomicU32; 14] = [
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
];
static WIN_OFFSETS_OVERRIDE_ACTIVE: AtomicBool = AtomicBool::new(false);

pub const WIN_OFFSETS_BYTES: u64 = 56;

fn fields_of(offsets: &kargs::WinOffsets) -> [u32; 14] {
    [
        offsets.build,
        offsets.list_blink,
        offsets.eproc_link,
        offsets.kproc_dtb,
        offsets.eproc_pid,
        offsets.eproc_name,
        offsets.eproc_peb,
        offsets.eproc_section_base,
        offsets.eproc_exit_status,
        offsets.eproc_thread_list,
        offsets.eproc_wow64,
        offsets.eproc_vad_root,
        offsets.kthread_process,
        offsets.reserved5,
    ]
}

/// Install a runtime offset-table override; `build == 0` clears it.
pub fn set_win_offsets_override(offsets: &kargs::WinOffsets) {
    if offsets.build == 0 {
        WIN_OFFSETS_OVERRIDE_ACTIVE.store(false, SeqCst);
        return;
    }

    for (slot, value) in WIN_OFFSETS_OVERRIDE.iter().zip(fields_of(offsets)) {
        slot.store(value, SeqCst);
    }

    WIN_OFFSETS_OVERRIDE_ACTIVE.store(true, SeqCst);
}

pub fn win_offsets_override_active() -> bool {
    WIN_OFFSETS_OVERRIDE_ACTIVE.load(SeqCst)
}

/// Effective Windows structure offsets: runtime override first, otherwise
/// `KernelArgs.win_offsets`.
#[inline]
pub fn kargs_win_offsets() -> kargs::WinOffsets {
    if win_offsets_override_active() {
        return kargs::WinOffsets {
            build: WIN_OFFSETS_OVERRIDE[0].load(SeqCst),
            list_blink: WIN_OFFSETS_OVERRIDE[1].load(SeqCst),
            eproc_link: WIN_OFFSETS_OVERRIDE[2].load(SeqCst),
            kproc_dtb: WIN_OFFSETS_OVERRIDE[3].load(SeqCst),
            eproc_pid: WIN_OFFSETS_OVERRIDE[4].load(SeqCst),
            eproc_name: WIN_OFFSETS_OVERRIDE[5].load(SeqCst),
            eproc_peb: WIN_OFFSETS_OVERRIDE[6].load(SeqCst),
            eproc_section_base: WIN_OFFSETS_OVERRIDE[7].load(SeqCst),
            eproc_exit_status: WIN_OFFSETS_OVERRIDE[8].load(SeqCst),
            eproc_thread_list: WIN_OFFSETS_OVERRIDE[9].load(SeqCst),
            eproc_wow64: WIN_OFFSETS_OVERRIDE[10].load(SeqCst),
            eproc_vad_root: WIN_OFFSETS_OVERRIDE[11].load(SeqCst),
            kthread_process: WIN_OFFSETS_OVERRIDE[12].load(SeqCst),
            reserved5: WIN_OFFSETS_OVERRIDE[13].load(SeqCst),
        };
    }

    let packed = GLOBAL_ARGS.get().win_offsets;

    kargs::WinOffsets {
        build: packed.build,
        list_blink: packed.list_blink,
        eproc_link: packed.eproc_link,
        kproc_dtb: packed.kproc_dtb,
        eproc_pid: packed.eproc_pid,
        eproc_name: packed.eproc_name,
        eproc_peb: packed.eproc_peb,
        eproc_section_base: packed.eproc_section_base,
        eproc_exit_status: packed.eproc_exit_status,
        eproc_thread_list: packed.eproc_thread_list,
        eproc_wow64: packed.eproc_wow64,
        eproc_vad_root: packed.eproc_vad_root,
        kthread_process: packed.kthread_process,
        reserved5: packed.reserved5,
    }
}

/// Handle hypercall `0x203 SET_WIN_OFFSETS`.
///
/// `RDX` points at a 56-byte `WinOffsets` structure in the guest, and `R8` is
/// the supplied buffer length. Returns `0` on success, `1` for invalid input or
/// unreadable guest memory. `build == 0` clears the runtime override.
pub fn set_win_offsets_from_guest(cr3: u64, va: u64, length: u64) -> u64 {
    if cr3 == 0 || va == 0 || length < WIN_OFFSETS_BYTES {
        klog!(
            "win_offsets: bad request (cr3={cr3:#x}, va={va:#x}, len={length})"
        );
        return 1;
    }

    let mut raw = [0u8; WIN_OFFSETS_BYTES as usize];

    if guest_memory::read_guest(cr3, va, &mut raw, false).is_err() {
        klog!("win_offsets: unreadable at {va:#x}");
        return 1;
    }

    let mut fields = [0u32; 14];

    for (index, slot) in fields.iter_mut().enumerate() {
        let at = index * 4;
        *slot = u32::from_le_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]]);
    }

    let offsets = kargs::WinOffsets {
        build: fields[0],
        list_blink: fields[1],
        eproc_link: fields[2],
        kproc_dtb: fields[3],
        eproc_pid: fields[4],
        eproc_name: fields[5],
        eproc_peb: fields[6],
        eproc_section_base: fields[7],
        eproc_exit_status: fields[8],
        eproc_thread_list: fields[9],
        eproc_wow64: fields[10],
        eproc_vad_root: fields[11],
        kthread_process: fields[12],
        reserved5: fields[13],
    };

    set_win_offsets_override(&offsets);
    let effective = kargs_win_offsets();

    if offsets.build == 0 {
        klog!(
            "win_offsets: override cleared (effective build={})",
            effective.build
        );
    } else {
        klog!(
            "win_offsets: override build={} pid=0x{:x} kthread=0x{:x}",
            offsets.build,
            offsets.eproc_pid,
            offsets.kthread_process
        );
    }

    0
}

/// 是否使用 1 GiB EPT 页，以及恒等映射覆盖的字节数。
#[cfg(feature = "vmx-ept")]
pub static EPT_1GB_PAGES: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "vmx-ept")]
pub static EPT_COVERAGE: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "vmx-ept")]
#[inline]
pub fn ept_coverage() -> u64 {
    EPT_COVERAGE.load(SeqCst)
}

#[cfg(feature = "vmx-ept")]
#[inline]
pub fn set_ept_coverage(bytes: u64) {
    EPT_COVERAGE.store(bytes, SeqCst);
}

#[cfg(feature = "vmx-ept")]
#[inline]
pub fn ept_1gb_pages() -> bool {
    EPT_1GB_PAGES.load(SeqCst)
}

#[cfg(feature = "vmx-ept")]
#[inline]
pub fn set_ept_1gb_pages(use_1gb: bool) {
    EPT_1GB_PAGES.store(use_1gb, SeqCst);
}

/// Loader-supplied VMCALL key; `0` disables hypercalls.
pub static HYPERCALL_KEY: AtomicU64 = AtomicU64::new(0);

/// Runtime system CR3. Initialized from `KernelArgs.system_cr3`; can be updated
/// by the `SetSystemCr3` hypercall after the guest is already running.
static SYSTEM_CR3: AtomicU64 = AtomicU64::new(0);

/// Loader/user supplied 8-byte opaque value shared through VMCALL.
static EXTRA_DATA: AtomicU64 = AtomicU64::new(0);

pub fn set_hypercall_key(key: u64) {
    HYPERCALL_KEY.store(key, SeqCst);
}

pub fn hypercall_key() -> u64 {
    HYPERCALL_KEY.load(SeqCst)
}

pub fn set_system_cr3(cr3: u64) {
    SYSTEM_CR3.store(cr3 & 0x000F_FFFF_FFFF_F000, SeqCst);
}

pub fn system_cr3() -> u64 {
    let runtime = SYSTEM_CR3.load(SeqCst);
    if runtime != 0 {
        runtime
    } else {
        GLOBAL_ARGS.get().system_cr3 as u64
    }
}

pub fn set_extra_data(value: u64) {
    EXTRA_DATA.store(value, SeqCst);
}

pub fn extra_data() -> u64 {
    EXTRA_DATA.load(SeqCst)
}

pub fn check_features() -> HvResult<()> {
    match Vendor::detect() {
        Vendor::Intel => vmx::check_vmx_features(),
        Vendor::Amd => svm::check_svm_features(),
        Vendor::Other => Err(HvError::UnsupportedCpu),
    }
}

#[inline]
pub fn is_virtualization_enabled() -> bool {
    match Vendor::detect() {
        Vendor::Intel => vmx::is_enabled(),
        Vendor::Amd => svm::is_enabled(),
        Vendor::Other => false,
    }
}

pub fn init_host_page(kargs: &kargs::KernelArgs) -> HvResult<()> {
    let mut page_table = GLOBAL_HOST_PAGE.lock();

    page_table.init()?;
    page_table.map_identity();
    page_table.map_kernel(VirtAddr::new(kargs.system_cr3_virt as u64));

    GLOBAL_HOST_CR3.store(page_table.get_cr3(), SeqCst);

    Ok(())
}

pub fn get_host_cr3() -> u64 {
    GLOBAL_HOST_CR3.load(SeqCst)
}
