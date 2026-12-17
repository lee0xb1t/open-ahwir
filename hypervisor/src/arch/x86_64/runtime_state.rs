//! Snapshot of runtime statistics exposed through VMCALL.
//!
//! The structure is intentionally fixed-layout and versioned so the loader can
//! inspect allocator, HideSelf, hook, and vCPU state without parsing logs.

use crate::arch::x86_64::{
    memory, vcpu::Vcpu,
};

#[cfg(feature = "vmx-ept")]
use crate::arch::x86_64::vmx;
use crate::arch::x86_64::vmx::state::VmxVcpu;
use crate::arch::x86_64::svm::state::SvmVcpu;

pub const VERSION: u32 = 1;
pub const BACKEND_VMX: u32 = 1;
pub const BACKEND_SVM: u32 = 2;
#[cfg(any(feature = "vmx-ept", feature = "svm-npt"))]
pub const VMM_MODE_1GB: u32 = 1;
#[cfg(any(feature = "vmx-ept", feature = "svm-npt"))]
pub const VMM_MODE_2MB: u32 = 2;

pub const FEATURE_VMX_EPT: u32 = 1 << 0;
pub const FEATURE_SVM_NPT: u32 = 1 << 1;
pub const FEATURE_NATIVE_BP: u32 = 1 << 2;
pub const FEATURE_BUFFER_LOG: u32 = 1 << 3;
pub const FEATURE_MEM: u32 = 1 << 4;
pub const FEATURE_HYPERVISOR_MSR: u32 = 1 << 5;
pub const FEATURE_PANIC_DETAIL: u32 = 1 << 6;
pub const FEATURE_SERIAL_CONSOLE: u32 = 1 << 7;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct RuntimeState {
    pub version: u32,
    pub size: u32,
    pub backend: u32,
    pub features: u32,
    pub cpu_id: u32,
    pub cpu_count: u32,
    pub page_pool_total: u32,
    pub page_pool_used: u32,
    pub page_pool_free: u32,
    pub kernel_image_pages: u32,
    pub hide_self_generation: u32,
    pub hide_self_pages: u32,
    pub hook_generation: u32,
    pub hook_active: u32,
    pub vmm_table_pages: u32,
    pub vmm_mode: u32,
    pub reserved: [u64; 8],
}

const _: () = assert!(core::mem::size_of::<RuntimeState>() == 128);

impl RuntimeState {
    fn base(cpu_id: u32) -> Self {
        let args = crate::hv::GLOBAL_ARGS.get();
        let pool = memory::pool_stats();

        Self {
            version: VERSION,
            size: core::mem::size_of::<Self>() as u32,
            backend: 0,
            features: features(),
            cpu_id,
            cpu_count: args.num_cpus as u32,
            page_pool_total: pool.total_pages,
            page_pool_used: pool.used_pages,
            page_pool_free: pool.free_pages,
            kernel_image_pages: args.kernel_pfn_count,
            ..Self::default()
        }
    }

    pub fn capture(vcpu: &Vcpu) -> Self {
        match &vcpu.backend {
            crate::arch::x86_64::vcpu::Backend::Vmx(vmx_vcpu) => {
                Self::capture_vmx(vmx_vcpu, vcpu.cpu_id)
            }
            crate::arch::x86_64::vcpu::Backend::Svm(svm_vcpu) => {
                Self::capture_svm(svm_vcpu)
            }
        }
    }

    #[cfg(feature = "vmx-ept")]
    pub fn capture_vmx(vcpu: &VmxVcpu, cpu_id: u32) -> Self {
        let mut state = Self::base(cpu_id);
        state.backend = BACKEND_VMX;
        state.hide_self_generation = vcpu.hide_self_generation;
        state.hide_self_pages = vcpu.hide_self_pages;
        state.vmm_table_pages = vcpu.ept.pdpt_used();
        state.vmm_mode = if crate::hv::ept_1gb_pages() {
            VMM_MODE_1GB
        } else {
            VMM_MODE_2MB
        };
        state.hook_generation = vmx::ept::hook::current_generation();
        state.hook_active = vmx::ept::hook::active_count();
        state
    }

    #[cfg(not(feature = "vmx-ept"))]
    pub fn capture_vmx(_vcpu: &VmxVcpu, cpu_id: u32) -> Self {
        let mut state = Self::base(cpu_id);
        state.backend = BACKEND_VMX;
        state
    }

    #[cfg(feature = "svm-npt")]
    pub fn capture_svm(vcpu: &SvmVcpu) -> Self {
        let mut state = Self::base(vcpu.cpu_id);
        state.backend = BACKEND_SVM;
        state.hide_self_generation = vcpu.hide_self_generation;
        state.hide_self_pages = vcpu.hide_self_pages;
        state.vmm_table_pages = vcpu.npt.used();
        state.vmm_mode = if vcpu.npt.use_1gb() {
            VMM_MODE_1GB
        } else {
            VMM_MODE_2MB
        };
        state.hook_generation = crate::arch::x86_64::svm::npt::hook::current_generation();
        state.hook_active = crate::arch::x86_64::svm::npt::hook::active_count();
        state
    }

    #[cfg(not(feature = "svm-npt"))]
    pub fn capture_svm(_vcpu: &SvmVcpu) -> Self {
        let mut state = Self::base(0);
        state.backend = BACKEND_SVM;
        state
    }
}

fn features() -> u32 {
    let mut value = 0u32;

    if cfg!(feature = "vmx-ept") {
        value |= FEATURE_VMX_EPT;
    }
    if cfg!(feature = "svm-npt") {
        value |= FEATURE_SVM_NPT;
    }
    if cfg!(feature = "native-bp") {
        value |= FEATURE_NATIVE_BP;
    }
    if cfg!(feature = "buffer-log") {
        value |= FEATURE_BUFFER_LOG;
    }
    if cfg!(feature = "mem") {
        value |= FEATURE_MEM;
    }
    if cfg!(feature = "hypervisor-msr") {
        value |= FEATURE_HYPERVISOR_MSR;
    }
    if cfg!(feature = "panic-detail") {
        value |= FEATURE_PANIC_DETAIL;
    }
    if cfg!(feature = "serial-console") {
        value |= FEATURE_SERIAL_CONSOLE;
    }

    value
}
