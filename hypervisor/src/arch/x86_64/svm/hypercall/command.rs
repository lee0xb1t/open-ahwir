use crate::arch::x86_64::{
    guest_context::GuestContext, hypercall::Hypercall, vcpu::Vcpu,
};

use super::diag;
#[cfg(feature = "svm-npt")]
use super::{hook, mem, wait};

pub(super) fn dispatch(vcpu: &mut Vcpu, ctx: &mut GuestContext, command: Hypercall) {
    let svm = vcpu.backend.as_svm_mut();

    match command {
        #[cfg(feature = "svm-npt")]
        Hypercall::HookInstall => hook::install(svm, ctx),
        #[cfg(feature = "svm-npt")]
        Hypercall::SvmHookInstall => hook::install_method(svm, ctx),
        #[cfg(feature = "svm-npt")]
        Hypercall::SvmHookRemove | Hypercall::HookRemove => hook::remove(svm, ctx),
        #[cfg(feature = "svm-npt")]
        Hypercall::SvmHookInstallNpt => hook::install_npt(svm, ctx),
        #[cfg(feature = "svm-npt")]
        Hypercall::HookRemovePage => hook::remove_page(svm, ctx),
        #[cfg(feature = "svm-npt")]
        Hypercall::UserBreakpointOneshot => hook::oneshot(ctx),
        #[cfg(feature = "svm-npt")]
        Hypercall::UserBreakpointCommit => hook::commit(ctx),
        #[cfg(feature = "svm-npt")]
        Hypercall::HookApply | Hypercall::HookHit => ctx.rax = 0,
        #[cfg(feature = "svm-npt")]
        Hypercall::HideSelf => diag::hide_self(svm, ctx),
        #[cfg(feature = "svm-npt")]
        Hypercall::ReadSelf => diag::read_self(svm, ctx, false),
        #[cfg(feature = "svm-npt")]
        Hypercall::ReadSelfEpt => diag::read_self(svm, ctx, true),
        #[cfg(feature = "svm-npt")]
        Hypercall::UserBreakpointWaitList
        | Hypercall::UserBreakpointWaitReply
        | Hypercall::UserBreakpointWaitTimeout
        | Hypercall::UserBreakpointWaitSetReg
        | Hypercall::UserBreakpointWaitFilter
        | Hypercall::UserBreakpointWaitCancel => wait::dispatch(svm, ctx, command),
        #[cfg(feature = "svm-npt")]
        Hypercall::MemQuery
        | Hypercall::MemBatch
        | Hypercall::MemMap
        | Hypercall::MemStats
        | Hypercall::MemScan
        | Hypercall::SetPhysMemoryRange => mem::dispatch(svm, ctx, command),
        Hypercall::SetSystemCr3 => {
            let cr3 = ctx.rdx & 0x000F_FFFF_FFFF_F000;

            if cr3 == 0 {
                ctx.rax = 1;
            } else {
                crate::hv::set_system_cr3(cr3);
                ctx.rax = 0;
            }
        }
        Hypercall::GetSystemCr3 => {
            ctx.rax = crate::hv::system_cr3();
        }
        Hypercall::GetExtraData => {
            ctx.rax = crate::hv::extra_data();
        }
        Hypercall::SetExtraData => {
            crate::hv::set_extra_data(ctx.rdx);
            ctx.rax = 0;
        }
        Hypercall::SetWinOffsets => {
            ctx.rax = crate::hv::set_win_offsets_from_guest(
                svm.vmcb.save.cr3,
                ctx.rdx,
                ctx.r8,
            );
        }
        Hypercall::GetRuntimeState => diag::runtime_state(svm, ctx),
        #[cfg(feature = "buffer-log")]
        Hypercall::LoggerInfo => diag::logger_info(ctx),
        #[cfg(feature = "buffer-log")]
        Hypercall::FlushLogs => diag::flush_logs(svm, ctx),
        _ => ctx.rax = 3,
    }
}
