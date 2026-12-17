use super::*;
use super::page::write_page_state;
use super::super::state;

#[inline]
pub fn sync(cpu_id: u32, vmx: &mut VmxVcpu) -> bool {
    let generation = GENERATION.load(Ordering::Acquire);
    let Some(applied) = APPLIED.get(cpu_id as usize) else {
        return false;
    };

    if applied.load(Ordering::Acquire) == generation {
        return true;
    }

    sync_slow(cpu_id, vmx, generation)
}

#[cold]
fn sync_slow(
    cpu_id: u32,
    vmx: &mut VmxVcpu,
    generation: u32,
) -> bool {
    let mut table = HOOKS.lock();
    apply_pending_logged(cpu_id, vmx, &mut table, generation)
}

pub(crate) fn bump_generation() -> u32 {
    let generation = GENERATION.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
    crate::arch::x86_64::vmx::state::bump_exit_sync_generation();
    generation
}

/// 某个 vCPU 应用某一代时，只打第一条页状态写入失败日志，避免刷屏。
static LAST_LOGGED: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];

/// 记录一次 `apply_pending` 的页状态写入失败（每个 vCPU 每代只打一次）。
fn note_apply_failure(
    cpu_id: u32,
    generation: u32,
    index: usize,
    page: usize,
    entry: &HookEntry,
    state: PteState,
    error: HookError,
) {
    let Some(logged) = LAST_LOGGED.get(cpu_id as usize) else {
        return;
    };

    if logged.swap(generation, Ordering::AcqRel) == generation {
        return;
    }

    klog!(
        "EPT: vCPU#{cpu_id} gen={generation} page write failed slot={index} page={page} \
         kind={:?} gpa={:#x} state={state:?} err={error:?} (page skipped)",
        entry.kind,
        if page == 0 { entry.page_gpa } else { entry.page2_gpa }
    );
}

fn apply_pending(
    cpu_id: u32,
    vmx: &mut VmxVcpu,
    table: &mut [HookSlot; MAX_HOOKS],
    generation: u32,
) -> Result<(), HookError> {
    let Some(applied) = APPLIED.get(cpu_id as usize) else {
        return Err(HookError::InvalidAddress);
    };

    let applied_value = applied.load(Ordering::Acquire);

    if applied_value >= generation {
        return Ok(());
    }

    let pending_page = vmx.hook_pending.map(|pending| pending.page_gpa);

    // 先 restore retired，再 arm active；同一页可能同时有旧/新记录。
    //
    // 逐页尝试其余记录，但只要有一页失败，就不推进 `APPLIED`：这样本核在
    // 下一次 exit 会重试这一代，而不是带着部分应用的 EPT 视图继续运行。
    // 页面级失败由 `note_apply_failure` 按 vCPU/代限流记录。
    let mut first_error = None;

    for (index, slot) in table.iter().enumerate() {
        let entry = &slot.entry;

        if state::sync_action(entry, applied_value, pending_page) == SyncAction::Restore {
            if let Err(error) = write_page_state(vmx, entry, 0, PteState::RealPassthrough) {
                note_apply_failure(cpu_id, generation, index, 0, entry, PteState::RealPassthrough, error);
                first_error.get_or_insert(error);
            }

            if entry.page_count > 1 {
                if let Err(error) = write_page_state(vmx, entry, 1, PteState::RealPassthrough) {
                    note_apply_failure(cpu_id, generation, index, 1, entry, PteState::RealPassthrough, error);
                    first_error.get_or_insert(error);
                }
            }
        }
    }

    for (index, slot) in table.iter().enumerate() {
        let entry = &slot.entry;

        if state::sync_action(entry, applied_value, pending_page) != SyncAction::Arm {
            continue;
        }

        let (first_state, second_state) = if entry.kind == HookKind::Hide {
            (PteState::HideData, PteState::HideData)
        } else if entry.byte_mode {
            // 字节补丁模式：每个核把自己的 leaf 指向 clean 副本（数据视图）。
            (PteState::CopyDataOnly, PteState::RealPassthrough)
        } else {
            (PteState::RealDataOnly, PteState::CopyExecOnly)
        };

        if let Err(error) = write_page_state(vmx, entry, 0, first_state) {
            note_apply_failure(cpu_id, generation, index, 0, entry, first_state, error);
            first_error.get_or_insert(error);
        }

        if entry.page_count > 1 {
            if let Err(error) = write_page_state(vmx, entry, 1, second_state) {
                note_apply_failure(cpu_id, generation, index, 1, entry, second_state, error);
                first_error.get_or_insert(error);
            }
        }
    }

    if let Some(error) = first_error {
        return Err(error);
    }

    applied.store(generation, Ordering::Release);

    Ok(())
}

pub(crate) fn apply_pending_logged(
    cpu_id: u32,
    vmx: &mut VmxVcpu,
    table: &mut [HookSlot; MAX_HOOKS],
    generation: u32,
) -> bool {
    apply_pending(cpu_id, vmx, table, generation).is_ok()
}
