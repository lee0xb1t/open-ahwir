#include "hypercall.h"

VOID
NoumenHypercallFlushLogs(
    _In_ UINT64 Key,
    _In_ PVOID Buffer,
    _In_ UINT64 Capacity,
    _Out_ PNOUMEN_VMCALL_RESULT Result
    )
{
    noumen_vmcall_result(
        Key,
        NOUMEN_HYPERCALL_FLUSH_LOGS,
        (UINT64)(ULONG_PTR)Buffer,
        Capacity,
        Result);
}

VOID
NoumenHypercallLoggerInfo(
    _In_ UINT64 Key,
    _Out_ PNOUMEN_VMCALL_RESULT Result
    )
{
    noumen_vmcall_result(Key, NOUMEN_HYPERCALL_LOGGER_INFO, 0, 0, Result);
}

VOID
NoumenHypercallReadSelf(
    _In_ UINT64 Key,
    _In_ UINT64 PageIndex,
    _In_ PVOID Buffer,
    _Out_ PNOUMEN_VMCALL_RESULT Result
    )
{
    noumen_vmcall_result(
        Key,
        NOUMEN_HYPERCALL_READ_SELF,
        PageIndex,
        (UINT64)(ULONG_PTR)Buffer,
        Result);
}

VOID
NoumenHypercallReadSelfEpt(
    _In_ UINT64 Key,
    _In_ UINT64 PageIndex,
    _In_ PVOID Buffer,
    _Out_ PNOUMEN_VMCALL_RESULT Result
    )
{
    noumen_vmcall_result(
        Key,
        NOUMEN_HYPERCALL_READ_SELF_EPT,
        PageIndex,
        (UINT64)(ULONG_PTR)Buffer,
        Result);
}

VOID
NoumenHypercallMemQuery(
    _In_ UINT64 Key,
    _Out_ PNOUMEN_VMCALL_RESULT Result
    )
{
    noumen_vmcall_result(Key, NOUMEN_HYPERCALL_MEM_QUERY, 0, 0, Result);
}

UINT64
NoumenHypercallMemBatch(
    _In_ UINT64 Key,
    _In_ UINT64 Ring,
    _In_ UINT64 RingSize,
    _In_ UINT64 DryRun
    )
{
    return noumen_vmcall3(
        Key,
        NOUMEN_HYPERCALL_MEM_BATCH,
        Ring,
        RingSize,
        DryRun);
}

UINT64
NoumenHypercallMemScan(
    _In_ UINT64 Key,
    _In_ UINT64 Request,
    _In_ UINT64 RequestSize
    )
{
    return noumen_vmcall(Key, NOUMEN_HYPERCALL_MEM_SCAN, Request, RequestSize);
}

VOID
NoumenHypercallMemMap(
    _In_ UINT64 Key,
    _In_ PVOID Buffer,
    _In_ UINT64 Capacity,
    _Out_ PNOUMEN_VMCALL_RESULT Result
    )
{
    noumen_vmcall_result(
        Key,
        NOUMEN_HYPERCALL_MEM_MAP,
        (UINT64)(ULONG_PTR)Buffer,
        Capacity,
        Result);
}

VOID
NoumenHypercallMemStats(
    _In_ UINT64 Key,
    _In_ PVOID Buffer,
    _In_ UINT64 Capacity,
    _Out_ PNOUMEN_VMCALL_RESULT Result
    )
{
    noumen_vmcall_result(
        Key,
        NOUMEN_HYPERCALL_MEM_STATS,
        (UINT64)(ULONG_PTR)Buffer,
        Capacity,
        Result);
}

UINT64
NoumenHypercallPing(
    _In_ UINT64 Key,
    _In_ UINT64 Nonce
    )
{
    return noumen_vmcall(Key, NOUMEN_HYPERCALL_PING, Nonce, 0);
}

UINT64
NoumenHypercallStop(
    _In_ UINT64 Key
    )
{
    //
    // No return-value semantics: on success this CPU is already outside VMX
    // operation and resumes right after the VMCALL (RAX still holds the key).
    //
    return noumen_vmcall(Key, NOUMEN_HYPERCALL_STOP, 0, 0);
}

UINT64
NoumenHypercallHookInstall(
    _In_ UINT64 Key,
    _In_ UINT64 VirtualAddress,
    _In_ UINT64 Kind,
    _In_ UINT64 Handler,
    _In_ UINT64 Trampoline
    )
{
    //
    // 返回值是 hypervisor 的 EPT hook 状态：0 成功，否则是 HookError 编号。
    // 它占用 RAX，而不是 key。Handler 通过 R9、origin trampoline 通过 R10 传入；
    // 四个参数走 `noumen_vmcall4`。旧调用方把 Trampoline 填 0。
    //
    return noumen_vmcall4(
        Key,
        NOUMEN_HYPERCALL_HOOK_INSTALL,
        VirtualAddress,
        Kind,
        Handler,
        Trampoline);
}

UINT64
NoumenHypercallHookRemove(
    _In_ UINT64 Key,
    _In_ UINT64 VirtualAddress
    )
{
    return noumen_vmcall(Key, NOUMEN_HYPERCALL_HOOK_REMOVE, VirtualAddress, 0);
}

UINT64
NoumenHypercallSvmHookInstall(
    _In_ UINT64 Key,
    _In_ UINT64 VirtualAddress,
    _In_ UINT64 Method,
    _In_ UINT64 Kind
    )
{
    // rdx=va, r8=method, r9=kind.
    return noumen_vmcall3(
        Key,
        NOUMEN_HYPERCALL_SVM_HOOK_INSTALL,
        VirtualAddress,
        Method,
        Kind);
}

UINT64
NoumenHypercallSvmHookRemove(
    _In_ UINT64 Key,
    _In_ UINT64 VirtualAddress
    )
{
    return noumen_vmcall(Key, NOUMEN_HYPERCALL_SVM_HOOK_REMOVE, VirtualAddress, 0);
}

UINT64
NoumenHypercallSvmHookInstallNpt(
    _In_ UINT64 Key,
    _In_ UINT64 VirtualAddress,
    _In_ UINT64 Handler,
    _In_ UINT64 Trampoline,
    _In_ UINT64 Kind
    )
{
    return noumen_vmcall4(
        Key,
        NOUMEN_HYPERCALL_SVM_HOOK_INSTALL_NPT,
        VirtualAddress,
        Handler,
        Trampoline,
        Kind);
}

UINT64
NoumenHypercallSvmTfStep(
    _In_ UINT64 Key
    )
{
    return noumen_vmcall(Key, NOUMEN_HYPERCALL_SVM_TF_STEP, 0, 0);
}

UINT64
NoumenHypercallHookRemovePage(
    _In_ UINT64 Key,
    _In_ UINT64 PagePhysicalAddress
    )
{
    return noumen_vmcall(Key, NOUMEN_HYPERCALL_HOOK_REMOVE_PAGE, PagePhysicalAddress & ~0xFFFULL, 0);
}
UINT64
NoumenHypercallHookApply(
    _In_ UINT64 Key
    )
{
    return noumen_vmcall(Key, NOUMEN_HYPERCALL_HOOK_APPLY, 0, 0);
}

UINT64
NoumenHypercallHookRetired(
    _In_ UINT64 Key
    )
{
    return noumen_vmcall(Key, NOUMEN_HYPERCALL_HOOK_RETIRED, 0, 0);
}

UINT64
NoumenHypercallUserBreakpointCommit(
    _In_ UINT64 Key,
    _In_ UINT64 VirtualAddress
    )
{
    return noumen_vmcall(Key, NOUMEN_HYPERCALL_USER_BREAKPOINT_COMMIT, VirtualAddress, 0);
}

UINT64
NoumenHypercallHideSelf(
    _In_ UINT64 Key
) {
    return noumen_vmcall(Key, NOUMEN_HYPERCALL_HIDE_SELF, 0, 0);
}

UINT64
NoumenHypercallSetPhysMemoryRange(
    _In_ UINT64 Key,
    _In_ UINT64 Base,
    _In_ UINT64 Count
    )
{
    return noumen_vmcall(Key, NOUMEN_HYPERCALL_SET_PHYS_MEMORY_RANGE, Base, Count);
}

UINT64
NoumenHypercallSetSystemCr3(
    _In_ UINT64 Key,
    _In_ UINT64 Cr3
    )
{
    return noumen_vmcall(Key, NOUMEN_HYPERCALL_SET_SYSTEM_CR3, Cr3, 0);
}

UINT64
NoumenHypercallGetSystemCr3(
    _In_ UINT64 Key
    )
{
    return noumen_vmcall(Key, NOUMEN_HYPERCALL_GET_SYSTEM_CR3, 0, 0);
}

UINT64
NoumenHypercallGetExtraData(
    _In_ UINT64 Key
    )
{
    return noumen_vmcall(Key, NOUMEN_HYPERCALL_GET_EXTRA_DATA, 0, 0);
}

UINT64
NoumenHypercallSetExtraData(
    _In_ UINT64 Key,
    _In_ UINT64 Value
    )
{
    return noumen_vmcall(Key, NOUMEN_HYPERCALL_SET_EXTRA_DATA, Value, 0);
}

UINT64
NoumenHypercallSetWinOffsets(
    _In_ UINT64 Key,
    _In_ PVOID Offsets,
    _In_ UINT64 Size
    )
{
    return noumen_vmcall(
        Key,
        NOUMEN_HYPERCALL_SET_WIN_OFFSETS,
        (UINT64)(ULONG_PTR)Offsets,
        Size);
}
