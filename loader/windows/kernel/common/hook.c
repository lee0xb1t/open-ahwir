#include "common.h"
#include "hypervisor_internal.h"

//
// 目标页在另一个进程里被 probe + 锁页的 hook 记录。MDL 让页保持驻留（PFN
// 不会变化），进程引用让 EPROCESS 在记录释放前不会被回收。
//
#define NOUMEN_MAX_EPT_HOOKS 32

typedef struct _NOUMEN_HOOK_PAGE_RECORD
{
    BOOLEAN InUse;
    ULONG ProcessId;
    UINT64 VirtualAddress;
    UINT64 PagePhysical;
    PMDL Mdl;
    PEPROCESS Process;
} NOUMEN_HOOK_PAGE_RECORD, *PNOUMEN_HOOK_PAGE_RECORD;

static NOUMEN_HOOK_PAGE_RECORD g_EptHookRecords[NOUMEN_MAX_EPT_HOOKS];
static KMUTEX g_EptHookLock;

//
// SVM/NPT byte-patch hooks keep their own locked-page records. They are kept
// separate from the EPT list so the two backends never share teardown state.
//
static NOUMEN_HOOK_PAGE_RECORD g_SvmHookRecords[NOUMEN_MAX_EPT_HOOKS];
static KMUTEX g_SvmHookLock;

//
// 释放一条锁页记录拥有的 MDL 和 EPROCESS 引用。调用方必须先把记录从表中
// 移除或拷贝到栈上，避免在持有记录表锁时执行解锁操作。
//
static
VOID
NoumenHookReleasePageResources(
    _In_opt_ PMDL Mdl,
    _In_opt_ PEPROCESS Process
    )
{
    if (Mdl != NULL) {
        MmUnlockPages(Mdl);
        IoFreeMdl(Mdl);
    }

    if (Process != NULL) {
        ObDereferenceObject(Process);
    }
}


//
// 移除所有已跟踪的 hook（并释放它们锁住的页）。定义在 hypercall 辅助函数
// 之后；Stop 需要在拿 g_HypervisorLock 之前调用它。
//
static
VOID
NoumenEptHooksReleaseAll(
    _In_ BOOLEAN RemoveFromHypervisor
    );

static
VOID
NoumenSvmHooksReleaseAll(
    _In_ BOOLEAN RemoveFromHypervisor
    );

//
// 移除属于某个进程的 hook；由进程退出通知调用，避免已终止的目标继续锁着
// 自己的页。
//
static
VOID
NoumenEptHooksReleasePid(
    _In_ ULONG ProcessId
    );

static
VOID
NoumenEptProcessExitNotify(
    _In_ PEPROCESS Process,
    _In_ HANDLE ProcessId,
    _In_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo
    )
{
    UNREFERENCED_PARAMETER(Process);

    //
    // 进程创建和退出共用这个回调；这里只关心退出。
    // 文档规定回调在 PASSIVE_LEVEL；如果将来在更高 IRQL 运行，就不能拿
    // mutex 或发 VMCALL，此时跳过清理。
    //
    if (CreateInfo != NULL) {
        return;
    }

    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return;
    }

    NoumenEptHooksReleasePid(HandleToUlong(ProcessId));
}


//
// 让每个被虚拟化的核都应用最新一代 hook（与用户断点提交前的按核轮询相同）。
// 移除 proxy hook 后必须跑一遍，否则落后核的 EPT leaf 还指着 proxy 跳转。
//
VOID
_NoumenHookApplyOnAllProcessors(
    VOID
    )
{
    ULONG active = KeQueryActiveProcessorCount(NULL);
    ULONG cpus = g_NoumenHypervisor.SingleCore
        ? 1
        : (g_NoumenHypervisor.CpuCount != 0 ? g_NoumenHypervisor.CpuCount : 1);
    ULONG index;

    if (InterlockedCompareExchange(&g_NoumenHypervisor.State, 0, 0) != NoumenStateRunning) {
        return;
    }

    if (cpus > active) {
        cpus = active;
    }

    for (index = 0; index < cpus; index++) {
        ULONG target = g_NoumenHypervisor.SingleCore
            ? g_NoumenHypervisor.StartProcessor
            : index;
        ULONG selected = 0;
        KAFFINITY affinity = 0;

        if (target >= active) {
            continue;
        }

        if (!NT_SUCCESS(NoumenHypervisorBeginHypercall(target, &affinity, &selected))) {
            continue;
        }

        (VOID)NoumenHypercallHookApply(g_NoumenHypervisor.HypercallKey);

        NoumenHypervisorEndHypercall(affinity);
    }
}


static
PNOUMEN_HOOK_PAGE_RECORD
NoumenEptHookFindRecordLocked(
    _In_ ULONG ProcessId,
    _In_ UINT64 VirtualAddress
    )
{
    ULONG i;

    for (i = 0; i < NOUMEN_MAX_EPT_HOOKS; i++) {
        if (g_EptHookRecords[i].InUse &&
            g_EptHookRecords[i].ProcessId == ProcessId &&
            g_EptHookRecords[i].VirtualAddress == VirtualAddress) {
            return &g_EptHookRecords[i];
        }
    }

    return NULL;
}

static
UINT64
NoumenHypervisorVmcallRemovePage(
    _In_ UINT64 PagePhysical
    )
{
    KAFFINITY previousAffinity;
    NTSTATUS status;
    ULONG cpu;
    UINT64 reply;

    status = NoumenHypervisorBeginHypercall(
        NOUMEN_HYPERCALL_PROCESSOR_ANY,
        &previousAffinity,
        &cpu);

    if (!NT_SUCCESS(status)) {
        return 0;
    }

    reply = NoumenHypercallHookRemovePage(
        g_NoumenHypervisor.HypercallKey,
        PagePhysical);

    NoumenHypervisorEndHypercall(previousAffinity);

    return reply;
}

static
UINT64
NoumenHypervisorVmcallRemove(
    _In_ UINT64 VirtualAddress
    )
{
    KAFFINITY previousAffinity;
    NTSTATUS status;
    ULONG cpu;
    UINT64 reply;

    status = NoumenHypervisorBeginHypercall(
        NOUMEN_HYPERCALL_PROCESSOR_ANY,
        &previousAffinity,
        &cpu);

    if (!NT_SUCCESS(status)) {
        return 0;
    }

    reply = NoumenHypercallHookRemove(
        g_NoumenHypervisor.HypercallKey,
        VirtualAddress);

    NoumenHypervisorEndHypercall(previousAffinity);

    return reply;
}

static
NTSTATUS
NoumenEptHookInstall(
    _In_ UINT64 VirtualAddress,
    _In_ ULONG Kind,
    _In_ ULONG Processor,
    _In_ ULONG ProcessId,
    _In_ UINT64 Handler,
    _In_ UINT64 Trampoline,
    _Out_ PUINT64 Reply,
    _Out_opt_ PULONG ActualProcessor
    )
{
    KAPC_STATE apcState;
    KAFFINITY previousAffinity;
    PEPROCESS process = NULL;
    PMDL mdl = NULL;
    BOOLEAN attached = FALSE;
    BOOLEAN locked = FALSE;
    UINT64 pagePhysical = 0;
    UINT64 reply = 0;
    ULONG cpu = 0;
    ULONG i;
    NTSTATUS status;

    if (ProcessId != 0) {
        status = PsLookupProcessByProcessId(ULongToHandle(ProcessId), &process);

        if (!NT_SUCCESS(status)) {
            return status;
        }

        if (PsGetProcessExitStatus(process) != STATUS_PENDING) {
            status = STATUS_PROCESS_IS_TERMINATING;
            goto Cleanup;
        }

        KeStackAttachProcess(process, &apcState);
        attached = TRUE;

        //
        // 按需换入并锁住目标页。MDL 一直持有到 hook 被移除，这正是页框号在
        // 换出/换入后保持稳定的原因。从页基址开始锁，即使地址未页对齐也只
        // 锁住一个页。
        //
        mdl = IoAllocateMdl(
            (PVOID)(VirtualAddress & ~0xFFFULL),
            PAGE_SIZE,
            FALSE,
            FALSE,
            NULL);

        if (mdl == NULL) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            goto Cleanup;
        }

        __try {
            MmProbeAndLockPages(
                mdl,
                ((VirtualAddress >> 47) & 1) != 0 ? KernelMode : UserMode,
                IoReadAccess);
            locked = TRUE;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            locked = FALSE;
        }

        if (!locked) {
            status = STATUS_ACCESS_VIOLATION;
            goto Cleanup;
        }

        pagePhysical = ((UINT64)MmGetMdlPfnArray(mdl)[0]) << PAGE_SHIFT;
    }

    //
    // 仍处于 attach 状态（r3 地址）。用户断点另外把**锁页得到的物理页**传给
    // hypervisor（复用 Handler 槽位，DetourTrampoline 之外该参数没有别的用途）：
    // KVA shadow 下 attach 拿到的是内核 CR3，用户页未必在它里面映射，靠
    // VMCALL 时刻的 CR3 翻译可能落到别的页上——那会让断点装上了却永远不命中。
    //
    status = NoumenHypervisorBeginHypercall(Processor, &previousAffinity, &cpu);

    if (!NT_SUCCESS(status)) {
        goto Cleanup;
    }

    reply = NoumenHypercallHookInstall(
        g_NoumenHypervisor.HypercallKey,
        VirtualAddress,
        Kind,
        Kind == NOUMEN_HOOK_KIND_USER_BREAKPOINT && pagePhysical != 0
            ? pagePhysical
            : Handler,
        Trampoline);

    NoumenHypervisorEndHypercall(previousAffinity);

    //
    // 用户断点是“字节补丁 + clean 副本”两段式：上面的 VMCALL 只建好副本、
    // 把**本核** leaf 切到 clean 视图；这里按核轮询一次，让每个核都在自己的
    // VM exit 里应用这一代（切到 clean 视图），最后才写 0xCC。
    //
    // 顺序反了（先写 0xCC 再切页）就会出现“某核数据读已经能看到补丁字节”的
    // 窗口。轮询用亲和迁移逐核跑，和 STOP 用的是同一套做法。
    //
    if (Kind == NOUMEN_HOOK_KIND_USER_BREAKPOINT && reply == 0) {
        _NoumenHookApplyOnAllProcessors();
        reply = NoumenHypercallUserBreakpointCommit(g_NoumenHypervisor.HypercallKey, VirtualAddress);
    }

    if (attached) {
        KeUnstackDetachProcess(&apcState);
        attached = FALSE;
    }

    if (reply != 0 || pagePhysical == 0) {
        //
        // hypervisor 拒绝了 hook，或者这是内核地址、不需要跟踪页。两种
        // 情况都没有记录了。
        //
        status = STATUS_SUCCESS;
        goto Cleanup;
    }

    //
    // 进程可能在锁页和 VMCALL 之间退出。退出回调那时还看不到记录，因此
    // 这里主动撤销安装，而不是把 hook 留在一个没人映射的页上。
    //
    if (PsGetProcessExitStatus(process) != STATUS_PENDING) {
        (VOID)NoumenHypervisorVmcallRemove(VirtualAddress);
        status = STATUS_PROCESS_IS_TERMINATING;
        goto Cleanup;
    }

    status = KeWaitForMutexObject(&g_EptHookLock, Executive, KernelMode, FALSE, NULL);

    if (!NT_SUCCESS(status)) {
        (VOID)NoumenHypervisorVmcallRemove(VirtualAddress);
        goto Cleanup;
    }

    for (i = 0; i < NOUMEN_MAX_EPT_HOOKS; i++) {
        if (!g_EptHookRecords[i].InUse) {
            break;
        }
    }

    if (i == NOUMEN_MAX_EPT_HOOKS) {
        KeReleaseMutex(&g_EptHookLock, FALSE);
        (VOID)NoumenHypervisorVmcallRemove(VirtualAddress);
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto Cleanup;
    }

    g_EptHookRecords[i].InUse = TRUE;
    g_EptHookRecords[i].ProcessId = ProcessId;
    g_EptHookRecords[i].VirtualAddress = VirtualAddress;
    g_EptHookRecords[i].PagePhysical = pagePhysical;
    g_EptHookRecords[i].Mdl = mdl;
    g_EptHookRecords[i].Process = process;

    KeReleaseMutex(&g_EptHookLock, FALSE);

    mdl = NULL;
    process = NULL;
    status = STATUS_SUCCESS;

Cleanup:
    if (attached) {
        KeUnstackDetachProcess(&apcState);
    }

    if (mdl != NULL) {
        if (locked) {
            MmUnlockPages(mdl);
        }

        IoFreeMdl(mdl);
    }

    if (process != NULL) {
        ObDereferenceObject(process);
    }

    *Reply = reply;

    if (NT_SUCCESS(status) && ActualProcessor != NULL) {
        *ActualProcessor = cpu;
    }

    return status;
}

static
NTSTATUS
NoumenEptHookRemove(
    _In_ UINT64 VirtualAddress,
    _In_ ULONG Processor,
    _In_ ULONG ProcessId,
    _Out_ PUINT64 Reply,
    _Out_opt_ PULONG ActualProcessor
    )
{
    KAPC_STATE apcState;
    KAFFINITY previousAffinity;
    PEPROCESS process = NULL;
    PMDL mdl = NULL;
    BOOLEAN attached = FALSE;
    UINT64 reply = 0;
    ULONG cpu = 0;
    NTSTATUS status;

    //
    // 先把已跟踪的记录从表里取出，然后在**不持有**注册锁的情况下发
    // hypercall。记录里的进程引用会被复用来 attach，这样两个进程共享同一
    // 虚拟地址时，hypervisor 能按安装时的 CR3 匹配。
    //
    if (NT_SUCCESS(KeWaitForMutexObject(&g_EptHookLock, Executive, KernelMode, FALSE, NULL))) {
        PNOUMEN_HOOK_PAGE_RECORD record =
            NoumenEptHookFindRecordLocked(ProcessId, VirtualAddress);

        if (record != NULL) {
            mdl = record->Mdl;
            process = record->Process;
            record->Mdl = NULL;
            record->Process = NULL;
            record->InUse = FALSE;
        }

        KeReleaseMutex(&g_EptHookLock, FALSE);
    }

    if (process == NULL && ProcessId != 0) {
        //
        // 安装失败，或者 hook 不是通过受跟踪路径创建的，可能没有记录。
        //
        (VOID)PsLookupProcessByProcessId(ULongToHandle(ProcessId), &process);
    }

    if (process != NULL && PsGetProcessExitStatus(process) == STATUS_PENDING) {
        KeStackAttachProcess(process, &apcState);
        attached = TRUE;
    }

    status = NoumenHypervisorBeginHypercall(Processor, &previousAffinity, &cpu);

    if (!NT_SUCCESS(status)) {
        goto Cleanup;
    }

    reply = NoumenHypercallHookRemove(
        g_NoumenHypervisor.HypercallKey,
        VirtualAddress);

    NoumenHypervisorEndHypercall(previousAffinity);

Cleanup:
    if (attached) {
        KeUnstackDetachProcess(&apcState);
    }

    if (process != NULL) {
        ObDereferenceObject(process);
    }

    if (mdl != NULL) {
        MmUnlockPages(mdl);
        IoFreeMdl(mdl);
    }

    *Reply = reply;

    if (NT_SUCCESS(status) && ActualProcessor != NULL) {
        *ActualProcessor = cpu;
    }

    return status;
}

static
VOID
NoumenEptHooksReleaseAll(
    _In_ BOOLEAN RemoveFromHypervisor
    )
{
    NOUMEN_HOOK_PAGE_RECORD records[NOUMEN_MAX_EPT_HOOKS];
    ULONG count = 0;
    ULONG i;

    if (!NT_SUCCESS(KeWaitForMutexObject(&g_EptHookLock, Executive, KernelMode, FALSE, NULL))) {
        return;
    }

    for (i = 0; i < NOUMEN_MAX_EPT_HOOKS; i++) {
        if (g_EptHookRecords[i].InUse) {
            records[count++] = g_EptHookRecords[i];
            RtlZeroMemory(&g_EptHookRecords[i], sizeof(g_EptHookRecords[i]));
        }
    }

    KeReleaseMutex(&g_EptHookLock, FALSE);

    for (i = 0; i < count; i++) {
        if (RemoveFromHypervisor &&
            InterlockedCompareExchange(&g_NoumenHypervisor.State, 0, 0) == NoumenStateRunning) {
            (VOID)NoumenHypervisorVmcallRemovePage(records[i].PagePhysical);
        }

        NoumenHookReleasePageResources(records[i].Mdl, records[i].Process);
    }
}

static
VOID
NoumenEptHooksReleasePid(
    _In_ ULONG ProcessId
    )
{
    NOUMEN_HOOK_PAGE_RECORD record;
    KAFFINITY previousAffinity;
    NTSTATUS status;
    BOOLEAN found;
    ULONG cpu;
    ULONG i;

    //
    // 一次只取一条记录：进程退出回调运行在内核栈上，剩余空间不值得赌，
    // 而记录数量是有上限的。
    //
    for (;;) {
        RtlZeroMemory(&record, sizeof(record));
        found = FALSE;

        if (!NT_SUCCESS(KeWaitForMutexObject(&g_EptHookLock, Executive, KernelMode, FALSE, NULL))) {
            return;
        }

        for (i = 0; i < NOUMEN_MAX_EPT_HOOKS; i++) {
            if (g_EptHookRecords[i].InUse &&
                g_EptHookRecords[i].ProcessId == ProcessId) {
                record = g_EptHookRecords[i];
                RtlZeroMemory(&g_EptHookRecords[i], sizeof(g_EptHookRecords[i]));
                found = TRUE;
                break;
            }
        }

        KeReleaseMutex(&g_EptHookLock, FALSE);

        if (!found) {
            return;
        }

        //
        // 进程正在退出，无法 attach；改为按记录的虚拟地址移除。即使没有
        // CR3 偏好，hypervisor 也能按安装时记录匹配。
        //
        if (InterlockedCompareExchange(&g_NoumenHypervisor.State, 0, 0) == NoumenStateRunning) {
            status = NoumenHypervisorBeginHypercall(
                NOUMEN_HYPERCALL_PROCESSOR_ANY,
                &previousAffinity,
                &cpu);

            if (NT_SUCCESS(status)) {
                (VOID)NoumenHypercallHookRemove(
                    g_NoumenHypervisor.HypercallKey,
                    record.VirtualAddress);

                NoumenHypervisorEndHypercall(previousAffinity);
            }
        }

        NoumenHookReleasePageResources(record.Mdl, record.Process);
    }
}

NTSTATUS
_NoumenHypervisorEptHook(
    _In_ UINT64 VirtualAddress,
    _In_ ULONG Kind,
    _In_ BOOLEAN Remove,
    _In_ ULONG Processor,
    _In_ ULONG ProcessId,
    _In_ UINT64 Handler,
    _In_ UINT64 Trampoline,
    _Out_ PUINT64 Reply,
    _Out_opt_ PULONG ActualProcessor
    )
{
    if (Reply == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    if (Kind > NOUMEN_HOOK_KIND_USER_BREAKPOINT) {
        return STATUS_INVALID_PARAMETER;
    }

    // 硬件断点（kind 0）已不可用：明确返回“不支持”，不要安装。
    if (Kind == NOUMEN_HOOK_KIND_BREAKPOINT) {
        return STATUS_NOT_SUPPORTED;
    }

    *Reply = 0;

    //
    // detour 的 stub/trampoline/handler 位于内核地址空间；用户进程的 CR3
    // 不映射它。隐藏断点和 Hide 没有这个要求。
    //
    if (!Remove &&
        Kind == NOUMEN_HOOK_KIND_DETOUR_INTERNAL &&
        ((VirtualAddress >> 47) & 1) == 0) {
        return STATUS_NOT_SUPPORTED;
    }

    //
    // 用户断点命中后停在 INT3 等 uapp 应答，只有在 CPL3（用户态）执行时才能
    // 保证调试器有机会被调度，因此只接受低半区地址。
    //
    if (!Remove &&
        Kind == NOUMEN_HOOK_KIND_USER_BREAKPOINT &&
        ((VirtualAddress >> 47) & 1) != 0) {
        return STATUS_NOT_SUPPORTED;
    }

    if (Remove) {
        return NoumenEptHookRemove(VirtualAddress, Processor, ProcessId, Reply, ActualProcessor);
    }

    return NoumenEptHookInstall(
        VirtualAddress,
        Kind,
        Processor,
        ProcessId,
        Handler,
        Trampoline,
        Reply,
        ActualProcessor);
}

static BOOLEAN
NoumenSvmHookRecordAdd(
    _In_ ULONG ProcessId,
    _In_ UINT64 VirtualAddress,
    _In_ UINT64 PagePhysical,
    _In_ PMDL Mdl,
    _In_ PEPROCESS Process
    )
{
    ULONG i;

    if (!NT_SUCCESS(KeWaitForMutexObject(&g_SvmHookLock, Executive, KernelMode, FALSE, NULL))) {
        return FALSE;
    }

    for (i = 0; i < NOUMEN_MAX_EPT_HOOKS; i++) {
        if (!g_SvmHookRecords[i].InUse) {
            g_SvmHookRecords[i].InUse = TRUE;
            g_SvmHookRecords[i].ProcessId = ProcessId;
            g_SvmHookRecords[i].VirtualAddress = VirtualAddress;
            g_SvmHookRecords[i].PagePhysical = PagePhysical;
            g_SvmHookRecords[i].Mdl = Mdl;
            g_SvmHookRecords[i].Process = Process;
            KeReleaseMutex(&g_SvmHookLock, FALSE);
            return TRUE;
        }
    }

    KeReleaseMutex(&g_SvmHookLock, FALSE);
    return FALSE;
}

static VOID
NoumenSvmHookRecordRelease(
    _In_ ULONG ProcessId,
    _In_ UINT64 VirtualAddress
    )
{
    ULONG i;

    if (!NT_SUCCESS(KeWaitForMutexObject(&g_SvmHookLock, Executive, KernelMode, FALSE, NULL))) {
        return;
    }

    for (i = 0; i < NOUMEN_MAX_EPT_HOOKS; i++) {
        if (g_SvmHookRecords[i].InUse &&
            g_SvmHookRecords[i].ProcessId == ProcessId &&
            g_SvmHookRecords[i].VirtualAddress == VirtualAddress) {
            PMDL mdl = g_SvmHookRecords[i].Mdl;
            PEPROCESS process = g_SvmHookRecords[i].Process;

            g_SvmHookRecords[i].InUse = FALSE;
            g_SvmHookRecords[i].Mdl = NULL;
            g_SvmHookRecords[i].Process = NULL;
            KeReleaseMutex(&g_SvmHookLock, FALSE);

            NoumenHookReleasePageResources(mdl, process);

            return;
        }
    }

    KeReleaseMutex(&g_SvmHookLock, FALSE);
}

//
// Remove every SVM byte-patch hook and release its locked page. Called from
// Stop before the CPUs leave virtualization, so the remove hypercall still has
// a hypervisor to talk to.
//
static VOID
NoumenSvmHooksReleaseAll(
    _In_ BOOLEAN RemoveFromHypervisor
    )
{
    ULONG i;

    for (i = 0; i < NOUMEN_MAX_EPT_HOOKS; i++) {
        ULONG pid;
        UINT64 va;

        if (!NT_SUCCESS(KeWaitForMutexObject(&g_SvmHookLock, Executive, KernelMode, FALSE, NULL))) {
            return;
        }

        if (!g_SvmHookRecords[i].InUse) {
            KeReleaseMutex(&g_SvmHookLock, FALSE);
            continue;
        }

        pid = g_SvmHookRecords[i].ProcessId;
        va = g_SvmHookRecords[i].VirtualAddress;
        KeReleaseMutex(&g_SvmHookLock, FALSE);

        if (RemoveFromHypervisor) {
            (VOID)NoumenHypercallSvmHookRemove(
                g_NoumenHypervisor.HypercallKey,
                va);
        }

        NoumenSvmHookRecordRelease(pid, va);
    }
}

//
// 打开目标进程并锁住 byte-patch/NPT hook 的目标页，把物理页号编码进 Kind
// 的高位，并把 MDL/EPROCESS 的所有权转交给 SVM 记录表。
//
static
NTSTATUS
NoumenSvmHookLockPage(
    _In_ UINT64 VirtualAddress,
    _In_ ULONG ProcessId,
    _Inout_ PULONG Kind
    )
{
    KAPC_STATE apcState;
    PEPROCESS process = NULL;
    PMDL mdl = NULL;
    UINT64 pagePhysical = 0;
    NTSTATUS status;

    status = PsLookupProcessByProcessId(ULongToHandle(ProcessId), &process);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    KeStackAttachProcess(process, &apcState);

    mdl = IoAllocateMdl(
        (PVOID)(VirtualAddress & ~0xFFFULL),
        PAGE_SIZE,
        FALSE,
        FALSE,
        NULL);

    if (mdl != NULL) {
        __try {
            MmProbeAndLockPages(mdl, UserMode, IoReadAccess);
            pagePhysical = ((UINT64)MmGetMdlPfnArray(mdl)[0]) << PAGE_SHIFT;
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            pagePhysical = 0;
        }
    }

    if (pagePhysical != 0) {
        *Kind |= (ULONG)((pagePhysical >> PAGE_SHIFT) << 8);

        if (!NoumenSvmHookRecordAdd(
                ProcessId,
                VirtualAddress,
                pagePhysical,
                mdl,
                process)) {
            MmUnlockPages(mdl);
            IoFreeMdl(mdl);
            KeUnstackDetachProcess(&apcState);
            ObDereferenceObject(process);
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        // Ownership of the MDL and EPROCESS reference moved to the record.
        mdl = NULL;
        process = NULL;
    }

    if (mdl != NULL) {
        if (pagePhysical != 0) {
            MmUnlockPages(mdl);
        }

        IoFreeMdl(mdl);
    }

    KeUnstackDetachProcess(&apcState);

    if (process != NULL) {
        ObDereferenceObject(process);
    }

    return STATUS_SUCCESS;
}

NTSTATUS
_NoumenHypervisorSvmHook(
    _In_ UINT64 VirtualAddress,
    _In_ UINT64 Handler,
    _In_ UINT64 Trampoline,
    _In_ ULONG Method,
    _In_ ULONG Kind,
    _In_ BOOLEAN Remove,
    _In_ ULONG Processor,
    _In_ ULONG ProcessId,
    _Out_ PUINT64 Reply,
    _Out_opt_ PULONG ActualProcessor
    )
{
    KAFFINITY previousAffinity;
    ULONG cpu = 0;
    UINT64 reply = 0;
    NTSTATUS status;

    if (Reply == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    if (Method > NOUMEN_SVM_METHOD_NPT_HOOK ||
        Kind > NOUMEN_HOOK_KIND_USER_BREAKPOINT) {
        return STATUS_INVALID_PARAMETER;
    }

    *Reply = 0;

    // A user breakpoint installed as a real-page byte patch must use the
    // driver-locked physical page: under KVA shadow the CR3 at VMCALL is the
    // kernel CR3 and the user page may not be mapped there. Encode the PFN in
    // the high bits of Kind (Kind itself stays in the low byte).
    //
    if (!Remove &&
        (Method == NOUMEN_SVM_METHOD_BYTE_PATCH ||
         Method == NOUMEN_SVM_METHOD_NPT_HOOK) &&
        ProcessId != 0) {
        status = NoumenSvmHookLockPage(VirtualAddress, ProcessId, &Kind);

        if (!NT_SUCCESS(status)) {
            return status;
        }
    }

    status = NoumenHypervisorBeginHypercall(Processor, &previousAffinity, &cpu);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    if (Remove) {
        reply = NoumenHypercallSvmHookRemove(
            g_NoumenHypervisor.HypercallKey,
            VirtualAddress);

        if (reply == 0) {
            NoumenSvmHookRecordRelease(ProcessId, VirtualAddress);
        }
    } else if (Method == NOUMEN_SVM_METHOD_NPT_HOOK) {
        if (Handler == 0 || Trampoline == 0) {
            NoumenHypervisorEndHypercall(previousAffinity);
            return STATUS_INVALID_PARAMETER;
        }

        reply = NoumenHypercallSvmHookInstallNpt(
            g_NoumenHypervisor.HypercallKey,
            VirtualAddress,
            Handler,
            Trampoline,
            Kind);
    } else {
        reply = NoumenHypercallSvmHookInstall(
            g_NoumenHypervisor.HypercallKey,
            VirtualAddress,
            Method,
            Kind);
    }

    NoumenHypervisorEndHypercall(previousAffinity);

    *Reply = reply;

    if (ActualProcessor != NULL) {
        *ActualProcessor = cpu;
    }

    return STATUS_SUCCESS;
}



//
// Hook 模块生命周期：由 hypervisor.c 在初始化、Stop 和驱动卸载时调用。
//

VOID
NoumenHookInitialize(
    VOID
    )
{
    KeInitializeMutex(&g_EptHookLock, 0);
    KeInitializeMutex(&g_SvmHookLock, 0);

    RtlZeroMemory(g_EptHookRecords, sizeof(g_EptHookRecords));

    //
    // 目标进程可能在页被锁住并 hook 期间退出。回调会移除 hook 并解锁 MDL。
    // 不满足 notify-routine 节要求的驱动可能注册失败；此时 Stop/卸载仍会
    // 清理 hook。kdmapper 手动映射版不注册该回调。
    //
#if NOUMEN_ENABLE_PROCESS_NOTIFY
    (VOID)PsSetCreateProcessNotifyRoutineEx(NoumenEptProcessExitNotify, FALSE);
#endif
}

//
// Stop 之前摘掉所有已跟踪的 hook 并释放锁页资源。顺序与既有实现保持一致：
// 具体函数 hook（NtCreateFile/proxy）由驱动 hook 模块先行释放，这里释放通用
// SVM/EPT hook。
//
VOID
NoumenHookReleaseAll(
    _In_ BOOLEAN RemoveFromHypervisor
    )
{
    NoumenSvmHooksReleaseAll(RemoveFromHypervisor);
    NoumenEptHooksReleaseAll(RemoveFromHypervisor);
}

//
// 通用 hook 模块兜底清理：注销进程退出回调并释放 EPT 锁页记录。具体函数
// hook（NtCreateFile/proxy/origin/trampoline）由驱动 hook 模块清理。
//
VOID
NoumenHookCleanup(
    VOID
    )
{
#if NOUMEN_ENABLE_PROCESS_NOTIFY
    (VOID)PsSetCreateProcessNotifyRoutineEx(NoumenEptProcessExitNotify, TRUE);
#endif

    NoumenEptHooksReleaseAll(FALSE);
}

//
// NoumenHook 公共接口：按 kind 拆分的安装函数和统一移除函数。
//
// 公共函数统一调用内部后端入口 _NoumenHypervisorEptHook；以后 SVM hook 支持后，
// 在内部入口补充分发即可，公共函数签名不变。
//

static
NTSTATUS
NoumenHookCallEpt(
    _In_ UINT64 VirtualAddress,
    _In_ ULONG Kind,
    _In_ BOOLEAN Remove,
    _In_ ULONG ProcessId,
    _In_ ULONG Processor,
    _In_ UINT64 Handler,
    _In_ UINT64 Trampoline,
    _Out_ PNOUMEN_HOOK_RESULT Result
    )
{
    UINT64 reply = 0;
    ULONG actualProcessor = 0;
    NTSTATUS status;

    if (Result == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    RtlZeroMemory(Result, sizeof(*Result));

    status = _NoumenHypervisorEptHook(
        VirtualAddress,
        Kind,
        Remove,
        Processor,
        ProcessId,
        Handler,
        Trampoline,
        &reply,
        &actualProcessor);

    if (NT_SUCCESS(status)) {
        Result->Reply = reply;
        Result->Processor = actualProcessor;
        Result->Reserved = 0;
    }

    return status;
}

NTSTATUS
NoumenHookInstallDetourInternal(
    _In_ UINT64 VirtualAddress,
    _In_ ULONG Processor,
    _Out_ PNOUMEN_HOOK_RESULT Result
    )
{
    return NoumenHookCallEpt(
        VirtualAddress,
        NOUMEN_HOOK_KIND_DETOUR_INTERNAL,
        FALSE,
        0,
        Processor,
        0,
        0,
        Result);
}

NTSTATUS
NoumenHookInstallHide(
    _In_ UINT64 VirtualAddress,
    _In_ ULONG ProcessId,
    _In_ ULONG Processor,
    _Out_ PNOUMEN_HOOK_RESULT Result
    )
{
    return NoumenHookCallEpt(
        VirtualAddress,
        NOUMEN_HOOK_KIND_HIDE,
        FALSE,
        ProcessId,
        Processor,
        0,
        0,
        Result);
}

NTSTATUS
NoumenHookInstallDetourTrampoline(
    _In_ UINT64 VirtualAddress,
    _In_ NOUMEN_HOOK_HANDLER Handler,
    _In_ NOUMEN_HOOK_TRAMPOLINE Trampoline,
    _In_ ULONG Processor,
    _Out_ PNOUMEN_HOOK_RESULT Result
    )
{
    NTSTATUS status;

    status = NoumenHookCallEpt(
        VirtualAddress,
        NOUMEN_HOOK_KIND_DETOUR_TRAMPOLINE,
        FALSE,
        0,
        Processor,
        (UINT64)(ULONG_PTR)Handler,
        (UINT64)(ULONG_PTR)Trampoline,
        Result);

    if (Result != NULL && NT_SUCCESS(status) && Result->Reply == 0) {
        Result->OriginalFunction =
            (NOUMEN_HOOK_ORIGINAL_FUNCTION)(ULONG_PTR)Trampoline;
    }

    return status;
}

NTSTATUS
NoumenHookInstallUserBreakpoint(
    _In_ UINT64 VirtualAddress,
    _In_ ULONG ProcessId,
    _In_ ULONG Processor,
    _Out_ PNOUMEN_HOOK_RESULT Result
    )
{
    return NoumenHookCallEpt(
        VirtualAddress,
        NOUMEN_HOOK_KIND_USER_BREAKPOINT,
        FALSE,
        ProcessId,
        Processor,
        0,
        0,
        Result);
}

NTSTATUS
NoumenHookRemove(
    _In_ UINT64 VirtualAddress,
    _In_ ULONG ProcessId,
    _In_ ULONG Processor,
    _Out_ PNOUMEN_HOOK_RESULT Result
    )
{
    return NoumenHookCallEpt(
        VirtualAddress,
        NOUMEN_HOOK_KIND_DETOUR_INTERNAL,
        TRUE,
        ProcessId,
        Processor,
        0,
        0,
        Result);
}
