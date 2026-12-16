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
// ---- NtCreateFile hooks --------------------------------------------------
//
// 两条路径共用下面的命中日志，但执行模型不同：
//
// 1) SVM 命令 14（0x3A）：“影子页 INT3 + trampoline”。驱动分配一页
//    NonPagedPool，hypervisor 写入“保存寄存器 → call handler → 执行被覆盖的
//    原指令 → 跳回 NtCreateFile+stolen”；handler 只记录，原函数在 trampoline
//    里继续执行。
//
//    legacy handler（NoumenNtCreateFileLegacyHandler，guest 内核代码）
//        ↑ call
//    NonPagedPool trampoline
//
// 2) VMX EPT DetourTrampoline：代理见下面的 NOUMEN_EPT_PROXY_STATE。
//    驱动提供 proxy 和 origin 页，proxy 调 origin 执行原函数并透传返回值。
//
// SVM trampoline 必须是 guest 可执行的非分页内存：安装时分配，之后复用。
// **不能**在移除 hook 时立刻释放——其它 vCPU 可能还在里面执行 handler 或跳回
// 指令。释放时机见 `NoumenNtCreateFileRelease`。VMX origin 的释放时机见
// `NoumenEptProxyHookRemove`。
//
#define NOUMEN_NTCF_LOG_CAPACITY 64

typedef struct _NOUMEN_NTCF_STATE
{
    BOOLEAN Installed;
    UINT64 Address;
    UINT64 Trampoline;
} NOUMEN_NTCF_STATE, *PNOUMEN_NTCF_STATE;

static NOUMEN_NTCF_STATE g_Ntcf;
static KMUTEX g_NtcfStateLock;

//
// 命中日志：64 条环形缓冲。handler 在 guest 内核里用自旋锁写，IOCTL 读快照。
// 缓冲区在驱动加载时分配（约 20 KiB）；分配失败只会让安装返回
// STATUS_INSUFFICIENT_RESOURCES，其它命令照常工作。
//
static PNOUMEN_NT_CREATE_FILE_LOG g_NtcfLog;
static KSPIN_LOCK g_NtcfLogLock;
static volatile LONG64 g_NtcfSequence;

//
// ---- NtCreateFile EPT proxy（VMX DetourTrampoline）-----------------------
//
// 和命令 14 的 SVM/NPT 版本不同，这条路径不改真实页、也不用 0xCC：
//
//   目标页 fake 副本入口：jmp NoumenNtCreateFileHandler（proxy）
//   proxy：记录参数 → call g_Ept.Origin → 把返回值原样返回
//   g_Ept.Origin（NonPagedPool 页，数据读全 0、执行走真实页）：
//       被覆盖的原函数指令 + jmp NtCreateFile+stolen
//
// 页由驱动分配并保存 base VA；unhook 时先恢复入口、等所有核 retire，再等
// 在 origin 里的调用全部退出（InFlight），最后释放。
//

typedef
NTSTATUS
(NTAPI *NOUMEN_NTCF_ORIGIN)(
    _Out_ PHANDLE FileHandle,
    _In_ ULONG DesiredAccess,
    _In_opt_ POBJECT_ATTRIBUTES ObjectAttributes,
    _Out_ PIO_STATUS_BLOCK IoStatusBlock,
    _In_opt_ PLARGE_INTEGER AllocationSize,
    _In_ ULONG FileAttributes,
    _In_ ULONG ShareAccess,
    _In_ ULONG CreateDisposition,
    _In_ ULONG CreateOptions,
    _In_opt_ PVOID EaBuffer,
    _In_ ULONG EaLength
    );

typedef struct _NOUMEN_EPT_PROXY_STATE
{
    volatile LONG InFlight;
    volatile LONG Busy;
    volatile LONG Closing;
    BOOLEAN Installed;
    BOOLEAN OriginHidden;
    BOOLEAN Stale;
    UINT64 Target;
    UINT64 Proxy;
    UINT64 Origin;
    UINT64 OriginRaw;
} NOUMEN_EPT_PROXY_STATE, *PNOUMEN_EPT_PROXY_STATE;

static NOUMEN_EPT_PROXY_STATE g_Ept;
static KMUTEX g_EptLock;

__declspec(guard(nocf))
static
NTSTATUS
NTAPI
NoumenNtCreateFileHandler(
    _Out_ PHANDLE FileHandle,
    _In_ ULONG DesiredAccess,
    _In_opt_ POBJECT_ATTRIBUTES ObjectAttributes,
    _Out_ PIO_STATUS_BLOCK IoStatusBlock,
    _In_opt_ PLARGE_INTEGER AllocationSize,
    _In_ ULONG FileAttributes,
    _In_ ULONG ShareAccess,
    _In_ ULONG CreateDisposition,
    _In_ ULONG CreateOptions,
    _In_opt_ PVOID EaBuffer,
    _In_ ULONG EaLength
    );

static
NTSTATUS
NoumenEptProxyHookInstall(
    _In_ UINT64 VirtualAddress,
    _In_ ULONG Processor,
    _Out_ PUINT64 Reply,
    _Out_opt_ PULONG ActualProcessor
    );

static
NTSTATUS
NoumenEptProxyHookRemove(
    _In_ UINT64 VirtualAddress,
    _In_ ULONG Processor,
    _Out_ PUINT64 Reply,
    _Out_opt_ PULONG ActualProcessor
    );

static
VOID
NoumenEptProxyRelease(
    _In_ BOOLEAN RemoveFromHypervisor
    );

static
VOID
NoumenNtCreateFileRelease(
    _In_ BOOLEAN RemoveFromHypervisor
    );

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
// 驱动自用的内核 VA hook 安装/移除：不做 MDL 锁页，也不登记 r3 记录。
// origin 页和 NtCreateFile 本身都是内核地址，只需要处理器选择 + VMCALL。
//
static
NTSTATUS
NoumenEptKernelHook(
    _In_ UINT64 VirtualAddress,
    _In_ ULONG Kind,
    _In_ UINT64 Handler,
    _In_ UINT64 Trampoline,
    _In_ ULONG Processor,
    _Out_ PUINT64 Reply,
    _Out_opt_ PULONG ActualProcessor
    )
{
    KAFFINITY previousAffinity;
    ULONG cpu = 0;
    NTSTATUS status;

    status = NoumenHypervisorBeginHypercall(Processor, &previousAffinity, &cpu);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    *Reply = NoumenHypercallHookInstall(
        g_NoumenHypervisor.HypercallKey,
        VirtualAddress,
        Kind,
        Handler,
        Trampoline);

    NoumenHypervisorEndHypercall(previousAffinity);

    if (ActualProcessor != NULL) {
        *ActualProcessor = cpu;
    }

    return STATUS_SUCCESS;
}

static
NTSTATUS
NoumenEptKernelUnhook(
    _In_ UINT64 VirtualAddress,
    _In_ ULONG Processor,
    _Out_ PUINT64 Reply,
    _Out_opt_ PULONG ActualProcessor
    )
{
    KAFFINITY previousAffinity;
    ULONG cpu = 0;
    NTSTATUS status;

    status = NoumenHypervisorBeginHypercall(Processor, &previousAffinity, &cpu);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    *Reply = NoumenHypercallHookRemove(
        g_NoumenHypervisor.HypercallKey,
        VirtualAddress);

    NoumenHypervisorEndHypercall(previousAffinity);

    if (ActualProcessor != NULL) {
        *ActualProcessor = cpu;
    }

    return STATUS_SUCCESS;
}

//
// 让每个被虚拟化的核都应用最新一代 hook（与用户断点提交前的按核轮询相同）。
// 移除 proxy hook 后必须跑一遍，否则落后核的 EPT leaf 还指着 proxy 跳转。
//
static
VOID
NoumenEptApplyOnAllProcessors(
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

//
// 轮询 HOOK_RETIRED：所有 online vCPU 都应用/retire 了当前代才返回 TRUE。
// hypervisor 已经停止时没有 EPT 视图可恢复，直接返回 TRUE。
//
static
BOOLEAN
NoumenEptWaitRetired(
    _In_ ULONG TimeoutMs
    )
{
    ULONG elapsed;

    for (elapsed = 0; elapsed < TimeoutMs; elapsed++) {
        KAFFINITY previousAffinity;
        ULONG cpu = 0;
        UINT64 retired;

        if (InterlockedCompareExchange(&g_NoumenHypervisor.State, 0, 0) != NoumenStateRunning) {
            return TRUE;
        }

        if (!NT_SUCCESS(
                NoumenHypervisorBeginHypercall(
                    NOUMEN_HYPERCALL_PROCESSOR_ANY,
                    &previousAffinity,
                    &cpu))) {
            KeStallExecutionProcessor(1000);
            continue;
        }

        retired = NoumenHypercallHookRetired(g_NoumenHypervisor.HypercallKey);

        NoumenHypervisorEndHypercall(previousAffinity);

        if (retired != 0) {
            return TRUE;
        }

        KeStallExecutionProcessor(1000);
    }

    return FALSE;
}

//
// 等所有已经进入 origin 的调用退出。proxy 在入口 InterlockedIncrement、
// 原函数返回后 Decrement；remove 先摘掉目标页入口，不会再有新调用进来。
//
static
BOOLEAN
NoumenEptWaitQuiescent(
    _In_ ULONG TimeoutMs
    )
{
    LARGE_INTEGER interval;
    ULONG elapsed;

    interval.QuadPart = -10000; // 1 ms

    for (elapsed = 0; elapsed < TimeoutMs; elapsed++) {
        if (InterlockedCompareExchange(&g_Ept.InFlight, 0, 0) == 0) {
            return TRUE;
        }

        if (KeGetCurrentIrql() == PASSIVE_LEVEL) {
            KeDelayExecutionThread(KernelMode, FALSE, &interval);
        } else {
            KeStallExecutionProcessor(1000);
        }
    }

    return InterlockedCompareExchange(&g_Ept.InFlight, 0, 0) == 0;
}

//
// 这条 proxy 路径只实现 VMX（EPT DetourTrampoline）。SVM 的 NtCreateFile
// 仍然走命令 14 的 0x3A trampoline；在 AMD 上误点 EPT 面板时明确报错，
// 而不是装一个没有 origin 的跳转。
//
static
BOOLEAN
NoumenEptProxySupported(
    VOID
    )
{
    int regs[4];

    __cpuid(regs, 0);

    // "GenuineIntel": EBX/EDX/ECX = "Genu"/"ineI"/"ntel".
    return regs[1] == 0x756E6547 &&
        regs[3] == 0x49656E69 &&
        regs[2] == 0x6C65746E;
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
        0);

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
        NoumenEptApplyOnAllProcessors();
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
NoumenHypervisorEptHook(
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
    UNREFERENCED_PARAMETER(Trampoline);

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

    //
    // DETOUR_TRAMPOLINE 是驱动自有的 NtCreateFile proxy：proxy 和 origin 页
    // 都由驱动提供，uapp 不再填 handler VA。安装/移除完全走这里。
    //
    if (Kind == NOUMEN_HOOK_KIND_DETOUR_TRAMPOLINE) {
        if (Remove) {
            return NoumenEptProxyHookRemove(
                VirtualAddress,
                Processor,
                Reply,
                ActualProcessor);
        }

        return NoumenEptProxyHookInstall(
            VirtualAddress,
            Processor,
            Reply,
            ActualProcessor);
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
NoumenHypervisorSvmHook(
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
// ---- NtCreateFile NPT hook（实现） ---------------------------------------
//
// 顺序：日志/状态 → handler（guest 内核代码）→ trampoline 分配 →
// 安装/移除 → 读日志。
//

static
VOID
NoumenNtCreateFileResetLog(
    VOID
    )
{
    KIRQL oldIrql;

    if (g_NtcfLog == NULL) {
        return;
    }

    KeAcquireSpinLock(&g_NtcfLogLock, &oldIrql);

    RtlZeroMemory(
        g_NtcfLog,
        sizeof(NOUMEN_NT_CREATE_FILE_LOG) * NOUMEN_NTCF_LOG_CAPACITY);
    g_NtcfSequence = 0;

    KeReleaseSpinLock(&g_NtcfLogLock, oldIrql);
}

//
// handler 的栈参数偏移。trampoline（hypervisor 侧
// `src/arch/x86_64/svm/hook.rs::install_npt`）在 `call handler` 之前压入 15 个
// 通用寄存器：
//
//     push rax rcx rdx rbx rbp rsi rdi   ; 7 个
//     push r8 .. r15                     ; 8 个
//     mov  rax, handler
//     call rax
//
// 所以 handler 入口的 rsp = NtCreateFile 入口的 rsp - 0x78 - 8，RCX/RDX/R8/R9
// 仍然是原来的 4 个参数，而**栈上参数整体比标准位置高 0x80**：
//
//     handler rsp + 0xA8 -> AllocationSize      （第 5 个）
//     handler rsp + 0xB0 -> FileAttributes      （第 6 个）
//     handler rsp + 0xB8 -> ShareAccess         （第 7 个）
//     handler rsp + 0xC0 -> CreateDisposition   （第 8 个）
//     handler rsp + 0xC8 -> CreateOptions       （第 9 个）
//
// `_AddressOfReturnAddress()` 就是 handler 入口的 rsp，所以下面的宏读到的
// 正是原来的栈参数。trampoline 随后恢复全部寄存器并执行被覆盖的原指令，
// 因此 handler 可以写成普通 x64 函数（volatile XMM 允许被破坏——任何函数
// 调用都会这样）。
//
// 改 trampoline 的寄存器保存序列时，必须同步修改这里。
//
#define NOUMEN_NTCF_STACK_ARG(Offset) \
    (*(volatile ULONG64 *)((PUCHAR)_AddressOfReturnAddress() + (Offset)))

#define NOUMEN_NTCF_ARG_FILE_ATTRIBUTES    0xB0
#define NOUMEN_NTCF_ARG_SHARE_ACCESS       0xB8
#define NOUMEN_NTCF_ARG_CREATE_DISPOSITION 0xC0
#define NOUMEN_NTCF_ARG_CREATE_OPTIONS     0xC8

static
VOID
NoumenNtCreateFileRecord(
    _In_ ULONG DesiredAccess,
    _In_opt_ POBJECT_ATTRIBUTES ObjectAttributes,
    _In_ ULONG FileAttributes,
    _In_ ULONG ShareAccess,
    _In_ ULONG CreateDisposition,
    _In_ ULONG CreateOptions
    )
{
    NOUMEN_NT_CREATE_FILE_LOG entry;
    KIRQL oldIrql;
    ULONG flags = 0;
    ULONG length = 0;

    if (g_NtcfLog == NULL) {
        return;
    }

    RtlZeroMemory(&entry, sizeof(entry));

    entry.DesiredAccess = DesiredAccess;
    entry.FileAttributes = FileAttributes;
    entry.ShareAccess = ShareAccess;
    entry.CreateDisposition = CreateDisposition;
    entry.CreateOptions = CreateOptions;
    entry.ProcessId = HandleToUlong(PsGetCurrentProcessId());
    entry.ThreadId = HandleToUlong(PsGetCurrentThreadId());
    entry.Tsc = (UINT64)__rdtsc();

    //
    // 名字来自调用者：用户态调用时 ObjectName->Buffer 是用户地址。**必须在
    // 拿自旋锁之前读**——KeAcquireSpinLock 把 IRQL 提到 DISPATCH_LEVEL，那里
    // 发生缺页会 bugcheck。SEH 兜住缺页、非规范地址和跨进程的坏指针。
    //
    if (ObjectAttributes != NULL) {
        __try {
            PUNICODE_STRING name = ObjectAttributes->ObjectName;

            if (name != NULL && name->Buffer != NULL && name->Length != 0) {
                length = name->Length;

                if (length > sizeof(entry.ObjectName)) {
                    length = sizeof(entry.ObjectName);
                    flags |= NOUMEN_NTCF_FLAG_TRUNCATED;
                }

                RtlCopyMemory(entry.ObjectName, name->Buffer, length);
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            length = 0;
            flags |= NOUMEN_NTCF_FLAG_FAULTED;
        }
    }

    entry.NameLength = length;
    entry.Flags = flags;

    KeAcquireSpinLock(&g_NtcfLogLock, &oldIrql);

    entry.Sequence = (UINT64)(g_NtcfSequence + 1);

    RtlCopyMemory(
        &g_NtcfLog[(ULONG)(g_NtcfSequence % NOUMEN_NTCF_LOG_CAPACITY)],
        &entry,
        sizeof(entry));

    g_NtcfSequence = (LONG64)entry.Sequence;

    KeReleaseSpinLock(&g_NtcfLogLock, oldIrql);
}

//
// SVM/NPT 命令 14 的 trampoline 里 `call rax` 的目标。参数是 NtCreateFile 的
// 前 4 个；后 5 个用固定偏移从栈上读（trampoline 压了 15 个 GPR）。只记录，
// 不修改任何参数、不改返回值。VMX 的 proxy 用下面的
// NoumenNtCreateFileHandler，两者不要混用。
//
static
VOID
NoumenNtCreateFileLegacyHandler(
    _In_ PVOID FileHandle,
    _In_ ULONG DesiredAccess,
    _In_opt_ POBJECT_ATTRIBUTES ObjectAttributes,
    _In_ PVOID IoStatusBlock
    )
{
    ULONG fileAttributes;
    ULONG shareAccess;
    ULONG createDisposition;
    ULONG createOptions;

    UNREFERENCED_PARAMETER(FileHandle);
    UNREFERENCED_PARAMETER(IoStatusBlock);

    fileAttributes = (ULONG)NOUMEN_NTCF_STACK_ARG(NOUMEN_NTCF_ARG_FILE_ATTRIBUTES);
    shareAccess = (ULONG)NOUMEN_NTCF_STACK_ARG(NOUMEN_NTCF_ARG_SHARE_ACCESS);
    createDisposition =
        (ULONG)NOUMEN_NTCF_STACK_ARG(NOUMEN_NTCF_ARG_CREATE_DISPOSITION);
    createOptions = (ULONG)NOUMEN_NTCF_STACK_ARG(NOUMEN_NTCF_ARG_CREATE_OPTIONS);

    NoumenNtCreateFileRecord(
        DesiredAccess,
        ObjectAttributes,
        fileAttributes,
        shareAccess,
        createDisposition,
        createOptions);
}

//
// VMX DetourTrampoline 的 proxy。fake 副本入口用 14 字节绝对跳转进入这里，
// 不是 `call`：栈上是 NtCreateFile 调用者原来的返回地址和全部参数，所以按
// 标准 Windows x64 签名读参数即可。
//
// 调用顺序：
//   InFlight++ → 记录参数 → call g_Ept.Origin → InFlight-- → 返回 NTSTATUS
//
// origin 页在 hook 存活期间不会被释放；unhook 先置 Closing、恢复目标页入口，
// 再等 InFlight 归零，所以这里看到 Closing 时只需立刻返回失败（极窄窗口，
// 不会碰 origin）。
//
__declspec(guard(nocf))
static
NTSTATUS
NTAPI
NoumenNtCreateFileHandler(
    _Out_ PHANDLE FileHandle,
    _In_ ULONG DesiredAccess,
    _In_opt_ POBJECT_ATTRIBUTES ObjectAttributes,
    _Out_ PIO_STATUS_BLOCK IoStatusBlock,
    _In_opt_ PLARGE_INTEGER AllocationSize,
    _In_ ULONG FileAttributes,
    _In_ ULONG ShareAccess,
    _In_ ULONG CreateDisposition,
    _In_ ULONG CreateOptions,
    _In_opt_ PVOID EaBuffer,
    _In_ ULONG EaLength
    )
{
    NOUMEN_NTCF_ORIGIN origin;
    NTSTATUS status;

    InterlockedIncrement(&g_Ept.InFlight);

    if (InterlockedCompareExchange(&g_Ept.Closing, 0, 0) != 0) {
        InterlockedDecrement(&g_Ept.InFlight);
        return STATUS_UNSUCCESSFUL;
    }

    origin = (NOUMEN_NTCF_ORIGIN)(ULONG_PTR)g_Ept.Origin;

    if (origin == NULL) {
        InterlockedDecrement(&g_Ept.InFlight);
        return STATUS_UNSUCCESSFUL;
    }

    NoumenNtCreateFileRecord(
        DesiredAccess,
        ObjectAttributes,
        FileAttributes,
        ShareAccess,
        CreateDisposition,
        CreateOptions);

    status = origin(
        FileHandle,
        DesiredAccess,
        ObjectAttributes,
        IoStatusBlock,
        AllocationSize,
        FileAttributes,
        ShareAccess,
        CreateDisposition,
        CreateOptions,
        EaBuffer,
        EaLength);

    InterlockedDecrement(&g_Ept.InFlight);

    return status;
}

static
NTSTATUS
NoumenNtCreateFileAllocateTrampoline(
    VOID
    )
{
    if (g_Ntcf.Trampoline != 0) {
        return STATUS_SUCCESS;
    }

    //
    // 一整页 NonPagedPool：hypervisor 会往里写“保存寄存器 + call handler
    // + 被覆盖原指令 + 跳回”的代码（不到 512 字节）。页对齐的整页分配保证
    // 写入不会越出本次分配；物理地址也必须在 64 GiB 的 direct map 内，否则
    // hypervisor 会返回 NotMapped。用普通 NonPagedPool（不要 NonPagedPoolExecute
    // 这个别名），页本身仍然可执行。
    //
    g_Ntcf.Trampoline = (UINT64)(ULONG_PTR)ExAllocatePoolWithTag(
        NonPagedPool,
        PAGE_SIZE,
        NOUMEN_NTCF_POOL_TAG);

    if (g_Ntcf.Trampoline == 0) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlZeroMemory((PVOID)(ULONG_PTR)g_Ntcf.Trampoline, PAGE_SIZE);

    return STATUS_SUCCESS;
}

//
// 摘掉 hook（可选地通知 hypervisor），并清空安装状态。
//
// trampoline **不在这里释放**：移除 hypercall 只保证之后不会再新建入口，另一个
// vCPU 可能仍在 trampoline 里执行 handler / 跳回指令。页在驱动卸载时释放
// （见 NoumenHypervisorCleanup）。
//
static
VOID
NoumenNtCreateFileRelease(
    _In_ BOOLEAN RemoveFromHypervisor
    )
{
    KAFFINITY previousAffinity;
    ULONG cpu;
    UINT64 address;
    BOOLEAN installed;
    NTSTATUS status;

    if (!NT_SUCCESS(
            KeWaitForMutexObject(&g_NtcfStateLock, Executive, KernelMode, FALSE, NULL))) {
        return;
    }

    installed = g_Ntcf.Installed;
    address = g_Ntcf.Address;
    g_Ntcf.Installed = FALSE;
    g_Ntcf.Address = 0;

    KeReleaseMutex(&g_NtcfStateLock, FALSE);

    if (!installed || !RemoveFromHypervisor) {
        return;
    }

    //
    // 复用 Begin/End 的处理器选择与亲和性迁移（VMCALL 必须在虚拟化过的 CPU
    // 上执行）。hypervisor 已经不在运行时这里会失败，等价于 STOP 已经把视图
    // 恢复，不需要额外处理。
    //
    status = NoumenHypervisorBeginHypercall(
        NOUMEN_HYPERCALL_PROCESSOR_ANY,
        &previousAffinity,
        &cpu);

    if (!NT_SUCCESS(status)) {
        return;
    }

    (VOID)NoumenHypercallSvmHookRemove(g_NoumenHypervisor.HypercallKey, address);

    NoumenHypervisorEndHypercall(previousAffinity);
}

//
// 释放 trampoline 和日志缓冲。只能在“hook 不会再被执行”时调用：驱动卸载，
// 且 hypervisor 已经停止（STOP 已经把所有 NPT 视图恢复成真实页）。
//
static
VOID
NoumenNtCreateFileFreeResources(
    VOID
    )
{
    PVOID trampoline;
    PVOID log;
    PVOID origin = NULL;
    PVOID originRaw = NULL;

    if (!NT_SUCCESS(
            KeWaitForMutexObject(&g_NtcfStateLock, Executive, KernelMode, FALSE, NULL))) {
        return;
    }

    trampoline = (PVOID)(ULONG_PTR)g_Ntcf.Trampoline;
    g_Ntcf.Trampoline = 0;

    KeReleaseMutex(&g_NtcfStateLock, FALSE);

    //
    // EPT proxy 的 origin 页。Normal Stop/卸载已经由 NoumenEptProxyRelease
    // 释放；这里处理“停掉 hypervisor 后才卸载驱动”时还留着的那一页。
    // 还有调用在 origin 里时不释放（泄漏一页比 use-after-free 安全）。
    //
    if (InterlockedCompareExchange(&g_Ept.InFlight, 0, 0) == 0 &&
        NT_SUCCESS(
            KeWaitForMutexObject(&g_EptLock, Executive, KernelMode, FALSE, NULL))) {
        if (g_Ept.Origin != 0) {
            originRaw = (PVOID)(ULONG_PTR)g_Ept.OriginRaw;
            origin = (PVOID)(ULONG_PTR)g_Ept.Origin;
            g_Ept.Origin = 0;
            g_Ept.OriginRaw = 0;
            g_Ept.Target = 0;
            g_Ept.Proxy = 0;
            g_Ept.Installed = FALSE;
            g_Ept.OriginHidden = FALSE;
        }

        KeReleaseMutex(&g_EptLock, FALSE);
    }

    //
    // 先清空指针再释放：即使还有 handler 意外进来，也只会提前返回。
    //
    log = (PVOID)g_NtcfLog;
    g_NtcfLog = NULL;

    if (trampoline != NULL) {
        ExFreePoolWithTag(trampoline, NOUMEN_NTCF_POOL_TAG);
    }

    if (originRaw != NULL) {
        ExFreePoolWithTag(originRaw, NOUMEN_EPT_PROXY_POOL_TAG);
    } else if (origin != NULL) {
        ExFreePoolWithTag(origin, NOUMEN_EPT_PROXY_POOL_TAG);
    }

    if (log != NULL) {
        ExFreePoolWithTag(log, NOUMEN_NTCF_POOL_TAG);
    }
}

static
NTSTATUS
NoumenNtCreateFileReadLog(
    _In_ ULONG MaxRecords,
    _Out_writes_bytes_opt_(MaxRecords * sizeof(NOUMEN_NT_CREATE_FILE_LOG)) PNOUMEN_NT_CREATE_FILE_LOG Records,
    _Out_ PULONG RecordCount,
    _Out_ PNOUMEN_NT_CREATE_FILE_RESPONSE Response
    )
{
    KIRQL oldIrql;
    LONG64 total;
    ULONG count;
    ULONG start;
    ULONG i;

    *RecordCount = 0;

    if (g_NtcfLog == NULL) {
        return STATUS_DEVICE_NOT_READY;
    }

    if (MaxRecords != 0 && Records == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    KeAcquireSpinLock(&g_NtcfLogLock, &oldIrql);

    total = g_NtcfSequence;
    count = total > NOUMEN_NTCF_LOG_CAPACITY
        ? NOUMEN_NTCF_LOG_CAPACITY
        : (ULONG)total;

    if (count > MaxRecords) {
        count = MaxRecords;
    }

    // 最新 count 条；最旧的一条在 (total - count) % CAPACITY。
    start = (ULONG)((total - (LONG64)count) % NOUMEN_NTCF_LOG_CAPACITY);

    for (i = 0; i < count; i++) {
        RtlCopyMemory(
            &Records[i],
            &g_NtcfLog[(start + i) % NOUMEN_NTCF_LOG_CAPACITY],
            sizeof(NOUMEN_NT_CREATE_FILE_LOG));
    }

    KeReleaseSpinLock(&g_NtcfLogLock, oldIrql);

    Response->TotalRecords = (UINT64)total;
    Response->Records = count;

    *RecordCount = count;

    return STATUS_SUCCESS;
}

//
// NtCreateFile hook 的三段职责：准备状态（必要时解析地址、分配 trampoline、
// 清空日志）、在选定处理器上发 hypercall、以及读取命中日志。下面把前两段
// 从公共入口拆出来，入口只负责参数校验和各阶段串联。
//
static
NTSTATUS
NoumenNtCreateFilePrepareLocked(
    _In_ ULONG Action,
    _Out_ PUINT64 Address
    )
{
    UINT64 address = 0;
    NTSTATUS status;

    status = KeWaitForMutexObject(&g_NtcfStateLock, Executive, KernelMode, FALSE, NULL);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    if (Action == NOUMEN_NTCF_ACTION_INSTALL) {
        if (g_Ntcf.Installed) {
            KeReleaseMutex(&g_NtcfStateLock, FALSE);
            return STATUS_INVALID_DEVICE_STATE;
        }

        //
        // 没有日志缓冲就没有安装的意义：handler 会直接返回，界面永远读到 0
        // 条记录，比明确失败更难排查。
        //
        if (g_NtcfLog == NULL) {
            KeReleaseMutex(&g_NtcfStateLock, FALSE);
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        status = NoumenHypervisorResolveNtCreateFile(&address);

        if (!NT_SUCCESS(status)) {
            KeReleaseMutex(&g_NtcfStateLock, FALSE);
            return status;
        }

        status = NoumenNtCreateFileAllocateTrampoline();

        if (!NT_SUCCESS(status)) {
            KeReleaseMutex(&g_NtcfStateLock, FALSE);
            return status;
        }

        // 每次安装都从空日志、Sequence 1 开始。
        NoumenNtCreateFileResetLog();
    } else {
        if (!g_Ntcf.Installed) {
            KeReleaseMutex(&g_NtcfStateLock, FALSE);
            return STATUS_NOT_FOUND;
        }

        address = g_Ntcf.Address;
    }

    KeReleaseMutex(&g_NtcfStateLock, FALSE);

    *Address = address;
    return STATUS_SUCCESS;
}

static
NTSTATUS
NoumenNtCreateFileSendHook(
    _In_ ULONG Action,
    _In_ ULONG Processor,
    _In_ UINT64 Address,
    _Out_ PUINT64 Reply,
    _Out_ PULONG ActualProcessor
    )
{
    KAFFINITY previousAffinity;
    UINT64 reply;
    ULONG cpu = 0;
    NTSTATUS status;

    status = NoumenHypervisorBeginHypercall(Processor, &previousAffinity, &cpu);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    if (Action == NOUMEN_NTCF_ACTION_INSTALL) {
        //
        // 0x3A：va = NtCreateFile，handler = 驱动里的记录函数，trampoline =
        // 刚分配的可执行页，kind = 普通断点（NPT 函数 hook 只用低字节）。
        //
        reply = NoumenHypercallSvmHookInstallNpt(
            g_NoumenHypervisor.HypercallKey,
            Address,
            (UINT64)(ULONG_PTR)NoumenNtCreateFileLegacyHandler,
            g_Ntcf.Trampoline,
            NOUMEN_HOOK_KIND_BREAKPOINT);
    } else {
        reply = NoumenHypercallSvmHookRemove(
            g_NoumenHypervisor.HypercallKey,
            Address);
    }

    NoumenHypervisorEndHypercall(previousAffinity);

    *Reply = reply;
    *ActualProcessor = cpu;
    return STATUS_SUCCESS;
}

NTSTATUS
NoumenHypervisorHookNtCreateFile(
    _In_ ULONG Action,
    _In_ ULONG Processor,
    _In_ ULONG MaxRecords,
    _Out_ PNOUMEN_NT_CREATE_FILE_RESPONSE Response,
    _Out_writes_bytes_opt_(MaxRecords * sizeof(NOUMEN_NT_CREATE_FILE_LOG)) PNOUMEN_NT_CREATE_FILE_LOG Records,
    _Out_ PULONG RecordCount
    )
{
    UINT64 address = 0;
    UINT64 reply = 0;
    ULONG cpu = 0;
    NTSTATUS status;

    if (Response == NULL || RecordCount == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    RtlZeroMemory(Response, sizeof(*Response));
    *RecordCount = 0;

    //
    // 读日志不碰 hypervisor，也不要求 hook 正在运行：移除之后仍然可以看最后
    // 一批命中。
    //
    if (Action == NOUMEN_NTCF_ACTION_READ_LOG) {
        Response->Address = g_Ntcf.Address;
        Response->Handler = (UINT64)(ULONG_PTR)NoumenNtCreateFileLegacyHandler;
        Response->Trampoline = g_Ntcf.Trampoline;
        Response->Processor = KeGetCurrentProcessorNumber();
        Response->Installed = g_Ntcf.Installed ? 1 : 0;

        return NoumenNtCreateFileReadLog(
            MaxRecords,
            Records,
            RecordCount,
            Response);
    }

    if (Action != NOUMEN_NTCF_ACTION_INSTALL && Action != NOUMEN_NTCF_ACTION_REMOVE) {
        return STATUS_INVALID_PARAMETER;
    }

    status = NoumenNtCreateFilePrepareLocked(Action, &address);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = NoumenNtCreateFileSendHook(Action, Processor, address, &reply, &cpu);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    if (NT_SUCCESS(
            KeWaitForMutexObject(&g_NtcfStateLock, Executive, KernelMode, FALSE, NULL))) {
        if (Action == NOUMEN_NTCF_ACTION_INSTALL) {
            if (reply == 0) {
                if (InterlockedCompareExchange(
                        &g_NoumenHypervisor.State, 0, 0) == NoumenStateRunning) {
                    g_Ntcf.Installed = TRUE;
                    g_Ntcf.Address = address;
                } else {
                    //
                    // Stop 抢在 hypercall 和提交之间：hook 已经随 STOP 一起被
                    // 清掉（hook::shutdown），不要记成“已安装”。
                    //
                    status = STATUS_UNSUCCESSFUL;
                }
            }
        } else if (reply == 0) {
            g_Ntcf.Installed = FALSE;
            g_Ntcf.Address = 0;
        }

        Response->Trampoline = g_Ntcf.Trampoline;

        KeReleaseMutex(&g_NtcfStateLock, FALSE);
    }

    Response->Address = address;
    Response->Handler = (UINT64)(ULONG_PTR)NoumenNtCreateFileLegacyHandler;
    Response->Reply = reply;
    Response->Processor = cpu;
    Response->TotalRecords = (UINT64)g_NtcfSequence;
    Response->Records = 0;
    Response->Installed = g_Ntcf.Installed ? 1 : 0;

    *RecordCount = 0;

    return status;
}

//
// ---- NtCreateFile EPT proxy（实现）---------------------------------------
//
// 安装顺序：
//   1. 分配/复用 origin 页（NonPagedPool，一整页）；
//   2. 先用 Hide hook 把该页的数据视图映射到全 0 页（执行仍走真实页）；
//   3. 再装 DETOUR_TRAMPOLINE：hypervisor 把被覆盖的指令 + 跳回
//      NtCreateFile+stolen 写进 origin，把目标页 fake 副本入口写成跳 proxy；
//   4. 清空命中日志，标记 Installed。
//
// 移除顺序反过来，并且要等所有核 retire、origin 里的调用全部退出，才释放页。
//
static
NTSTATUS
NoumenEptProxyHookInstall(
    _In_ UINT64 VirtualAddress,
    _In_ ULONG Processor,
    _Out_ PUINT64 Reply,
    _Out_opt_ PULONG ActualProcessor
    )
{
    NTSTATUS status;
    UINT64 ntcf = 0;
    UINT64 origin = 0;
    UINT64 originRaw = 0;
    UINT64 hideReply = 0;
    UINT64 hookReply = 0;
    UINT64 ignoredReply = 0;
    ULONG cpu = 0;
    ULONG ignoredCpu = 0;
    BOOLEAN hideInstalled = FALSE;
    BOOLEAN hideRemoved = FALSE;

    if (Reply == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    *Reply = 0;

    if (!NoumenEptProxySupported()) {
        return STATUS_NOT_SUPPORTED;
    }

    if (((VirtualAddress >> 47) & 1) == 0) {
        return STATUS_NOT_SUPPORTED;
    }

    //
    // proxy 固定是 NoumenNtCreateFileHandler，只对 NtCreateFile 有意义。
    // 地址由 uapp 解析后传入；这里再解析一次做一致性校验，防止把 proxy
    // 装到别的函数上。
    //
    status = NoumenHypervisorResolveNtCreateFile(&ntcf);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    if (ntcf != VirtualAddress) {
        return STATUS_INVALID_PARAMETER;
    }

    if (g_NtcfLog == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    status = KeWaitForMutexObject(&g_EptLock, Executive, KernelMode, FALSE, NULL);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    if (g_Ept.Installed || g_Ept.Busy) {
        KeReleaseMutex(&g_EptLock, FALSE);
        return STATUS_INVALID_DEVICE_STATE;
    }

    //
    // 上一次 remove 没有等到 quiescent/retire 时 Closing 保持 1，origin 页
    // 仍可能被调用；这时重装会清零/复用那页，必须拒绝。
    //
    if (InterlockedCompareExchange(&g_Ept.Closing, 0, 0) != 0) {
        KeReleaseMutex(&g_EptLock, FALSE);
        return STATUS_INVALID_DEVICE_STATE;
    }

    if (g_Ept.Stale) {
        //
        // 上次 remove 没等到所有核 retire / origin 调用退出。stale fake 页
        // 仍可能跳到 proxy，复用/清零 origin 会破坏正在执行的调用。
        //
        KeReleaseMutex(&g_EptLock, FALSE);
        return STATUS_INVALID_DEVICE_STATE;
    }

    g_Ept.Busy = 1;

    if (g_Ept.Origin == 0) {
        PVOID raw = ExAllocatePoolWithTag(
            NonPagedPool,
            PAGE_SIZE * 2,
            NOUMEN_EPT_PROXY_POOL_TAG);

        if (raw == NULL) {
            g_Ept.Busy = 0;
            KeReleaseMutex(&g_EptLock, FALSE);
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        //
        // 整页对齐，保证 origin 代码（stolen + 14 字节跳回）不会跨页。
        // 多分配一页只用于对齐；保存原始指针供释放。
        //
        g_Ept.OriginRaw = (UINT64)(ULONG_PTR)raw;
        g_Ept.Origin = (g_Ept.OriginRaw + PAGE_SIZE - 1) & ~(UINT64)(PAGE_SIZE - 1);
    }

    origin = g_Ept.Origin;
    originRaw = g_Ept.OriginRaw;

    RtlZeroMemory((PVOID)(ULONG_PTR)origin, PAGE_SIZE);

    g_Ept.Target = VirtualAddress;
    g_Ept.Proxy = (UINT64)(ULONG_PTR)NoumenNtCreateFileHandler;
    g_Ept.Installed = FALSE;
    g_Ept.OriginHidden = FALSE;
    g_Ept.Stale = FALSE;
    InterlockedExchange(&g_Ept.Closing, 0);
    InterlockedExchange(&g_Ept.InFlight, 0);

    KeReleaseMutex(&g_EptLock, FALSE);

    //
    // 1) 先把 origin 页藏起来（数据读全 0、执行真实页）。即使这一步之后
    //    安装失败，也只需要把 Hide hook 撤掉。
    //
    status = NoumenEptKernelHook(
        origin,
        NOUMEN_HOOK_KIND_HIDE,
        0,
        0,
        Processor,
        &hideReply,
        &cpu);

    if (!NT_SUCCESS(status)) {
        goto Failed;
    }

    if (hideReply != 0) {
        //
        // hypervisor 拒绝了 Hide（例如槽位/内存不足）。传输本身成功，把
        // HookError 放进 Reply，让 uapp 显示具体原因。
        //
        hookReply = hideReply;
        status = STATUS_SUCCESS;
        goto Failed;
    }

    hideInstalled = TRUE;

    //
    // 2) 装 proxy hook。hypervisor 在这里写 origin。
    //
    status = NoumenEptKernelHook(
        VirtualAddress,
        NOUMEN_HOOK_KIND_DETOUR_TRAMPOLINE,
        g_Ept.Proxy,
        origin,
        Processor,
        &hookReply,
        &cpu);

    if (!NT_SUCCESS(status)) {
        if (NT_SUCCESS(
                NoumenEptKernelUnhook(origin, Processor, &ignoredReply, &ignoredCpu)) &&
            ignoredReply == 0) {
            hideRemoved = TRUE;
        }

        goto Failed;
    }

    if (hookReply != 0) {
        if (NT_SUCCESS(
                NoumenEptKernelUnhook(origin, Processor, &ignoredReply, &ignoredCpu)) &&
            ignoredReply == 0) {
            hideRemoved = TRUE;
        }

        status = STATUS_SUCCESS;
        goto Failed;
    }

    NoumenNtCreateFileResetLog();

    //
    // 让所有已虚拟化的核立即应用 origin 的 Hide 和 proxy hook，缩小
    // “其它核还没 sync、仍执行真实 NtCreateFile / 看到 origin 真实字节”的窗口。
    //
    NoumenEptApplyOnAllProcessors();

    if (NT_SUCCESS(
            KeWaitForMutexObject(&g_EptLock, Executive, KernelMode, FALSE, NULL))) {
        g_Ept.Installed = TRUE;
        g_Ept.OriginHidden = TRUE;
        g_Ept.Busy = 0;
        KeReleaseMutex(&g_EptLock, FALSE);
    }

    *Reply = hookReply;

    if (ActualProcessor != NULL) {
        *ActualProcessor = cpu;
    }

    return STATUS_SUCCESS;

Failed:
    if (NT_SUCCESS(
            KeWaitForMutexObject(&g_EptLock, Executive, KernelMode, FALSE, NULL))) {
        g_Ept.Installed = FALSE;
        g_Ept.OriginHidden = FALSE;
        g_Ept.Target = 0;
        g_Ept.Proxy = 0;
        g_Ept.Busy = 0;
        KeReleaseMutex(&g_EptLock, FALSE);
    }

    //
    // Hide hook 装上之后，只有确认已经撤掉才能释放 origin 页；撤不掉就把
    // 页留在 g_Ept.Origin（Closing 保持 1），下一次安装会拒绝而不是复用。
    //
    if (origin != 0 && (!hideInstalled || hideRemoved)) {
        if (NT_SUCCESS(
                KeWaitForMutexObject(&g_EptLock, Executive, KernelMode, FALSE, NULL))) {
            if (g_Ept.Origin == origin) {
                g_Ept.Origin = 0;
                g_Ept.OriginRaw = 0;
            }

            KeReleaseMutex(&g_EptLock, FALSE);
        }

        ExFreePoolWithTag(
            (PVOID)(ULONG_PTR)(originRaw != 0 ? originRaw : origin),
            NOUMEN_EPT_PROXY_POOL_TAG);
    } else if (hideInstalled && !hideRemoved) {
        KeWaitForMutexObject(&g_EptLock, Executive, KernelMode, FALSE, NULL);
        g_Ept.Stale = TRUE;
        KeReleaseMutex(&g_EptLock, FALSE);
        InterlockedExchange(&g_Ept.Closing, 1);
    }

    *Reply = hookReply;

    if (ActualProcessor != NULL) {
        *ActualProcessor = cpu;
    }

    return status;
}

//
// remove 流程在无法确认安全释放 origin 时保留页并标记 Stale；这里统一完成
// 状态标记和原样回复，避免每个超时/失败分支重复一遍。
//
static
VOID
NoumenEptProxyReplyStale(
    _In_ UINT64 HookReply,
    _In_ ULONG Processor,
    _Out_opt_ PULONG ActualProcessor,
    _Out_ PUINT64 Reply
    )
{
    if (NT_SUCCESS(
            KeWaitForMutexObject(&g_EptLock, Executive, KernelMode, FALSE, NULL))) {
        g_Ept.Stale = TRUE;
        g_Ept.Busy = 0;
        KeReleaseMutex(&g_EptLock, FALSE);
    }

    *Reply = HookReply;

    if (ActualProcessor != NULL) {
        *ActualProcessor = Processor;
    }
}

static
NTSTATUS
NoumenEptProxyHookRemove(
    _In_ UINT64 VirtualAddress,
    _In_ ULONG Processor,
    _Out_ PUINT64 Reply,
    _Out_opt_ PULONG ActualProcessor
    )
{
    NTSTATUS status;
    UINT64 hookReply = 0;
    UINT64 hideReply = 0;
    UINT64 origin;
    UINT64 originRaw;
    ULONG cpu = 0;
    ULONG ignoredCpu = 0;
    BOOLEAN installed;
    BOOLEAN retired;
    BOOLEAN quiescent;
    NTSTATUS hideStatus;

    if (Reply == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    *Reply = 0;

    if (!NoumenEptProxySupported()) {
        return STATUS_NOT_SUPPORTED;
    }

    status = KeWaitForMutexObject(&g_EptLock, Executive, KernelMode, FALSE, NULL);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    if (g_Ept.Busy) {
        KeReleaseMutex(&g_EptLock, FALSE);
        return STATUS_INVALID_DEVICE_STATE;
    }

    installed = g_Ept.Installed;

    if (installed && g_Ept.Target != VirtualAddress) {
        KeReleaseMutex(&g_EptLock, FALSE);
        return STATUS_INVALID_PARAMETER;
    }

    origin = g_Ept.Origin;
    originRaw = g_Ept.OriginRaw;
    g_Ept.Busy = 1;

    KeReleaseMutex(&g_EptLock, FALSE);

    status = NoumenEptKernelUnhook(
        VirtualAddress,
        Processor,
        &hookReply,
        &cpu);

    if (!NT_SUCCESS(status)) {
        //
        // 传输失败：hook 很可能还活着，恢复 proxy 的正常执行。
        //
        KeWaitForMutexObject(&g_EptLock, Executive, KernelMode, FALSE, NULL);
        g_Ept.Installed = installed;
        g_Ept.Busy = 0;
        KeReleaseMutex(&g_EptLock, FALSE);
        return status;
    }

    if (NT_SUCCESS(
            KeWaitForMutexObject(&g_EptLock, Executive, KernelMode, FALSE, NULL))) {
        g_Ept.Installed = FALSE;
        KeReleaseMutex(&g_EptLock, FALSE);
    }

    //
    // 先让每个核都恢复目标页 leaf，但暂时不关 proxy：还在 retire 的核如果
    // 命中旧 fake 页，origin 仍然有效，不会让 NtCreateFile 失败。
    //
    NoumenEptApplyOnAllProcessors();
    retired = NoumenEptWaitRetired(500);

    if (!retired) {
        //
        // 有核没在超时内应用 retire。留着 origin 和 proxy 可用，只标记
        // Stale 阻止下一次安装复用/清零这页。
        //
        NoumenEptProxyReplyStale(hookReply, cpu, ActualProcessor, Reply);
        return STATUS_SUCCESS;
    }

    //
    // 所有核都不再执行 fake 页了：从这一刻起 proxy 只可能被已经进入的调用
    // 使用。等它们退出后就不会再有人碰 origin。
    //
    InterlockedExchange(&g_Ept.Closing, 1);
    quiescent = NoumenEptWaitQuiescent(5000);

    if (!quiescent) {
        NoumenEptProxyReplyStale(hookReply, cpu, ActualProcessor, Reply);
        return STATUS_SUCCESS;
    }

    //
    // 最后摘掉 origin 页的 Hide hook，再确认一次所有核都恢复了。
    //
    if (origin != 0) {
        hideStatus = NoumenEptKernelUnhook(
            origin,
            Processor,
            &hideReply,
            &ignoredCpu);

        //
        // Hide hook 没摘掉时不能释放它映射的页。hypervisor 已经停止时
        // EPT 不再生效，可以安全释放；否则保留页并标记 Stale。
        //
        if (InterlockedCompareExchange(&g_NoumenHypervisor.State, 0, 0) ==
                NoumenStateRunning &&
            ((!NT_SUCCESS(hideStatus)) || (hideReply != 0 && hideReply != 7))) {
            NoumenEptProxyReplyStale(hookReply, cpu, ActualProcessor, Reply);
            return STATUS_SUCCESS;
        }

        NoumenEptApplyOnAllProcessors();
        retired = NoumenEptWaitRetired(500);

        if (!retired) {
            NoumenEptProxyReplyStale(hookReply, cpu, ActualProcessor, Reply);
            return STATUS_SUCCESS;
        }
    }

    if (NT_SUCCESS(
            KeWaitForMutexObject(&g_EptLock, Executive, KernelMode, FALSE, NULL))) {
        if (g_Ept.Origin == origin) {
            g_Ept.Origin = 0;
            g_Ept.OriginRaw = 0;
        }

        g_Ept.Target = 0;
        g_Ept.Proxy = 0;
        g_Ept.OriginHidden = FALSE;
        g_Ept.Stale = FALSE;
        g_Ept.Busy = 0;
        KeReleaseMutex(&g_EptLock, FALSE);
    }

    if (origin != 0) {
        ExFreePoolWithTag(
            (PVOID)(ULONG_PTR)(originRaw != 0 ? originRaw : origin),
            NOUMEN_EPT_PROXY_POOL_TAG);
    }

    InterlockedExchange(&g_Ept.Closing, 0);

    *Reply = hookReply;

    if (ActualProcessor != NULL) {
        *ActualProcessor = cpu;
    }

    return STATUS_SUCCESS;
}

//
// Stop / 卸载时的兜底：hypervisor 还在运行就摘 hook 并等 retire，然后释放页。
// 只在确认没有 proxy 调用时才释放；否则保留（驱动即将卸载，泄漏一页比蓝屏好）。
//
static
VOID
NoumenEptProxyRelease(
    _In_ BOOLEAN RemoveFromHypervisor
    )
{
    UINT64 reply = 0;
    UINT64 ignoredReply = 0;
    UINT64 origin;
    UINT64 originRaw;
    ULONG cpu = 0;
    ULONG ignoredCpu = 0;
    BOOLEAN installed;
    BOOLEAN retired = TRUE;
    NTSTATUS hideStatus = STATUS_SUCCESS;

    if (!NT_SUCCESS(
            KeWaitForMutexObject(&g_EptLock, Executive, KernelMode, FALSE, NULL))) {
        return;
    }

    installed = g_Ept.Installed;
    origin = g_Ept.Origin;
    originRaw = g_Ept.OriginRaw;
    g_Ept.Busy = 1;
    g_Ept.Installed = FALSE;
    InterlockedExchange(&g_Ept.Closing, 1);
    KeReleaseMutex(&g_EptLock, FALSE);

    if (!installed && origin == 0) {
        if (NT_SUCCESS(
                KeWaitForMutexObject(&g_EptLock, Executive, KernelMode, FALSE, NULL))) {
            g_Ept.Busy = 0;
            g_Ept.Stale = FALSE;
            KeReleaseMutex(&g_EptLock, FALSE);
        }

        InterlockedExchange(&g_Ept.Closing, 0);
        return;
    }

    if (RemoveFromHypervisor &&
        InterlockedCompareExchange(&g_NoumenHypervisor.State, 0, 0) == NoumenStateRunning) {
        if (g_Ept.Target != 0) {
            (VOID)NoumenEptKernelUnhook(
                g_Ept.Target,
                NOUMEN_HYPERCALL_PROCESSOR_ANY,
                &reply,
                &cpu);
        }

        NoumenEptApplyOnAllProcessors();
        retired = NoumenEptWaitRetired(500);
        (VOID)NoumenEptWaitQuiescent(5000);

        if (origin != 0) {
            hideStatus = NoumenEptKernelUnhook(
                origin,
                NOUMEN_HYPERCALL_PROCESSOR_ANY,
                &ignoredReply,
                &ignoredCpu);

            NoumenEptApplyOnAllProcessors();
            retired = NoumenEptWaitRetired(500) && retired;
        }
    }

    if (!retired ||
        (RemoveFromHypervisor &&
         InterlockedCompareExchange(&g_NoumenHypervisor.State, 0, 0) == NoumenStateRunning &&
         ((!NT_SUCCESS(hideStatus)) || (ignoredReply != 0 && ignoredReply != 7)))) {
        //
        // 还有核没有恢复 leaf，或 origin 的 Hide hook 没摘掉：保留 origin
        // （Closing 已经是 1，stale proxy 不会碰它），等 STOP 或下一次 remove。
        //
        if (NT_SUCCESS(
                KeWaitForMutexObject(&g_EptLock, Executive, KernelMode, FALSE, NULL))) {
            g_Ept.Stale = TRUE;
            g_Ept.Busy = 0;
            KeReleaseMutex(&g_EptLock, FALSE);
        }

        return;
    }

    if (InterlockedCompareExchange(&g_Ept.InFlight, 0, 0) != 0) {
        //
        // 还有线程在 origin 里：留页、留 Closing=1，绝不释放。
        //
        if (NT_SUCCESS(
                KeWaitForMutexObject(&g_EptLock, Executive, KernelMode, FALSE, NULL))) {
            g_Ept.Stale = TRUE;
            g_Ept.Busy = 0;
            KeReleaseMutex(&g_EptLock, FALSE);
        }

        return;
    }

    if (NT_SUCCESS(
            KeWaitForMutexObject(&g_EptLock, Executive, KernelMode, FALSE, NULL))) {
        if (g_Ept.Origin == origin) {
            g_Ept.Origin = 0;
            g_Ept.OriginRaw = 0;
        }

        g_Ept.Target = 0;
        g_Ept.Proxy = 0;
        g_Ept.OriginHidden = FALSE;
        g_Ept.Stale = FALSE;
        g_Ept.Busy = 0;
        KeReleaseMutex(&g_EptLock, FALSE);
    }

    if (origin != 0) {
        ExFreePoolWithTag(
            (PVOID)(ULONG_PTR)(originRaw != 0 ? originRaw : origin),
            NOUMEN_EPT_PROXY_POOL_TAG);
    }

    InterlockedExchange(&g_Ept.Closing, 0);
}

NTSTATUS
NoumenHypervisorResolveNtCreateFile(
    _Out_ PUINT64 Address
    )
{
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"NtCreateFile");
    PVOID routine;

    if (Address == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    routine = MmGetSystemRoutineAddress(&name);

    if (routine == NULL) {
        return STATUS_PROCEDURE_NOT_FOUND;
    }

    *Address = (UINT64)(ULONG_PTR)routine;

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
    // NtCreateFile hook 的状态与命中日志。日志缓冲在这里分配一次；分配失败
    // 不影响驱动加载，只让安装命令返回 STATUS_INSUFFICIENT_RESOURCES。
    //
    RtlZeroMemory(&g_Ntcf, sizeof(g_Ntcf));
    KeInitializeMutex(&g_NtcfStateLock, 0);
    KeInitializeSpinLock(&g_NtcfLogLock);
    g_NtcfSequence = 0;

    RtlZeroMemory(&g_Ept, sizeof(g_Ept));
    KeInitializeMutex(&g_EptLock, 0);

    g_NtcfLog = ExAllocatePoolWithTag(
        NonPagedPoolNx,
        sizeof(NOUMEN_NT_CREATE_FILE_LOG) * NOUMEN_NTCF_LOG_CAPACITY,
        NOUMEN_NTCF_POOL_TAG);

    if (g_NtcfLog != NULL) {
        RtlZeroMemory(
            g_NtcfLog,
            sizeof(NOUMEN_NT_CREATE_FILE_LOG) * NOUMEN_NTCF_LOG_CAPACITY);
    }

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
// NtCreateFile -> EPT proxy -> SVM -> EPT。
//
VOID
NoumenHookReleaseAll(
    _In_ BOOLEAN RemoveFromHypervisor
    )
{
    NoumenNtCreateFileRelease(RemoveFromHypervisor);
    NoumenEptProxyRelease(RemoveFromHypervisor);
    NoumenSvmHooksReleaseAll(RemoveFromHypervisor);
    NoumenEptHooksReleaseAll(RemoveFromHypervisor);
}

//
// 驱动卸载兜底清理。先注销进程退出回调，再按现有顺序释放记录和 origin 页；
// hypervisor 仍在运行时保留无法确认无人使用的 trampoline/origin。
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

    //
    // NtCreateFile hook：先摘掉（hypervisor 还在运行时发 0x31），再决定能不能
    // 释放 trampoline / 日志缓冲。hypervisor 没停就卸载驱动时，那页仍可能被
    // guest 执行，和镜像一样留在内存里比释放安全。
    //
    NoumenNtCreateFileRelease(TRUE);
    NoumenEptProxyRelease(
        InterlockedCompareExchange(&g_NoumenHypervisor.State, 0, 0) == NoumenStateRunning);

    if (InterlockedCompareExchange(&g_NoumenHypervisor.State, 0, 0) != NoumenStateRunning) {
        NoumenNtCreateFileFreeResources();
    }
}

//
// NoumenHook* convenience wrappers.
//
// 这些函数把旧接口的「传输状态 + 独立输出指针」整理成统一的 NTSTATUS +
// NOUMEN_HOOK_RESULT，安装/移除不再通过布尔参数混合；实现保持原样，不改变
// hypervisor 侧行为。
//

static
VOID
NoumenHookCopyResult(
    _Out_ PNOUMEN_HOOK_RESULT Result,
    _In_ UINT64 Reply,
    _In_ ULONG Processor
    )
{
    Result->Reply = Reply;
    Result->Processor = Processor;
    Result->Reserved = 0;
}

NTSTATUS
NoumenHookInstallEpt(
    _In_ UINT64 VirtualAddress,
    _In_ ULONG Kind,
    _In_ ULONG Processor,
    _In_ ULONG ProcessId,
    _In_ UINT64 Handler,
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

    status = NoumenHypervisorEptHook(
        VirtualAddress,
        Kind,
        FALSE,
        Processor,
        ProcessId,
        Handler,
        0,
        &reply,
        &actualProcessor);

    if (NT_SUCCESS(status)) {
        NoumenHookCopyResult(Result, reply, actualProcessor);
    }

    return status;
}

NTSTATUS
NoumenHookRemoveEpt(
    _In_ UINT64 VirtualAddress,
    _In_ ULONG Processor,
    _In_ ULONG ProcessId,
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

    status = NoumenHypervisorEptHook(
        VirtualAddress,
        NOUMEN_HOOK_KIND_DETOUR_INTERNAL,
        TRUE,
        Processor,
        ProcessId,
        0,
        0,
        &reply,
        &actualProcessor);

    if (NT_SUCCESS(status)) {
        NoumenHookCopyResult(Result, reply, actualProcessor);
    }

    return status;
}

NTSTATUS
NoumenHookInstallSvm(
    _In_ UINT64 VirtualAddress,
    _In_ UINT64 Handler,
    _In_ UINT64 Trampoline,
    _In_ ULONG Method,
    _In_ ULONG Kind,
    _In_ ULONG Processor,
    _In_ ULONG ProcessId,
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

    status = NoumenHypervisorSvmHook(
        VirtualAddress,
        Handler,
        Trampoline,
        Method,
        Kind,
        FALSE,
        Processor,
        ProcessId,
        &reply,
        &actualProcessor);

    if (NT_SUCCESS(status)) {
        NoumenHookCopyResult(Result, reply, actualProcessor);
    }

    return status;
}

NTSTATUS
NoumenHookRemoveSvm(
    _In_ UINT64 VirtualAddress,
    _In_ ULONG Processor,
    _In_ ULONG ProcessId,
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

    status = NoumenHypervisorSvmHook(
        VirtualAddress,
        0,
        0,
        0,
        0,
        TRUE,
        Processor,
        ProcessId,
        &reply,
        &actualProcessor);

    if (NT_SUCCESS(status)) {
        NoumenHookCopyResult(Result, reply, actualProcessor);
    }

    return status;
}

NTSTATUS
NoumenHookInstallNtCreateFile(
    _In_ ULONG Processor,
    _Out_ PNOUMEN_NT_CREATE_FILE_RESPONSE Response
    )
{
    ULONG recordCount = 0;

    return NoumenHypervisorHookNtCreateFile(
        NOUMEN_NTCF_ACTION_INSTALL,
        Processor,
        0,
        Response,
        NULL,
        &recordCount);
}

NTSTATUS
NoumenHookRemoveNtCreateFile(
    _In_ ULONG Processor,
    _Out_ PNOUMEN_NT_CREATE_FILE_RESPONSE Response
    )
{
    ULONG recordCount = 0;

    return NoumenHypervisorHookNtCreateFile(
        NOUMEN_NTCF_ACTION_REMOVE,
        Processor,
        0,
        Response,
        NULL,
        &recordCount);
}

NTSTATUS
NoumenHookReadNtCreateFileLog(
    _In_ ULONG MaxRecords,
    _Out_ PNOUMEN_NT_CREATE_FILE_RESPONSE Response,
    _Out_writes_bytes_opt_(MaxRecords * sizeof(NOUMEN_NT_CREATE_FILE_LOG)) PNOUMEN_NT_CREATE_FILE_LOG Records,
    _Out_ PULONG RecordCount
    )
{
    return NoumenHypervisorHookNtCreateFile(
        NOUMEN_NTCF_ACTION_READ_LOG,
        NOUMEN_HYPERCALL_PROCESSOR_ANY,
        MaxRecords,
        Response,
        Records,
        RecordCount);
}
