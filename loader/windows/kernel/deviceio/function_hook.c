#include "driver.h"
#include "hypervisor_internal.h"
#include "hook_internal.h"

//
// deviceio 驱动的具体函数 hook 模块：实现 NtCreateFile 的 VMX EPT proxy 和
// SVM NPT 函数 hook、命中日志、trampoline/origin 生命周期。
//
// 通用 hook 能力（按 kind 的 NoumenHookInstall* 和底层 EPT/SVM 逻辑）仍在
// common/hook.c；本模块只处理 NtCreateFile 这个具体目标函数。
//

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
// `NoumenFunctionHookNtCreateFileProxyRemove`。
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

NTSTATUS
NoumenFunctionHookNtCreateFileProxyInstall(
    _In_ UINT64 VirtualAddress,
    _In_ ULONG Processor,
    _Out_ PUINT64 Reply,
    _Out_opt_ PULONG ActualProcessor
    );

NTSTATUS
NoumenFunctionHookNtCreateFileProxyRemove(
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
// 驱动自用的内核 VA hook 移除：不做 MDL 锁页，也不登记 r3 记录。安装统一走
// hook.h 中的 NoumenHookInstall* 公共入口。
//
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

//
// 只服务命令 14 的 READ_LOG 动作：复制命中日志快照，不参与 hook 安装/移除。
//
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
// 命令 14 安装/移除分支的两个内部步骤（不是通用 hook 接口）：
//   Prepare：检查状态、解析 NtCreateFile 地址、分配/复用 SVM trampoline、
//            清空命中日志，返回目标地址；
//   SendHook：在选定处理器上发 0x3A/0x31 hypercall，执行实际安装或移除。
//
static
NTSTATUS
NoumenNtCreateFilePrepare(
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

        status = NoumenFunctionHookResolveNtCreateFile(&address);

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
NoumenFunctionHookNtCreateFile(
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

    status = NoumenNtCreateFilePrepare(Action, &address);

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
//   2. 先用 NoumenHookInstallHide 把 origin/Trampoline 页的数据视图映射到
//      全 0 页（执行仍走真实页）；Handler 是驱动正常代码，不能隐藏；
//   3. 再用 NoumenHookInstallDetourTrampoline 装 proxy hook：hypervisor 把
//      被覆盖的指令 + 跳回 NtCreateFile+stolen 写进 Trampoline，把目标页
//      fake 副本入口写成跳 Handler；
//   4. 清空命中日志，标记 Installed。
//
// 移除顺序反过来，并且要等所有核 retire、origin 里的调用全部退出，才释放页。
//
NTSTATUS
NoumenFunctionHookNtCreateFileProxyInstall(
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
    UINT64 hookReply = 0;
    UINT64 ignoredReply = 0;
    ULONG cpu = 0;
    ULONG ignoredCpu = 0;
    NOUMEN_HOOK_RESULT hideResult = { 0 };
    NOUMEN_HOOK_RESULT hookResult = { 0 };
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
    status = NoumenFunctionHookResolveNtCreateFile(&ntcf);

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
    // 1) 先把 origin/Trampoline 页藏起来（数据读全 0、执行真实页）。
    //    Handler 是驱动正常代码，不能隐藏；只有只供 hypervisor 写入和 CPU
    //    执行的 Trampoline/origin 页可以隐藏。即使这一步之后安装失败，也
    //    只需要把 Hide hook 撤掉。
    //
    status = NoumenHookInstallHide(
        origin,
        0,
        Processor,
        &hideResult);

    if (!NT_SUCCESS(status)) {
        goto Failed;
    }

    cpu = hideResult.Processor;

    if (hideResult.Reply != 0) {
        //
        // hypervisor 拒绝了 Hide（例如槽位/内存不足）。传输本身成功，把
        // HookError 放进 Reply，让 uapp 显示具体原因。
        //
        hookReply = hideResult.Reply;
        status = STATUS_SUCCESS;
        goto Failed;
    }

    hideInstalled = TRUE;

    //
    // 2) 用公共 DetourTrampoline 接口装 proxy hook。Handler 是
    //    NoumenNtCreateFileHandler（不能隐藏），Trampoline 是上面隐藏的
    //    origin 页（可以隐藏）；hypervisor 在这里把 origin 写进 Trampoline。
    //
    status = NoumenHookInstallDetourTrampoline(
        VirtualAddress,
        (NOUMEN_HOOK_HANDLER)(ULONG_PTR)g_Ept.Proxy,
        (NOUMEN_HOOK_TRAMPOLINE)(ULONG_PTR)origin,
        Processor,
        &hookResult);

    if (!NT_SUCCESS(status)) {
        if (NT_SUCCESS(
                NoumenEptKernelUnhook(origin, Processor, &ignoredReply, &ignoredCpu)) &&
            ignoredReply == 0) {
            hideRemoved = TRUE;
        }

        goto Failed;
    }

    cpu = hookResult.Processor;
    hookReply = hookResult.Reply;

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
    _NoumenHookApplyOnAllProcessors();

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
    KeWaitForMutexObject(&g_EptLock, Executive, KernelMode, FALSE, NULL);
    g_Ept.Stale = TRUE;
    g_Ept.Busy = 0;
    KeReleaseMutex(&g_EptLock, FALSE);

    *Reply = HookReply;

    if (ActualProcessor != NULL) {
        *ActualProcessor = Processor;
    }
}

NTSTATUS
NoumenFunctionHookNtCreateFileProxyRemove(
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
    _NoumenHookApplyOnAllProcessors();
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

        _NoumenHookApplyOnAllProcessors();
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

        _NoumenHookApplyOnAllProcessors();
        retired = NoumenEptWaitRetired(500);
        (VOID)NoumenEptWaitQuiescent(5000);

        if (origin != 0) {
            hideStatus = NoumenEptKernelUnhook(
                origin,
                NOUMEN_HYPERCALL_PROCESSOR_ANY,
                &ignoredReply,
                &ignoredCpu);

            _NoumenHookApplyOnAllProcessors();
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
NoumenFunctionHookResolveNtCreateFile(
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
// 具体函数 hook 模块生命周期：由 deviceio 驱动入口、Stop 和卸载流程调用。
//

VOID
NoumenFunctionHookInitialize(
    VOID
    )
{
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
}

VOID
NoumenFunctionHookReleaseAll(
    _In_ BOOLEAN RemoveFromHypervisor
    )
{
    NoumenNtCreateFileRelease(RemoveFromHypervisor);
    NoumenEptProxyRelease(RemoveFromHypervisor);
}

VOID
NoumenFunctionHookCleanup(
    VOID
    )
{
    NoumenNtCreateFileRelease(TRUE);
    NoumenEptProxyRelease(
        InterlockedCompareExchange(&g_NoumenHypervisor.State, 0, 0) == NoumenStateRunning);

    if (InterlockedCompareExchange(&g_NoumenHypervisor.State, 0, 0) != NoumenStateRunning) {
        NoumenNtCreateFileFreeResources();
    }
}
