#include "common.h"
#include "hypervisor_internal.h"

#define NOUMEN_PHYS_MAP 1

C_ASSERT(sizeof(NOUMEN_KERNEL_ARGS) == 168);

#define NOUMEN_IMAGE_PATH_CHARS (NOUMEN_MAX_PATH + 8)

NOUMEN_HYPERVISOR_STATE g_NoumenHypervisor;

static WCHAR g_NoumenImagePathBuffer[NOUMEN_IMAGE_PATH_CHARS];
UNICODE_STRING g_NoumenImagePath;
static const WCHAR g_DefaultImagePath[] = L"\\??\\C:\\noumen";

static KMUTEX g_HypervisorLock;

//
// 内核镜像所有页的 PFN。表由 ELF loader 追加在镜像尾部，位于
// ImageBase..ImageBase+ImageSize 内；HideSelf 会连同镜像页一起隐藏它。
//
static PVOID g_KernelPfnList;
static ULONG g_KernelPfnCount;

static
VOID
NoumenFreeKernelPfnList(
    VOID
    )
{
    g_KernelPfnList = NULL;
    g_KernelPfnCount = 0;
    g_NoumenHypervisor.KernelArgs.KernelPfnBase = 0;
    g_NoumenHypervisor.KernelArgs.KernelPfnCount = 0;
}

static
NTSTATUS
NoumenBuildKernelPfnList(
    VOID
    )
{
    NoumenFreeKernelPfnList();

    if (g_NoumenHypervisor.Image.PfnTable == NULL ||
        g_NoumenHypervisor.Image.PfnCount == 0) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    g_KernelPfnList = g_NoumenHypervisor.Image.PfnTable;
    g_KernelPfnCount = g_NoumenHypervisor.Image.PfnCount;

    return STATUS_SUCCESS;
}


static
NTSTATUS
NoumenInitProcessor(
    _In_ ULONG ProcessorIndex,
    _Out_ int *Result
    )
{
    KAFFINITY previousAffinity;

    if (Result == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    previousAffinity = KeSetSystemAffinityThreadEx((KAFFINITY)(1ULL << ProcessorIndex));

    *Result = call_elf2(
        g_NoumenHypervisor.Image.InitFunction,
        (VOID *)(ULONG_PTR)ProcessorIndex,
        NULL);

    KeRevertToUserAffinityThreadEx(previousAffinity);

    return STATUS_SUCCESS;
}

static
NTSTATUS
NoumenStartLocked(
    _In_ BOOLEAN SingleCore,
    _In_ ULONG ProcessorIndex,
    _In_ ULONG CpuCount
    );

typedef struct _NOUMEN_START_CONTEXT
{
    KEVENT Completion;
    NTSTATUS Status;
    BOOLEAN SingleCore;
    ULONG ProcessorIndex;
    ULONG CpuCount;
} NOUMEN_START_CONTEXT, *PNOUMEN_START_CONTEXT;

static
VOID
NoumenStartThread(
    _In_ PVOID Context
    )
{
    PNOUMEN_START_CONTEXT startContext;
    KAFFINITY previousAffinity;

    startContext = (PNOUMEN_START_CONTEXT)Context;

    previousAffinity = KeSetSystemAffinityThreadEx(
        (KAFFINITY)(1ULL << startContext->ProcessorIndex));

    g_NoumenHypervisor.StartProcessor = KeGetCurrentProcessorNumber();

    startContext->Status = NoumenStartLocked(
        startContext->SingleCore,
        startContext->ProcessorIndex,
        startContext->CpuCount);

    KeRevertToUserAffinityThreadEx(previousAffinity);

    KeSetEvent(&startContext->Completion, IO_NO_INCREMENT, FALSE);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

VOID
NoumenHypervisorInitialize(
    VOID
    )
{
    RtlZeroMemory(&g_NoumenHypervisor, sizeof(g_NoumenHypervisor));

    g_NoumenHypervisor.State = NoumenStateUnloaded;
    g_NoumenHypervisor.LastStatus = STATUS_SUCCESS;
    g_NoumenHypervisor.HypercallKey = NOUMEN_HYPERCALL_KEY;
    g_NoumenHypervisor.KernelArgsInitialized = FALSE;
    g_NoumenHypervisor.WinOffsetsProvided = FALSE;
    RtlZeroMemory(&g_NoumenHypervisor.WinOffsets, sizeof(g_NoumenHypervisor.WinOffsets));
    g_NoumenHypervisor.ImageFromMemory = FALSE;

    RtlZeroMemory(g_NoumenImagePathBuffer, sizeof(g_NoumenImagePathBuffer));
    RtlCopyMemory(g_NoumenImagePathBuffer, g_DefaultImagePath, sizeof(g_DefaultImagePath));

    g_NoumenImagePath.Buffer = g_NoumenImagePathBuffer;
    g_NoumenImagePath.Length = (USHORT)(sizeof(g_DefaultImagePath) - sizeof(WCHAR));
    g_NoumenImagePath.MaximumLength = (USHORT)sizeof(g_DefaultImagePath);

    KeInitializeMutex(&g_HypervisorLock, 0);
    NoumenHookInitialize();
}

static
ULONG
NoumenActiveProcessorCount(
    VOID
    )
{
    ULONG count;

    count = KeQueryActiveProcessorCount(NULL);

    if (count == 0) {
        count = 1;
    }

    if (count > NOUMEN_MAX_PROCESSORS) {
        count = NOUMEN_MAX_PROCESSORS;
    }

    return count;
}

static
ULONG
NoumenSelectProcessor(
    _In_ BOOLEAN RandomizeCore,
    _In_ ULONG ProcessorCount
    )
{
    LARGE_INTEGER counter;

    if (!RandomizeCore || ProcessorCount <= 1) {
        return 0;
    }

    counter = KeQueryPerformanceCounter(NULL);

    return (ULONG)((ULONG64)counter.QuadPart % ProcessorCount);
}

//
// ---- OS 引导信息 ---------------------------------------------------------
//
// 只填 `KernelArgs`，不解析、不遍历：hypervisor 不解释这些字段，uapp 通过
// `GetKernelArgs` 读到同一份后自己做偏移表、EPROCESS/PEB 遍历。
//
// 为什么用“从 &PsInitialSystemProcess 往下扫 MZ”而不是 PsLoadedModuleList：
// 后者没有稳定的 WDK 类型（KLDR_DATA_TABLE_ENTRY 在 km 头里不可见），而扫
// 页对齐的 MZ + PE 签名不依赖任何结构布局，代价只有几十次内存读。
//


//
// 把物理区间表写进镜像尾部的预留区（`PhysMapSize == 0` 时什么也不做，
// 于是 `PhysMapCount` 保持 0，`KernelArgs.PhysMapBase` 填 0）。
//
static
VOID
NoumenStorePhysMap(
    _Inout_ PNOUMEN_ELF_IMAGE Image,
    _In_ const PHYSICAL_MEMORY_RANGE *Ranges,
    _In_ ULONG Count
    )
{
    if (Image == NULL || Ranges == NULL || Count == 0 || Image->PhysMapSize == 0) {
        return;
    }

    RtlCopyMemory(
        (PUCHAR)Image->ImageBase + Image->PhysMapOffset,
        Ranges,
        (SIZE_T)Count * sizeof(PHYSICAL_MEMORY_RANGE));

    Image->PhysMapCount = Count;
}
static
NTSTATUS
NoumenStartLocked(
    _In_ BOOLEAN SingleCore,
    _In_ ULONG ProcessorIndex,
    _In_ ULONG CpuCount
    )
{
    NOUMEN_KERNEL_ARGS kernelArgs;
    PHYSICAL_ADDRESS cr3Physical;
    PHYSICAL_MEMORY_RANGE *ranges;
    ULONG physCount;
    ULONG physBytes;
    NTSTATUS status;
    ULONG i;
    int result;

    InterlockedExchange(&g_NoumenHypervisor.State, NoumenStateLoading);
    g_NoumenHypervisor.LastStatus = STATUS_SUCCESS;

    if (!g_NoumenHypervisor.ImageFromMemory) {
        NoumenElfFree(&g_NoumenHypervisor.Image);

#if NOUMEN_PHYS_MAP
        ranges = MmGetPhysicalMemoryRanges();
        physCount = 0;

        while (ranges != NULL && physCount < NOUMEN_MAX_PHYS_RANGES &&
               ranges[physCount].NumberOfBytes.QuadPart != 0) {
            physCount++;
        }

        physBytes = physCount != 0
            ? (physCount + 1) * (ULONG)sizeof(PHYSICAL_MEMORY_RANGE)
            : 0;
#else
        ranges = NULL;
        physCount = 0;
        physBytes = 0;
#endif

        status = NoumenElfLoadFromFile(&g_NoumenImagePath, physBytes, &g_NoumenHypervisor.Image);

#if NOUMEN_PHYS_MAP
        if (NT_SUCCESS(status)) {
            NoumenStorePhysMap(&g_NoumenHypervisor.Image, ranges, physCount);
        }

        if (ranges != NULL) {
            ExFreePool(ranges);
            ranges = NULL;
        }
#endif


        if (!NT_SUCCESS(status)) {
            g_NoumenHypervisor.LastStatus = status;
            InterlockedExchange(&g_NoumenHypervisor.State, NoumenStateFailed);
            return status;
        }
    }

    if (g_NoumenHypervisor.Image.ImageBase == NULL ||
        g_NoumenHypervisor.Image.EntryPoint == NULL) {
        status = STATUS_INVALID_IMAGE_FORMAT;
        g_NoumenHypervisor.LastStatus = status;
        InterlockedExchange(&g_NoumenHypervisor.State, NoumenStateFailed);
        return status;
    }

    status = NoumenBuildKernelPfnList();

    if (!NT_SUCCESS(status)) {
        g_NoumenHypervisor.LastStatus = status;
        InterlockedExchange(&g_NoumenHypervisor.State, NoumenStateFailed);
        return status;
    }

    kernelArgs = g_NoumenHypervisor.KernelArgs;

    //
    // 无论这份参数来自 Start 的自动填充还是 SetKernelArgs，都盖一次版本号：
    // hypervisor 会先校验它，v1 的 96 字节结构与 v2 不能混用。
    //
    kernelArgs.Version = NOUMEN_KARGS_VERSION;

    if (!g_NoumenHypervisor.KernelArgsInitialized) {
        kernelArgs.SystemCr3 = __readcr3() & 0x000FFFFFFFFFF000ULL;

        cr3Physical.QuadPart = kernelArgs.SystemCr3;
        kernelArgs.SystemCr3Virt = (UINT64)(ULONG_PTR)MmGetVirtualForPhysical(cr3Physical);

        kernelArgs.KernelBase = (UINT64)(ULONG_PTR)g_NoumenHypervisor.Image.ImageBase;
        kernelArgs.KernelSize = g_NoumenHypervisor.Image.ImageSize;
        kernelArgs.SymbolBase = (UINT64)(ULONG_PTR)g_NoumenHypervisor.Image.SymbolTable;
        kernelArgs.SymbolSize = g_NoumenHypervisor.Image.SymbolTableSize;
        kernelArgs.SymbolCount = g_NoumenHypervisor.Image.SymbolCount;
        kernelArgs.StringBase = (UINT64)(ULONG_PTR)g_NoumenHypervisor.Image.StringTable;
        kernelArgs.StringSize = g_NoumenHypervisor.Image.StringTableSize;

#if NOUMEN_ENABLE_LOGGER
        kernelArgs.LogBase = (UINT64)(ULONG_PTR)NoumenLogBuffer();
        kernelArgs.LogSize = NoumenLogBufferSize();
#else
        kernelArgs.LogBase = 0;
        kernelArgs.LogSize = 0;
#endif

        kernelArgs.Version = NOUMEN_KARGS_VERSION;

        // 只填内存层参数：物理区间供 `MEM_MAP`。OS 语义由 uapp 负责。
        // PhysMap 可选：预留了尾部就指向镜像尾部，否则 Base = 0（未提供）。
        // hypervisor 的 MEM_MAP 在 Base = 0 时返回 0 段，物理访问退化为
        // pa < DIRECT_MAP_SIZE 直映射。
        if (g_NoumenHypervisor.Image.PhysMapCount != 0) {
            kernelArgs.PhysMapBase =
                (UINT64)(ULONG_PTR)g_NoumenHypervisor.Image.ImageBase +
                g_NoumenHypervisor.Image.PhysMapOffset;
            kernelArgs.PhysMapCount = g_NoumenHypervisor.Image.PhysMapCount;
        } else {
            kernelArgs.PhysMapBase = 0;
            kernelArgs.PhysMapCount = 0;
        }
    }

#if !NOUMEN_PANIC_DETAIL
    kernelArgs.SymbolBase = 0;
    kernelArgs.SymbolSize = 0;
    kernelArgs.SymbolCount = 0;
    kernelArgs.StringBase = 0;
    kernelArgs.StringSize = 0;
#endif

    kernelArgs.CpuCount = (UINT8)CpuCount;
    kernelArgs.KernelPfnBase = (UINT64)(ULONG_PTR)g_KernelPfnList;
    kernelArgs.KernelPfnCount = g_KernelPfnCount;

    //
    // uapp 若下发过偏移表，就并进 KernelArgs；没下发时保持全 0，hypervisor
    // 据此认为“没有偏移表”。
    //
    if (g_NoumenHypervisor.WinOffsetsProvided) {
        kernelArgs.WinOffsets = g_NoumenHypervisor.WinOffsets;
    } else {
        RtlZeroMemory(&kernelArgs.WinOffsets, sizeof(kernelArgs.WinOffsets));
    }

    g_NoumenHypervisor.CpuCount = CpuCount;
    g_NoumenHypervisor.SingleCore = SingleCore;
    g_NoumenHypervisor.KernelArgs = kernelArgs;
    g_NoumenHypervisor.KernelArgsInitialized = TRUE;

    g_NoumenHypervisor.EntryInvoked = TRUE;

    result = call_elf2(
        g_NoumenHypervisor.Image.EntryPoint,
        &g_NoumenHypervisor.KernelArgs,
        (VOID *)(ULONG_PTR)g_NoumenHypervisor.HypercallKey);

    if (result != 0) {
        status = STATUS_UNSUCCESSFUL;
        goto Failed;
    }

    if (g_NoumenHypervisor.Image.InitFunction != NULL) {
        if (SingleCore) {
            status = NoumenInitProcessor(ProcessorIndex, &result);

            if (!NT_SUCCESS(status)) {
                goto Failed;
            }

            if (result != 0) {
                status = STATUS_UNSUCCESSFUL;
                goto Failed;
            }
        } else {
            for (i = 0; i < CpuCount; i++) {
                status = NoumenInitProcessor(i, &result);

                if (!NT_SUCCESS(status)) {
                    goto Failed;
                }

                if (result != 0) {
                    status = STATUS_UNSUCCESSFUL;
                    goto Failed;
                }
            }
        }
    }

    g_NoumenHypervisor.LastStatus = STATUS_SUCCESS;
    InterlockedExchange(&g_NoumenHypervisor.State, NoumenStateRunning);

    return STATUS_SUCCESS;

Failed:
    g_NoumenHypervisor.LastStatus = status;
    InterlockedExchange(&g_NoumenHypervisor.State, NoumenStateFailed);

    return status;
}

NTSTATUS
NoumenHypervisorStop(
    VOID
    )
{
    KAFFINITY previousAffinity;
    NTSTATUS status;
    ULONG active;
    ULONG count;
    ULONG cpu;
    ULONG i;

    NoumenHookReleaseAll(TRUE);

    status = KeWaitForMutexObject(&g_HypervisorLock, Executive, KernelMode, FALSE, NULL);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    if (InterlockedCompareExchange(&g_NoumenHypervisor.State, 0, 0) != NoumenStateRunning) {
        KeReleaseMutex(&g_HypervisorLock, FALSE);
        return STATUS_INVALID_DEVICE_STATE;
    }

    //
    // Keep the log thread alive while the CPUs leave VMX, but stop it from
    // pinging: a VMCALL on an already devirtualized CPU would #UD. The thread
    // keeps flushing the log, so the breadcrumbs written by the hypervisor
    // survive a crash in the middle of the stop loop.
    //
    NoumenLogEnablePing(FALSE);
    (VOID)NoumenLogDumpToFile();

    active = KeQueryActiveProcessorCount(NULL);

    if (g_NoumenHypervisor.SingleCore) {
        // Only one CPU was virtualized (StartProcessor, which honours
        // RandomizeCore), so stop exactly once. Looping over CpuCount here would
        // VMCALL an already devirtualized CPU and #UD.
        count = 1;
    } else {
        count = g_NoumenHypervisor.CpuCount != 0 ? g_NoumenHypervisor.CpuCount : 1;
        if (count > active) {
            count = active;
        }
    }

    for (i = 0; i < count; i++) {
        // Single-core mode virtualized StartProcessor only; the rest never had VMX.
        cpu = g_NoumenHypervisor.SingleCore ? g_NoumenHypervisor.StartProcessor : i;

        if (cpu >= active) {
            continue;
        }

        previousAffinity = KeSetSystemAffinityThreadEx((KAFFINITY)(1ULL << cpu));

        //
        // Returns with this CPU already outside VMX operation, continuing right
        // after the STOP hypercall as ordinary Windows code.
        //
        (VOID)NoumenHypercallStop(g_NoumenHypervisor.HypercallKey);

        (VOID)NoumenLogDumpToFile();

        KeRevertToUserAffinityThreadEx(previousAffinity);
    }

    NoumenLogEnablePing(TRUE);
    NoumenLogStop();

    //
    // No CPU is in VMX operation any more: nothing will execute the image again,
    // so it may be freed when the driver unloads.
    //
    g_NoumenHypervisor.EntryInvoked = FALSE;
    g_NoumenHypervisor.LastStatus = STATUS_SUCCESS;
    NoumenFreeKernelPfnList();
    InterlockedExchange(&g_NoumenHypervisor.State, NoumenStateUnloaded);

    KeReleaseMutex(&g_HypervisorLock, FALSE);

    return STATUS_SUCCESS;
}

static
NTSTATUS
NoumenSelectPingProcessor(
    _In_ ULONG Requested,
    _Out_ PULONG Selected
    )
{
    ULONG count;
    ULONG cpu;

    count = g_NoumenHypervisor.CpuCount;

    if (Requested == NOUMEN_HYPERCALL_PROCESSOR_ANY) {
        if (g_NoumenHypervisor.SingleCore) {
            //
            // Only StartProcessor ever ran VMXON; a VMCALL anywhere else would
            // #UD.
            //
            cpu = g_NoumenHypervisor.StartProcessor;
        } else {
            //
            // Every effective processor (0 .. CpuCount-1) ran _init, so probe
            // the one that handles this request. Fall back to StartProcessor
            // when the caller runs outside that set: SetKernelArgs can make
            // CpuCount smaller than the number of active processors.
            //
            cpu = KeGetCurrentProcessorNumber();

            if (cpu >= count) {
                cpu = g_NoumenHypervisor.StartProcessor;
            }
        }
    } else {
        cpu = Requested;

        if (g_NoumenHypervisor.SingleCore) {
            if (cpu != g_NoumenHypervisor.StartProcessor) {
                return STATUS_INVALID_PARAMETER;
            }
        } else if (cpu >= count) {
            return STATUS_INVALID_PARAMETER;
        }
    }

    if (cpu >= sizeof(KAFFINITY) * 8) {
        return STATUS_INVALID_PARAMETER;
    }

    *Selected = cpu;

    return STATUS_SUCCESS;
}

static
BOOLEAN
NoumenPinCurrentThread(
    _In_ ULONG Processor,
    _Out_ PKAFFINITY PreviousAffinity
    )
{
    LARGE_INTEGER interval;
    ULONG attempt;

    //
    // Zero is a valid return value: it means this thread had no previous system
    // affinity, which is the normal state of a user thread. It is NOT a
    // failure, and KeRevertToUserAffinityThreadEx(0) restores the original
    // user affinity. Treating it as an error skipped the revert and left the
    // thread pinned to StartProcessor -- the first call failed and every later
    // call succeeded with the affinity stuck on that CPU.
    //
    *PreviousAffinity = KeSetSystemAffinityThreadEx((KAFFINITY)(1ULL << Processor));

    if (KeGetCurrentProcessorNumber() == Processor) {
        return TRUE;
    }

    //
    // The affinity mask is in place, but the thread can still be running on its
    // old processor until it is rescheduled. Yield at PASSIVE and re-check:
    // executing VMCALL before the move completes would run it on a processor
    // that never executed _init. At DISPATCH_LEVEL the move is deferred until
    // the IRQL drops, so it cannot be waited for here.
    //
    if (KeGetCurrentIrql() > APC_LEVEL) {
        return FALSE;
    }

    interval.QuadPart = -10000; // 1 ms

    for (attempt = 0; attempt < 50; attempt++) {
        (VOID)KeDelayExecutionThread(KernelMode, FALSE, &interval);

        if (KeGetCurrentProcessorNumber() == Processor) {
            return TRUE;
        }
    }

    return FALSE;
}

//
// 必须在已虚拟化的处理器上执行的 hypercall 的公共前奏：与 Start/Stop 串行化，
// 选择处理器，并把调用线程 pin 到那里。对应的
// NoumenHypervisorEndHypercall 负责释放。
//
NTSTATUS
NoumenHypervisorBeginHypercall(
    _In_ ULONG Processor,
    _Out_ PKAFFINITY PreviousAffinity,
    _Out_ PULONG SelectedProcessor
    )
{
    NTSTATUS status;

    status = KeWaitForMutexObject(&g_HypervisorLock, Executive, KernelMode, FALSE, NULL);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    if (InterlockedCompareExchange(&g_NoumenHypervisor.State, 0, 0) != NoumenStateRunning) {
        KeReleaseMutex(&g_HypervisorLock, FALSE);
        return STATUS_INVALID_DEVICE_STATE;
    }

    status = NoumenSelectPingProcessor(Processor, SelectedProcessor);

    if (!NT_SUCCESS(status)) {
        KeReleaseMutex(&g_HypervisorLock, FALSE);
        return status;
    }

    if (!NoumenPinCurrentThread(*SelectedProcessor, PreviousAffinity)) {
        KeRevertToUserAffinityThreadEx(*PreviousAffinity);
        KeReleaseMutex(&g_HypervisorLock, FALSE);
        return STATUS_UNSUCCESSFUL;
    }

    return STATUS_SUCCESS;
}

VOID
NoumenHypervisorEndHypercall(
    _In_ KAFFINITY PreviousAffinity
    )
{
    KeRevertToUserAffinityThreadEx(PreviousAffinity);
    KeReleaseMutex(&g_HypervisorLock, FALSE);
}


NTSTATUS
NoumenHypervisorHypercallPing(
    _In_ UINT64 Nonce,
    _In_ ULONG Processor,
    _Out_ PUINT64 Reply,
    _Out_opt_ PULONG ActualProcessor
    )
{
    KAFFINITY previousAffinity;
    NTSTATUS status;
    ULONG cpu;
    UINT64 pong;

    if (Reply == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    status = NoumenHypervisorBeginHypercall(Processor, &previousAffinity, &cpu);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    pong = NoumenHypercallPing(g_NoumenHypervisor.HypercallKey, Nonce);

    NoumenHypervisorEndHypercall(previousAffinity);

    //
    // Return the raw reply: the caller compares it against PONG_MAGIC ^ Nonce.
    // A reply equal to the key means the VMCALL did not cause a VM exit, which
    // is diagnostic information, not a transport error.
    //
    *Reply = pong;

    if (ActualProcessor != NULL) {
        *ActualProcessor = cpu;
    }

    return STATUS_SUCCESS;
}

NTSTATUS
NoumenHypervisorHideSelf(
    _In_ ULONG Processor,
    _Out_ PUINT64 Reply,
    _Out_opt_ PULONG ActualProcessor
    )
{
    KAFFINITY previousAffinity;
    NTSTATUS status;
    ULONG cpu;
    UINT64 reply;

    if (Reply == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    status = NoumenHypervisorBeginHypercall(Processor, &previousAffinity, &cpu);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    reply = NoumenHypercallHideSelf(g_NoumenHypervisor.HypercallKey);
    NoumenHypervisorEndHypercall(previousAffinity);

    *Reply = reply;
    if (ActualProcessor != NULL) {
        *ActualProcessor = cpu;
    }

    return STATUS_SUCCESS;
}

NTSTATUS
NoumenHypervisorRuntimeState(
    _In_ ULONG Processor,
    _Out_ PNOUMEN_RUNTIME_STATE State,
    _Out_opt_ PULONG ActualProcessor
    )
{
    KAFFINITY previousAffinity;
    NTSTATUS status;
    ULONG cpu;
    UINT64 reply;

    if (State == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    RtlZeroMemory(State, sizeof(*State));
    status = NoumenHypervisorBeginHypercall(Processor, &previousAffinity, &cpu);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    reply = noumen_vmcall3(
        g_NoumenHypervisor.HypercallKey,
        NOUMEN_HYPERCALL_GET_RUNTIME_STATE,
        (UINT64)(ULONG_PTR)State,
        sizeof(*State),
        0);
    NoumenHypervisorEndHypercall(previousAffinity);

    if (ActualProcessor != NULL) {
        *ActualProcessor = cpu;
    }

    if (reply != 0) {
        return STATUS_UNSUCCESSFUL;
    }

    return STATUS_SUCCESS;
}


//
// OS 引导信息（ntoskrnl 基址 / System EPROCESS）。
//
// 这是**驱动**的职责，不是 hypervisor 的：hypervisor 只提供通用内存原语，
// `KernelArgs` 里没有任何 OS 字段。uapp 通过 `GetOsInfo` 拿到这三个值后，
// 自己解析导出、选偏移表、遍历进程/模块。
//
// 定位方式：`RtlPcToFileHeader(ntoskrnl 内任意代码地址)`。不要用“向下扫 MZ”：
// 内核非分页区的无效地址会直接 bugcheck 0x50，`__try/__except` 抓不到。
//
static
ULONG_PTR
NoumenFindNtosBase(
    _Out_ PULONG SizeOut
    )
{
    typedef
    PVOID
    (NTAPI *RTL_PC_TO_FILE_HEADER)(
        _In_ PVOID PcValue,
        _Out_ PVOID *BaseOfImage
        );

    UNICODE_STRING pcRoutineName = RTL_CONSTANT_STRING(L"NtCreateFile");
    UNICODE_STRING headerRoutineName = RTL_CONSTANT_STRING(L"RtlPcToFileHeader");
    RTL_PC_TO_FILE_HEADER headerRoutine;
    PVOID pc;
    PVOID imageBase = NULL;
    ULONG_PTR base;
    ULONG size = 0;

    *SizeOut = 0;

    pc = MmGetSystemRoutineAddress(&pcRoutineName);
    headerRoutine = (RTL_PC_TO_FILE_HEADER)(ULONG_PTR)MmGetSystemRoutineAddress(
        &headerRoutineName);

    if (pc == NULL || headerRoutine == NULL) {
        return 0;
    }

    if (headerRoutine(pc, &imageBase) == NULL || imageBase == NULL) {
        return 0;
    }

    base = (ULONG_PTR)imageBase;

    // 基址一定有效；SEH 只兜底。
    __try {
        PUCHAR probe = (PUCHAR)base;

        if (probe[0] == 'M' && probe[1] == 'Z') {
            ULONG e_lfanew = *(ULONG *)(probe + 0x3C);

            if (e_lfanew >= 0x40 && e_lfanew <= 0x1000 &&
                *(ULONG *)(probe + e_lfanew) == 0x00004550) {
                size = *(ULONG *)(probe + e_lfanew + 0x18 + 0x38);
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        size = 0;
    }

    if (size >= 0x100000 && size <= 0x40000000) {
        *SizeOut = size;
    }

    return base;
}

static
ULONG
NoumenOsBuildNumber(
    VOID
    )
{
    RTL_OSVERSIONINFOW info;

    RtlZeroMemory(&info, sizeof(info));
    info.dwOSVersionInfoSize = sizeof(info);

    if (NT_SUCCESS(RtlGetVersion(&info))) {
        return info.dwBuildNumber;
    }

    return 0;
}

NTSTATUS
NoumenHypervisorGetOsInfo(
    _Out_ PNOUMEN_OS_INFO Info
    )
{
    ULONG size = 0;
    ULONG_PTR base;

    if (Info == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    RtlZeroMemory(Info, sizeof(*Info));

    Info->Version = NOUMEN_OS_INFO_VERSION;
    Info->Build = NoumenOsBuildNumber();

    base = NoumenFindNtosBase(&size);

    if (base != 0) {
        Info->NtosBase = (UINT64)base;
        Info->NtosSize = size;
        Info->Flags |= NOUMEN_OS_INFO_FLAG_NTOS;
    }

    if (PsInitialSystemProcess != NULL) {
        Info->SystemEprocess = (UINT64)(ULONG_PTR)PsInitialSystemProcess;
        Info->Flags |= NOUMEN_OS_INFO_FLAG_EPROCESS;
    }

    return STATUS_SUCCESS;
}


NTSTATUS
NoumenHypervisorReadKernelImage(
    _In_ ULONG Offset,
    _In_ ULONG Length,
    _Out_writes_bytes_(Length) PVOID Output
    )
{
    NTSTATUS waitStatus;
    PUCHAR base;
    ULONG size;
    KAFFINITY previousAffinity = 0;
    BOOLEAN pinned = FALSE;

    if (Output == NULL || Length == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    waitStatus = KeWaitForMutexObject(&g_HypervisorLock, Executive, KernelMode, FALSE, NULL);

    if (!NT_SUCCESS(waitStatus)) {
        return waitStatus;
    }

    base = (PUCHAR)g_NoumenHypervisor.Image.ImageBase;
    size = g_NoumenHypervisor.Image.ImageSize;

    if (base == NULL ||
        Offset > size ||
        Length > size - Offset) {
        KeReleaseMutex(&g_HypervisorLock, FALSE);
        return STATUS_INVALID_ADDRESS;
    }

    //
    // 在 StartProcessor 上读：HideSelf 已经在该核的 EPT 里生效，且 INVEPT
    // 清掉了旧翻译。其它核可能还没 sync，读到真实页会让测试结论错误。
    //
    if (g_NoumenHypervisor.StartProcessor < 64 &&
        KeGetCurrentProcessorNumber() != g_NoumenHypervisor.StartProcessor) {
        previousAffinity = KeSetSystemAffinityThreadEx(
            (KAFFINITY)(1ULL << g_NoumenHypervisor.StartProcessor));
        pinned = TRUE;
    }

    //
    // 这是 guest 侧读取：走 guest 页表 + EPT。HideSelf 之后这里读到的是
    // dummy 全 0；root 侧的 READ_SELF hypercall 才读真实页。
    //
    RtlCopyMemory(Output, base + Offset, Length);

    if (pinned) {
        KeRevertToUserAffinityThreadEx(previousAffinity);
    }

    KeReleaseMutex(&g_HypervisorLock, FALSE);

    return STATUS_SUCCESS;
}

NTSTATUS
NoumenHypervisorStart(
    _In_ BOOLEAN SingleCore,
    _In_ BOOLEAN RandomizeCore
    )
{
    NOUMEN_START_CONTEXT startContext;
    HANDLE threadHandle;
    ULONG cpuCount;
    ULONG processorIndex;
    NTSTATUS status;
    NTSTATUS waitStatus;

    waitStatus = KeWaitForMutexObject(&g_HypervisorLock, Executive, KernelMode, FALSE, NULL);

    if (!NT_SUCCESS(waitStatus)) {
        return waitStatus;
    }

    if (g_NoumenHypervisor.State == NoumenStateRunning) {
        KeReleaseMutex(&g_HypervisorLock, FALSE);
        return STATUS_SUCCESS;
    }

    if (g_NoumenHypervisor.EntryInvoked) {
        KeReleaseMutex(&g_HypervisorLock, FALSE);
        return STATUS_UNSUCCESSFUL;
    }

    cpuCount = NoumenActiveProcessorCount();

    if (g_NoumenHypervisor.KernelArgsInitialized &&
        g_NoumenHypervisor.KernelArgs.CpuCount != 0 &&
        g_NoumenHypervisor.KernelArgs.CpuCount < cpuCount) {
        cpuCount = g_NoumenHypervisor.KernelArgs.CpuCount;
    }

    processorIndex = NoumenSelectProcessor(RandomizeCore, cpuCount);

    g_NoumenHypervisor.StartProcessor = 0;

    KeInitializeEvent(&startContext.Completion, NotificationEvent, FALSE);
    startContext.Status = STATUS_UNSUCCESSFUL;
    startContext.SingleCore = SingleCore;
    startContext.ProcessorIndex = processorIndex;
    startContext.CpuCount = cpuCount;
    threadHandle = NULL;

    status = PsCreateSystemThread(
        &threadHandle,
        THREAD_ALL_ACCESS,
        NULL,
        NULL,
        NULL,
        NoumenStartThread,
        &startContext);

    if (!NT_SUCCESS(status)) {
        KeReleaseMutex(&g_HypervisorLock, FALSE);
        return status;
    }

    KeWaitForSingleObject(&startContext.Completion, Executive, KernelMode, FALSE, NULL);
    ZwClose(threadHandle);

    status = startContext.Status;

    if (NT_SUCCESS(status)) {
#if NOUMEN_ENABLE_LOGGER
        (VOID)NoumenLogDumpToFile();
        (VOID)NoumenLogStart();
#endif
    } else {
        (VOID)NoumenLogDumpFailure("virtualization failed", status);
    }

    KeReleaseMutex(&g_HypervisorLock, FALSE);

    return status;
}

NTSTATUS
NoumenHypervisorGetKernelArgs(
    _Out_ PNOUMEN_KERNEL_ARGS Args
    )
{
    NTSTATUS waitStatus;

    if (Args == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    waitStatus = KeWaitForMutexObject(&g_HypervisorLock, Executive, KernelMode, FALSE, NULL);

    if (!NT_SUCCESS(waitStatus)) {
        return waitStatus;
    }

    *Args = g_NoumenHypervisor.KernelArgs;

    KeReleaseMutex(&g_HypervisorLock, FALSE);

    return STATUS_SUCCESS;
}

NTSTATUS
NoumenHypervisorSetKernelArgs(
    _In_ const NOUMEN_KERNEL_ARGS *Args
    )
{
    NTSTATUS waitStatus;

    if (Args == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    waitStatus = KeWaitForMutexObject(&g_HypervisorLock, Executive, KernelMode, FALSE, NULL);

    if (!NT_SUCCESS(waitStatus)) {
        return waitStatus;
    }

    if (g_NoumenHypervisor.EntryInvoked) {
        KeReleaseMutex(&g_HypervisorLock, FALSE);
        return STATUS_UNSUCCESSFUL;
    }

    g_NoumenHypervisor.KernelArgs = *Args;
    g_NoumenHypervisor.KernelArgsInitialized = TRUE;

    KeReleaseMutex(&g_HypervisorLock, FALSE);

    return STATUS_SUCCESS;
}

NTSTATUS
NoumenHypervisorSetWinOffsets(
    _In_ const NOUMEN_WIN_OFFSETS *Offsets
    )
{
    NTSTATUS waitStatus;

    if (Offsets == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    waitStatus = KeWaitForMutexObject(&g_HypervisorLock, Executive, KernelMode, FALSE, NULL);

    if (!NT_SUCCESS(waitStatus)) {
        return waitStatus;
    }

    if (g_NoumenHypervisor.EntryInvoked) {
        KeReleaseMutex(&g_HypervisorLock, FALSE);
        return STATUS_UNSUCCESSFUL;
    }

    if (Offsets->Build == 0) {
        g_NoumenHypervisor.WinOffsetsProvided = FALSE;
        RtlZeroMemory(&g_NoumenHypervisor.WinOffsets, sizeof(g_NoumenHypervisor.WinOffsets));
    } else {
        g_NoumenHypervisor.WinOffsets = *Offsets;
        g_NoumenHypervisor.WinOffsetsProvided = TRUE;
    }

    KeReleaseMutex(&g_HypervisorLock, FALSE);

    return STATUS_SUCCESS;
}

NTSTATUS
NoumenHypervisorSetImagePath(
    _In_reads_bytes_(Length) const WCHAR *Path,
    _In_ ULONG Length
    )
{
    WCHAR buffer[NOUMEN_IMAGE_PATH_CHARS];
    UNICODE_STRING ntPath;
    NTSTATUS status;
    NTSTATUS waitStatus;

    status = NoumenBuildNtPath(Path, Length, &ntPath, buffer, NOUMEN_IMAGE_PATH_CHARS);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    waitStatus = KeWaitForMutexObject(&g_HypervisorLock, Executive, KernelMode, FALSE, NULL);

    if (!NT_SUCCESS(waitStatus)) {
        return waitStatus;
    }

    if (g_NoumenHypervisor.EntryInvoked) {
        KeReleaseMutex(&g_HypervisorLock, FALSE);
        return STATUS_UNSUCCESSFUL;
    }

    NoumenElfFree(&g_NoumenHypervisor.Image);
    g_NoumenHypervisor.ImageFromMemory = FALSE;
    g_NoumenHypervisor.KernelArgsInitialized = FALSE;
    g_NoumenHypervisor.WinOffsetsProvided = FALSE;
    RtlZeroMemory(&g_NoumenHypervisor.WinOffsets, sizeof(g_NoumenHypervisor.WinOffsets));
    RtlZeroMemory(&g_NoumenHypervisor.KernelArgs, sizeof(g_NoumenHypervisor.KernelArgs));

    RtlCopyMemory(g_NoumenImagePathBuffer, ntPath.Buffer, ntPath.Length + sizeof(WCHAR));
    g_NoumenImagePath.Length = ntPath.Length;
    g_NoumenImagePath.MaximumLength = ntPath.MaximumLength;

    KeReleaseMutex(&g_HypervisorLock, FALSE);

    return STATUS_SUCCESS;
}

NTSTATUS
NoumenHypervisorLoadImageFromMemory(
    _In_reads_bytes_(Size) const VOID *Data,
    _In_ ULONG Size
    )
{
    NTSTATUS status;
    NTSTATUS waitStatus;

    if (Data == NULL || Size == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    waitStatus = KeWaitForMutexObject(&g_HypervisorLock, Executive, KernelMode, FALSE, NULL);

    if (!NT_SUCCESS(waitStatus)) {
        return waitStatus;
    }

    if (g_NoumenHypervisor.EntryInvoked) {
        KeReleaseMutex(&g_HypervisorLock, FALSE);
        return STATUS_UNSUCCESSFUL;
    }

    NoumenElfFree(&g_NoumenHypervisor.Image);
    g_NoumenHypervisor.ImageFromMemory = FALSE;
    g_NoumenHypervisor.KernelArgsInitialized = FALSE;
    g_NoumenHypervisor.WinOffsetsProvided = FALSE;
    RtlZeroMemory(&g_NoumenHypervisor.WinOffsets, sizeof(g_NoumenHypervisor.WinOffsets));
    RtlZeroMemory(&g_NoumenHypervisor.KernelArgs, sizeof(g_NoumenHypervisor.KernelArgs));

    status = NoumenElfLoadFromMemory(Data, Size, 0, &g_NoumenHypervisor.Image);

    if (NT_SUCCESS(status)) {
        g_NoumenHypervisor.ImageFromMemory = TRUE;
    }

    KeReleaseMutex(&g_HypervisorLock, FALSE);

    return status;
}
VOID
NoumenHypervisorCleanup(
    VOID
    )
{
    NTSTATUS waitStatus;

    NoumenHookCleanup();

    waitStatus = KeWaitForMutexObject(&g_HypervisorLock, Executive, KernelMode, FALSE, NULL);

    if (!NT_SUCCESS(waitStatus)) {
        NoumenLogStop();
        return;
    }

    NoumenLogStop();

    if (!g_NoumenHypervisor.EntryInvoked) {
        NoumenElfFree(&g_NoumenHypervisor.Image);
        NoumenLogFree();
        NoumenFreeKernelPfnList();
        }

    InterlockedExchange(&g_NoumenHypervisor.State, NoumenStateUnloaded);

    KeReleaseMutex(&g_HypervisorLock, FALSE);
}
