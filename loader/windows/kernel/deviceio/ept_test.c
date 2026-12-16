#include "driver.h"

//
// 测试页上的函数先铺 14 字节可重定位指令，再在 +14 处返回：
//   mov rax, rcx        ; 3 bytes
//   add rax, 5          ; 4 bytes
//   nop * 7             ; 7 bytes
//   ret                 ; offset 14
// 这样 hypervisor 的 detour 覆盖正好 14 字节，stolen 指令全部可重定位，
// target + 14 正好落在 ret。
//
static const UCHAR g_NoumenEptTestCode[] = {
    0x48, 0x89, 0xC8,
    0x48, 0x83, 0xC0, 0x05,
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
    0xC3
};

#define NOUMEN_EPT_TEST_POOL_TAG 'tSeT'
#define NOUMEN_EPT_TEST_PAGE_SIZE 0x1000UL
#define NOUMEN_EPT_TEST_TARGET_OFFSET 0x100UL
#define NOUMEN_EPT_TEST_CROSS_OFFSET 0xFFAUL
#define NOUMEN_EPT_TEST_EXPECTED_BYTE 0x48
#define NOUMEN_EPT_TEST_MAX_CPUS 64UL

typedef UINT64 (*NOUMEN_EPT_TEST_FUNCTION)(UINT64);

static KMUTEX g_NoumenEptTestLock;

VOID
NoumenEptTestInitialize(
    VOID
    )
{
    KeInitializeMutex(&g_NoumenEptTestLock, 0);
}

static
VOID
NoumenEptTestSerializeCode(
    VOID
    )
{
    int regs[4];

    KeMemoryBarrier();
    __cpuidex(regs, 0, 0);
}

static
BOOLEAN
NoumenEptTestPinProcessor(
    _In_ ULONG Processor,
    _Out_ PKAFFINITY PreviousAffinity
    )
{
    LARGE_INTEGER interval;
    ULONG attempt;

    *PreviousAffinity =
        KeSetSystemAffinityThreadEx((KAFFINITY)(1ULL << Processor));

    if (KeGetCurrentProcessorNumber() == Processor) {
        return TRUE;
    }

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

static
ULONG
NoumenEptTestCollectProcessors(
    _Out_writes_(Capacity) PULONG Processors,
    _In_ ULONG Capacity
    )
{
    ULONG active;
    ULONG count;
    ULONG index;
    ULONG found;

    active = KeQueryActiveProcessorCount(NULL);
    count = g_NoumenHypervisor.SingleCore
        ? 1
        : (g_NoumenHypervisor.CpuCount != 0 ? g_NoumenHypervisor.CpuCount : 1);

    if (count > active) {
        count = active;
    }

    found = 0;

    for (index = 0; index < count; index++) {
        ULONG processor = g_NoumenHypervisor.SingleCore
            ? g_NoumenHypervisor.StartProcessor
            : index;

        if (processor >= active ||
            processor >= sizeof(KAFFINITY) * 8 ||
            found >= Capacity) {
            continue;
        }

        Processors[found++] = processor;
    }

    return found;
}

static
VOID
NoumenEptTestRecordFailure(
    _Inout_ PNOUMEN_EPT_TEST_RESPONSE Response,
    _In_ NTSTATUS Status,
    _In_ UINT64 HookReply
    )
{
    Response->Failures++;

    if (Response->Status == STATUS_SUCCESS) {
        Response->Status = Status;
    }

    if (Response->HookReply == 0 && HookReply != 0) {
        Response->HookReply = HookReply;
    }
}

static
BOOLEAN
NoumenEptTestCheck(
    _Inout_ PNOUMEN_EPT_TEST_RESPONSE Response,
    _In_ BOOLEAN Condition,
    _In_ NTSTATUS FailureStatus,
    _In_ UINT64 HookReply
    )
{
    Response->Checks++;

    if (Condition) {
        return TRUE;
    }

    NoumenEptTestRecordFailure(Response, FailureStatus, HookReply);
    return FALSE;
}

static
BOOLEAN
NoumenEptTestInstallDetour(
    _Inout_ PNOUMEN_EPT_TEST_RESPONSE Response,
    _In_ UINT64 Target
    )
{
    NOUMEN_HOOK_RESULT result;
    NOUMEN_HOOK_RESULT duplicate;
    NTSTATUS status;

    RtlZeroMemory(&result, sizeof(result));
    status = NoumenHookInstallDetourInternal(
        Target,
        NOUMEN_HYPERCALL_PROCESSOR_ANY,
        &result);

    if (!NoumenEptTestCheck(
            Response,
            NT_SUCCESS(status) && result.Reply == 0,
            NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status,
            result.Reply)) {
        return FALSE;
    }

    _NoumenHookApplyOnAllProcessors();

    // 同一地址再次安装必须报告 AlreadyExists(6)，从而确认 hook 槽位确实
    // 处于 active 状态，而不是安装调用被静默忽略。
    RtlZeroMemory(&duplicate, sizeof(duplicate));
    status = NoumenHookInstallDetourInternal(
        Target,
        NOUMEN_HYPERCALL_PROCESSOR_ANY,
        &duplicate);

    NoumenEptTestCheck(
        Response,
        NT_SUCCESS(status) && duplicate.Reply == 6,
        NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status,
        duplicate.Reply);

    return TRUE;
}

static
BOOLEAN
NoumenEptTestInstallHide(
    _Inout_ PNOUMEN_EPT_TEST_RESPONSE Response,
    _In_ UINT64 Target
    )
{
    NOUMEN_HOOK_RESULT result;
    NOUMEN_HOOK_RESULT duplicate;
    NTSTATUS status;

    RtlZeroMemory(&result, sizeof(result));
    status = NoumenHookInstallHide(
        Target,
        0,
        NOUMEN_HYPERCALL_PROCESSOR_ANY,
        &result);

    if (!NoumenEptTestCheck(
            Response,
            NT_SUCCESS(status) && result.Reply == 0,
            NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status,
            result.Reply)) {
        return FALSE;
    }

    _NoumenHookApplyOnAllProcessors();

    RtlZeroMemory(&duplicate, sizeof(duplicate));
    status = NoumenHookInstallHide(
        Target,
        0,
        NOUMEN_HYPERCALL_PROCESSOR_ANY,
        &duplicate);

    NoumenEptTestCheck(
        Response,
        NT_SUCCESS(status) && duplicate.Reply == 6,
        NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status,
        duplicate.Reply);

    return TRUE;
}

static
VOID
NoumenEptTestRemove(
    _Inout_ PNOUMEN_EPT_TEST_RESPONSE Response,
    _In_ UINT64 Target,
    _Inout_ PBOOLEAN LeakPage
    )
{
    NOUMEN_HOOK_RESULT result;
    NTSTATUS status;

    RtlZeroMemory(&result, sizeof(result));
    status = NoumenHookRemove(
        Target,
        0,
        NOUMEN_HYPERCALL_PROCESSOR_ANY,
        &result);

    if (!NoumenEptTestCheck(
            Response,
            NT_SUCCESS(status) && result.Reply == 0,
            NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status,
            result.Reply)) {
        *LeakPage = TRUE;
    }

    _NoumenHookApplyOnAllProcessors();

    if (NT_SUCCESS(status) && result.Reply == 0 && !*LeakPage) {
        volatile UCHAR restored = *(volatile UCHAR *)(ULONG_PTR)Target;

        NoumenEptTestCheck(
            Response,
            restored == NOUMEN_EPT_TEST_EXPECTED_BYTE,
            STATUS_UNSUCCESSFUL,
            0);
    }
}

static
BOOLEAN
NoumenEptTestPrime(
    _Inout_ PNOUMEN_EPT_TEST_RESPONSE Response,
    _In_ PUCHAR Target,
    _In_reads_(ProcessorCount) const ULONG *Processors,
    _In_ ULONG ProcessorCount
    )
{
    NOUMEN_EPT_TEST_FUNCTION function;
    ULONG index;
    ULONG iteration;
    BOOLEAN ok = TRUE;

    function = (NOUMEN_EPT_TEST_FUNCTION)(VOID *)Target;

    for (index = 0; index < ProcessorCount; index++) {
        KAFFINITY previous;
        BOOLEAN pinned;

        pinned = NoumenEptTestPinProcessor(Processors[index], &previous);

        if (!pinned) {
            ok = FALSE;
            NoumenEptTestRecordFailure(Response, STATUS_UNSUCCESSFUL, 0);
        } else {
            NoumenEptTestSerializeCode();

            for (iteration = 0; iteration < 4; iteration++) {
                UINT64 input = 0x1000 + iteration;
                UINT64 value = function(input);
                volatile UCHAR byte = Target[0];

                if (value != input + 5 || byte != NOUMEN_EPT_TEST_EXPECTED_BYTE) {
                    ok = FALSE;
                    NoumenEptTestRecordFailure(Response, STATUS_UNSUCCESSFUL, 0);
                }
            }
        }

        if (pinned) {
            KeRevertToUserAffinityThreadEx(previous);
        }
    }

    return ok;
}

static
BOOLEAN
NoumenEptTestRunDetourOnePage(
    _Inout_ PNOUMEN_EPT_TEST_RESPONSE Response,
    _In_ PUCHAR Page,
    _In_reads_(ProcessorCount) const ULONG *Processors,
    _In_ ULONG ProcessorCount,
    _In_ ULONG Iterations,
    _Inout_ PBOOLEAN LeakPage
    )
{
    NOUMEN_EPT_TEST_FUNCTION function;
    PUCHAR target;
    ULONG index;
    ULONG iteration;
    BOOLEAN ok;

    target = Page + NOUMEN_EPT_TEST_TARGET_OFFSET;
    function = (NOUMEN_EPT_TEST_FUNCTION)(VOID *)target;

    ok = NoumenEptTestPrime(Response, target, Processors, ProcessorCount);

    if (!NoumenEptTestInstallDetour(
            Response,
            (UINT64)(ULONG_PTR)target)) {
        return FALSE;
    }

    for (index = 0; index < ProcessorCount; index++) {
        KAFFINITY previous;
        BOOLEAN pinned;

        pinned = NoumenEptTestPinProcessor(Processors[index], &previous);

        if (!pinned) {
            ok = FALSE;
            NoumenEptTestRecordFailure(Response, STATUS_UNSUCCESSFUL, 0);
        } else {
            for (iteration = 0; iteration < Iterations; iteration++) {
                UINT64 input = 0x2000 + iteration;
                UINT64 value;
                volatile UCHAR byte;

                value = function(input);
                byte = target[0];

                if (value != input + 5 ||
                    byte != NOUMEN_EPT_TEST_EXPECTED_BYTE) {
                    ok = FALSE;
                    NoumenEptTestRecordFailure(
                        Response,
                        STATUS_UNSUCCESSFUL,
                        0);
                }
            }
        }

        if (pinned) {
            KeRevertToUserAffinityThreadEx(previous);
        }
    }

    NoumenEptTestRemove(
        Response,
        (UINT64)(ULONG_PTR)target,
        LeakPage);

    return ok;
}

static
BOOLEAN
NoumenEptTestRunHideOnePage(
    _Inout_ PNOUMEN_EPT_TEST_RESPONSE Response,
    _In_ PUCHAR Page,
    _In_reads_(ProcessorCount) const ULONG *Processors,
    _In_ ULONG ProcessorCount,
    _In_ ULONG Iterations,
    _Inout_ PBOOLEAN LeakPage
    )
{
    NOUMEN_EPT_TEST_FUNCTION function;
    PUCHAR target;
    ULONG index;
    ULONG iteration;
    BOOLEAN ok;

    target = Page + NOUMEN_EPT_TEST_TARGET_OFFSET;
    function = (NOUMEN_EPT_TEST_FUNCTION)(VOID *)target;

    ok = NoumenEptTestPrime(Response, target, Processors, ProcessorCount);

    if (!NoumenEptTestInstallHide(
            Response,
            (UINT64)(ULONG_PTR)target)) {
        return FALSE;
    }

    for (index = 0; index < ProcessorCount; index++) {
        KAFFINITY previous;
        BOOLEAN pinned;

        pinned = NoumenEptTestPinProcessor(Processors[index], &previous);

        if (!pinned) {
            ok = FALSE;
            NoumenEptTestRecordFailure(Response, STATUS_UNSUCCESSFUL, 0);
        } else {
            for (iteration = 0; iteration < Iterations; iteration++) {
                UINT64 input = 0x3000 + iteration;
                UINT64 value;
                volatile UCHAR byte;

                // HideData 视图读应为 0；调用目标进入 HideExec 执行真实代码，
                // 再读回到 HideData，覆盖两条状态切换和失效路径。
                byte = target[0];
                value = function(input);
                byte = target[0];

                if (value != input + 5 || byte != 0) {
                    ok = FALSE;
                    NoumenEptTestRecordFailure(
                        Response,
                        STATUS_UNSUCCESSFUL,
                        0);
                }
            }
        }

        if (pinned) {
            KeRevertToUserAffinityThreadEx(previous);
        }
    }

    NoumenEptTestRemove(
        Response,
        (UINT64)(ULONG_PTR)target,
        LeakPage);

    return ok;
}

static
BOOLEAN
NoumenEptTestRunDetourCrossPage(
    _Inout_ PNOUMEN_EPT_TEST_RESPONSE Response,
    _In_ PUCHAR Page,
    _In_reads_(ProcessorCount) const ULONG *Processors,
    _In_ ULONG ProcessorCount,
    _In_ ULONG Iterations,
    _Inout_ PBOOLEAN LeakPage
    )
{
    NOUMEN_EPT_TEST_FUNCTION function;
    PUCHAR target;
    ULONG index;
    ULONG iteration;
    BOOLEAN ok;

    target = Page + NOUMEN_EPT_TEST_CROSS_OFFSET;
    function = (NOUMEN_EPT_TEST_FUNCTION)(VOID *)target;

    ok = NoumenEptTestPrime(Response, target, Processors, ProcessorCount);

    if (!NoumenEptTestInstallDetour(
            Response,
            (UINT64)(ULONG_PTR)target)) {
        return FALSE;
    }

    for (index = 0; index < ProcessorCount; index++) {
        KAFFINITY previous;
        BOOLEAN pinned;

        pinned = NoumenEptTestPinProcessor(Processors[index], &previous);

        if (!pinned) {
            ok = FALSE;
            NoumenEptTestRecordFailure(Response, STATUS_UNSUCCESSFUL, 0);
        } else {
            for (iteration = 0; iteration < Iterations; iteration++) {
                UINT64 input = 0x4000 + iteration;
                UINT64 value;
                volatile UCHAR byte0;
                volatile UCHAR byte1;

                value = function(input);
                byte0 = Page[NOUMEN_EPT_TEST_CROSS_OFFSET];
                byte1 = Page[NOUMEN_EPT_TEST_PAGE_SIZE];

                if (value != input + 5 ||
                    byte0 != NOUMEN_EPT_TEST_EXPECTED_BYTE ||
                    byte1 != 0x05) {
                    ok = FALSE;
                    NoumenEptTestRecordFailure(
                        Response,
                        STATUS_UNSUCCESSFUL,
                        0);
                }
            }
        }

        if (pinned) {
            KeRevertToUserAffinityThreadEx(previous);
        }
    }

    NoumenEptTestRemove(
        Response,
        (UINT64)(ULONG_PTR)target,
        LeakPage);

    return ok;
}

NTSTATUS
NoumenEptTestRun(
    _In_ const NOUMEN_EPT_TEST_REQUEST *Request,
    _Out_ PNOUMEN_EPT_TEST_RESPONSE Response
    )
{
    NOUMEN_EPT_TEST_REQUEST request;
    NTSTATUS status;
    ULONG processors[NOUMEN_EPT_TEST_MAX_CPUS];
    ULONG processorCount;
    ULONG tests;
    ULONG iterations;
    PVOID raw;
    PUCHAR page;
    BOOLEAN leakPage;
    UINT64 failuresBefore;

    if (Request == NULL || Response == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    request = *Request;
    RtlZeroMemory(Response, sizeof(*Response));
    Response->Version = NOUMEN_EPT_TEST_VERSION;
    Response->Status = STATUS_SUCCESS;

    tests = request.Tests == 0
        ? NOUMEN_EPT_TEST_ALL
        : (request.Tests & NOUMEN_EPT_TEST_ALL);
    if (tests == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    iterations = request.Iterations == 0
        ? NOUMEN_EPT_TEST_DEFAULT_ITERATIONS
        : request.Iterations;
    if (iterations > NOUMEN_EPT_TEST_MAX_ITERATIONS) {
        iterations = NOUMEN_EPT_TEST_MAX_ITERATIONS;
    }

    Response->Tests = tests;
    Response->Iterations = iterations;

    status = KeWaitForMutexObject(
        &g_NoumenEptTestLock,
        Executive,
        KernelMode,
        FALSE,
        NULL);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    if (InterlockedCompareExchange(&g_NoumenHypervisor.State, 0, 0) !=
        NoumenStateRunning) {
        KeReleaseMutex(&g_NoumenEptTestLock, FALSE);
        status = STATUS_INVALID_DEVICE_STATE;
        Response->Status = status;
        return STATUS_SUCCESS;
    }

    processorCount = NoumenEptTestCollectProcessors(
        processors,
        NOUMEN_EPT_TEST_MAX_CPUS);
    Response->Processors = processorCount;

    if (processorCount == 0) {
        Response->Status = STATUS_UNSUCCESSFUL;
        Response->Failures = 1;
        KeReleaseMutex(&g_NoumenEptTestLock, FALSE);
        return STATUS_SUCCESS;
    }

    raw = ExAllocatePoolWithTag(
        NonPagedPoolExecute,
        3 * NOUMEN_EPT_TEST_PAGE_SIZE,
        NOUMEN_EPT_TEST_POOL_TAG);

    if (raw == NULL) {
        Response->Status = STATUS_INSUFFICIENT_RESOURCES;
        Response->Failures = 1;
        KeReleaseMutex(&g_NoumenEptTestLock, FALSE);
        return STATUS_SUCCESS;
    }

    page = (PUCHAR)(((ULONG_PTR)raw +
        NOUMEN_EPT_TEST_PAGE_SIZE - 1) & ~(ULONG_PTR)(NOUMEN_EPT_TEST_PAGE_SIZE - 1));

    RtlFillMemory(page, 2 * NOUMEN_EPT_TEST_PAGE_SIZE, 0x90);
    RtlCopyMemory(
        page + NOUMEN_EPT_TEST_TARGET_OFFSET,
        g_NoumenEptTestCode,
        sizeof(g_NoumenEptTestCode));
    RtlCopyMemory(
        page + NOUMEN_EPT_TEST_CROSS_OFFSET,
        g_NoumenEptTestCode,
        sizeof(g_NoumenEptTestCode));
    NoumenEptTestSerializeCode();

    leakPage = FALSE;

    if ((tests & NOUMEN_EPT_TEST_DETOUR_1PAGE) != 0) {
        failuresBefore = Response->Failures;

        NoumenEptTestRunDetourOnePage(
            Response,
            page,
            processors,
            processorCount,
            iterations,
            &leakPage);

        if (Response->Failures == failuresBefore) {
            Response->Passed |= NOUMEN_EPT_TEST_DETOUR_1PAGE;
        } else {
            Response->Failed |= NOUMEN_EPT_TEST_DETOUR_1PAGE;
        }
    }

    if ((tests & NOUMEN_EPT_TEST_HIDE_1PAGE) != 0) {
        failuresBefore = Response->Failures;

        NoumenEptTestRunHideOnePage(
            Response,
            page,
            processors,
            processorCount,
            iterations,
            &leakPage);

        if (Response->Failures == failuresBefore) {
            Response->Passed |= NOUMEN_EPT_TEST_HIDE_1PAGE;
        } else {
            Response->Failed |= NOUMEN_EPT_TEST_HIDE_1PAGE;
        }
    }

    if ((tests & NOUMEN_EPT_TEST_DETOUR_CROSS_PAGE) != 0) {
        failuresBefore = Response->Failures;

        NoumenEptTestRunDetourCrossPage(
            Response,
            page,
            processors,
            processorCount,
            iterations,
            &leakPage);

        if (Response->Failures == failuresBefore) {
            Response->Passed |= NOUMEN_EPT_TEST_DETOUR_CROSS_PAGE;
        } else {
            Response->Failed |= NOUMEN_EPT_TEST_DETOUR_CROSS_PAGE;
        }
    }

    if (!leakPage) {
        ExFreePoolWithTag(raw, NOUMEN_EPT_TEST_POOL_TAG);
    }

    KeReleaseMutex(&g_NoumenEptTestLock, FALSE);

    return STATUS_SUCCESS;
}
