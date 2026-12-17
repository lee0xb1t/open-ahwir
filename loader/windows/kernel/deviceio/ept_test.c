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

//
// 真实编译出来的驱动函数，放在独立的可执行节里，Hide hook 隐藏这一页时
// 仍必须能正常执行。和上面的合成测试页不同，这里覆盖编译器生成的函数序言
// 与返回值路径。
//
#pragma code_seg(".noumen_ept_real")
#pragma optimize("", off)
__declspec(noinline)
static UINT64
NoumenEptTestRealAdd(
    _In_ UINT64 Value
    )
{
    return Value + 11;
}

__declspec(noinline)
static UINT64
NoumenEptTestRealXor(
    _In_ UINT64 Value
    )
{
    return Value ^ 0x5A5A5A5A5A5A5A5AULL;
}
#pragma optimize("", on)
#pragma code_seg()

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

//
// 直接走 HOOK_INSTALL / HOOK_REMOVE_PAGE / HOOK_RETIRED，而不经过驱动
// hook 记录表，验证这三个 hypercall 本身的副作用：
//   Hide 安装后数据读为 0，按物理页移除后恢复，所有核 retire 后返回 1。
//
static
BOOLEAN
NoumenEptTestRunRawHook(
    _Inout_ PNOUMEN_EPT_TEST_RESPONSE Response,
    _In_ PUCHAR Page,
    _In_ ULONG Processor
    )
{
    PUCHAR target = Page + 0x200;
    UINT64 targetVa = (UINT64)(ULONG_PTR)target;
    UINT64 pagePhysical =
        MmGetPhysicalAddress((PVOID)((ULONG_PTR)target & ~(ULONG_PTR)0xFFF)).QuadPart;
    NOUMEN_HOOK_RESULT result;
    NOUMEN_RUNTIME_STATE state;
    KAFFINITY previous;
    ULONG selected;
    UINT64 reply;
    NTSTATUS status;
    BOOLEAN installed = FALSE;
    BOOLEAN ok = TRUE;

    RtlZeroMemory(&result, sizeof(result));
    RtlZeroMemory(&state, sizeof(state));
    reply = 0;

    status = NoumenHypervisorBeginHypercall(Processor, &previous, &selected);
    if (!NT_SUCCESS(status)) {
        NoumenEptTestRecordFailure(Response, STATUS_UNSUCCESSFUL, 0);
        return FALSE;
    }

    reply = NoumenHypercallHookInstall(
        g_NoumenHypervisor.HypercallKey,
        targetVa,
        NOUMEN_HOOK_KIND_HIDE,
        0,
        0);
    NoumenHypervisorEndHypercall(previous);

    ok = NoumenEptTestCheck(
        Response,
        reply == 0,
        STATUS_UNSUCCESSFUL,
        reply) && ok;
    installed = (reply == 0);

    _NoumenHookApplyOnAllProcessors();

    if (installed) {
        ok = NoumenEptTestCheck(
            Response,
            *target == 0,
            STATUS_UNSUCCESSFUL,
            0) && ok;
    }

    status = NoumenHypervisorRuntimeState(
        NOUMEN_HYPERCALL_PROCESSOR_ANY,
        &state,
        NULL);
    if (NT_SUCCESS(status)) {
        ok = NoumenEptTestCheck(
            Response,
            state.HookActive >= (installed ? 1U : 0U),
            STATUS_UNSUCCESSFUL,
            state.HookActive) && ok;
    } else {
        NoumenEptTestRecordFailure(Response, STATUS_UNSUCCESSFUL, reply);
        ok = FALSE;
    }

    if (installed) {
        status = NoumenHypervisorBeginHypercall(Processor, &previous, &selected);
        if (!NT_SUCCESS(status)) {
            NoumenEptTestRecordFailure(Response, STATUS_UNSUCCESSFUL, 0);
            ok = FALSE;
        } else {
            reply = NoumenHypercallHookRemovePage(
                g_NoumenHypervisor.HypercallKey,
                pagePhysical);
            NoumenHypervisorEndHypercall(previous);

            ok = NoumenEptTestCheck(
                Response,
                reply == 0,
                STATUS_UNSUCCESSFUL,
                reply) && ok;

            _NoumenHookApplyOnAllProcessors();

            ok = NoumenEptTestCheck(
                Response,
                *target == 0x90,
                STATUS_UNSUCCESSFUL,
                0) && ok;
        }
    }

    status = NoumenHypervisorBeginHypercall(Processor, &previous, &selected);
    if (!NT_SUCCESS(status)) {
        NoumenEptTestRecordFailure(Response, STATUS_UNSUCCESSFUL, 0);
        ok = FALSE;
    } else {
        reply = NoumenHypercallHookRetired(g_NoumenHypervisor.HypercallKey);
        NoumenHypervisorEndHypercall(previous);

        ok = NoumenEptTestCheck(
            Response,
            reply == 1,
            STATUS_UNSUCCESSFUL,
            reply) && ok;
    }

    return ok;
}

static
BOOLEAN
NoumenEptTestRunRealFunctions(
    _Inout_ PNOUMEN_EPT_TEST_RESPONSE Response,
    _In_reads_(ProcessorCount) const ULONG *Processors,
    _In_ ULONG ProcessorCount,
    _In_ ULONG Iterations
    )
{
    NOUMEN_EPT_TEST_FUNCTION add = (NOUMEN_EPT_TEST_FUNCTION)(VOID *)NoumenEptTestRealAdd;
    NOUMEN_EPT_TEST_FUNCTION xorValue =
        (NOUMEN_EPT_TEST_FUNCTION)(VOID *)NoumenEptTestRealXor;
    NOUMEN_HOOK_RESULT result;
    UCHAR saved[16];
    UINT64 target = (UINT64)(ULONG_PTR)NoumenEptTestRealAdd;
    ULONG index;
    ULONG iteration;
    NTSTATUS status;
    BOOLEAN installed = FALSE;
    BOOLEAN ok = TRUE;

    RtlCopyMemory(saved, (const VOID *)(ULONG_PTR)target, sizeof(saved));

    ok = NoumenEptTestCheck(
        Response,
        add(0x1234) == 0x1234 + 11 &&
            xorValue(0x1234) == (0x1234 ^ 0x5A5A5A5A5A5A5A5AULL),
        STATUS_UNSUCCESSFUL,
        0) && ok;

    RtlZeroMemory(&result, sizeof(result));
    status = NoumenHookInstallHide(
        target,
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
    installed = TRUE;
    _NoumenHookApplyOnAllProcessors();

    ok = NoumenEptTestCheck(
        Response,
        *(volatile UCHAR *)(ULONG_PTR)target == 0,
        STATUS_UNSUCCESSFUL,
        0) && ok;

    for (index = 0; index < ProcessorCount; index++) {
        KAFFINITY previous;
        BOOLEAN pinned = NoumenEptTestPinProcessor(Processors[index], &previous);

        if (!pinned) {
            ok = FALSE;
            NoumenEptTestRecordFailure(Response, STATUS_UNSUCCESSFUL, 0);
            continue;
        }

        for (iteration = 0; iteration < Iterations; iteration++) {
            volatile UINT64 input = 0x2000 + iteration;
            UINT64 expectedAdd = input + 11;
            UINT64 expectedXor = input ^ 0x5A5A5A5A5A5A5A5AULL;

            if (add(input) != expectedAdd || xorValue(input) != expectedXor) {
                ok = FALSE;
                NoumenEptTestRecordFailure(Response, STATUS_UNSUCCESSFUL, 0);
            }
        }

        KeRevertToUserAffinityThreadEx(previous);
    }

    if (installed) {
        RtlZeroMemory(&result, sizeof(result));
        status = NoumenHookRemove(
            target,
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

        ok = NoumenEptTestCheck(
            Response,
            RtlCompareMemory(
                (const VOID *)(ULONG_PTR)target,
                saved,
                sizeof(saved)) == sizeof(saved),
            STATUS_UNSUCCESSFUL,
            0) && ok;
        ok = NoumenEptTestCheck(
            Response,
            add(0x1234) == 0x1234 + 11,
            STATUS_UNSUCCESSFUL,
            0) && ok;
    }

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

    if ((tests & NOUMEN_EPT_TEST_RAW_HOOK) != 0) {
        failuresBefore = Response->Failures;

        NoumenEptTestRunRawHook(
            Response,
            page,
            processors[0]);

        if (Response->Failures == failuresBefore) {
            Response->Passed |= NOUMEN_EPT_TEST_RAW_HOOK;
        } else {
            Response->Failed |= NOUMEN_EPT_TEST_RAW_HOOK;
        }
    }

    if ((tests & NOUMEN_EPT_TEST_REAL_FUNCTION) != 0) {
        failuresBefore = Response->Failures;

        NoumenEptTestRunRealFunctions(
            Response,
            processors,
            processorCount,
            iterations);

        if (Response->Failures == failuresBefore) {
            Response->Passed |= NOUMEN_EPT_TEST_REAL_FUNCTION;
        } else {
            Response->Failed |= NOUMEN_EPT_TEST_REAL_FUNCTION;
        }
    }

    if (!leakPage) {
        ExFreePoolWithTag(raw, NOUMEN_EPT_TEST_POOL_TAG);
    }

    KeReleaseMutex(&g_NoumenEptTestLock, FALSE);

    return STATUS_SUCCESS;
}
