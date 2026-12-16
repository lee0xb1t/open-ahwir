#include "common.h"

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
