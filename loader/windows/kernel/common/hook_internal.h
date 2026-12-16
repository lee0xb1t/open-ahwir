#pragma once

#include <ntddk.h>
#include "command.h"

//
// 驱动内部使用的 hook 后端入口。函数名以下划线开头的符号不属于公共接口，
// 公共调用方只应包含 hook.h 并使用 NoumenHook* 系列函数。
//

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
    );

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
    );

NTSTATUS
_NoumenHypervisorEptProxyHookInstall(
    _In_ UINT64 VirtualAddress,
    _In_ ULONG Processor,
    _Out_ PUINT64 Reply,
    _Out_opt_ PULONG ActualProcessor
    );

NTSTATUS
_NoumenHypervisorEptProxyHookRemove(
    _In_ UINT64 VirtualAddress,
    _In_ ULONG Processor,
    _Out_ PUINT64 Reply,
    _Out_opt_ PULONG ActualProcessor
    );

NTSTATUS
_NoumenHypervisorResolveNtCreateFile(
    _Out_ PUINT64 Address
    );

NTSTATUS
_NoumenHypervisorHookNtCreateFile(
    _In_ ULONG Action,
    _In_ ULONG Processor,
    _In_ ULONG MaxRecords,
    _Out_ PNOUMEN_NT_CREATE_FILE_RESPONSE Response,
    _Out_writes_bytes_opt_(MaxRecords * sizeof(NOUMEN_NT_CREATE_FILE_LOG)) PNOUMEN_NT_CREATE_FILE_LOG Records,
    _Out_ PULONG RecordCount
    );
