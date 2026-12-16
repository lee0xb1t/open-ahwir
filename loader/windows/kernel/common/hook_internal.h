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

//
// 让所有已虚拟化 CPU 应用最新一代 hook 状态（HOOK_APPLY）。具体函数 hook
// 模块（deviceio/function_hook.c）复用该内部同步 helper。
//
VOID
_NoumenHookApplyOnAllProcessors(
    VOID
    );
