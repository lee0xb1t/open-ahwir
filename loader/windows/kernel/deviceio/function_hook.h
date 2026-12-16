#pragma once

#include <ntddk.h>
#include "command.h"

//
// deviceio 驱动的具体函数 hook 模块：实现 NtCreateFile hook（VMX EPT proxy /
// SVM NPT 函数 hook）、命中日志和 origin/trampoline 生命周期。
//
// 通用 hook 能力仍在 common/hook.h 的 NoumenHook* 接口中；本模块只处理具体
// 目标函数，仅供 deviceio 驱动内部使用。
//

VOID
NoumenFunctionHookInitialize(
    VOID
    );

//
// 驱动卸载兜底清理：释放 NtCreateFile 状态、proxy origin 和日志/trampoline。
//
VOID
NoumenFunctionHookCleanup(
    VOID
    );

//
// Stop 之前摘掉具体函数 hook（NtCreateFile 与 VMX proxy），并释放锁页资源。
//
VOID
NoumenFunctionHookReleaseAll(
    _In_ BOOLEAN RemoveFromHypervisor
    );

//
// 解析 ntoskrnl!NtCreateFile 地址。
//
NTSTATUS
NoumenFunctionHookResolveNtCreateFile(
    _Out_ PUINT64 Address
    );

//
// 命令 14（HookNtCreateFile）实现：Action 为 NOUMEN_NTCF_ACTION_*，
// INSTALL/REMOVE/READ_LOG 语义与既有 IOCTL ABI 保持一致。
//
NTSTATUS
NoumenFunctionHookNtCreateFile(
    _In_ ULONG Action,
    _In_ ULONG Processor,
    _In_ ULONG MaxRecords,
    _Out_ PNOUMEN_NT_CREATE_FILE_RESPONSE Response,
    _Out_writes_bytes_opt_(MaxRecords * sizeof(NOUMEN_NT_CREATE_FILE_LOG)) PNOUMEN_NT_CREATE_FILE_LOG Records,
    _Out_ PULONG RecordCount
    );

//
// 命令 9 历史 kind 3（DETOUR_TRAMPOLINE）的 VMX NtCreateFile proxy 安装/移除。
// 公共调用方应使用 hook.h 中的 NoumenHookInstallDetourTrampoline / NoumenHookRemove。
//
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
