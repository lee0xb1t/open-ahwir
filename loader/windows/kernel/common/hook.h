#pragma once

#include <ntddk.h>
#include "command.h"

//
// 一次 hook 操作的统一返回值。
//
// `Reply` 是 hypervisor 的原始 HookError：0 成功，否则是 command.h 中列出的
// 错误编号；`Processor` 是实际执行 hypercall 的处理器。传输成功但 `Reply`
// 非 0 仍然返回 STATUS_SUCCESS，调用方需要同时检查两者。
//
typedef struct _NOUMEN_HOOK_RESULT
{
    UINT64 Reply;
    ULONG Processor;
    ULONG Reserved;
} NOUMEN_HOOK_RESULT, *PNOUMEN_HOOK_RESULT;

//
// 安装一个 VMX/EPT hook。
//
// `Kind` 为 NOUMEN_HOOK_KIND_DETOUR_INTERNAL / HIDE / USER_BREAKPOINT。
// `Processor` 为 NOUMEN_HYPERCALL_PROCESSOR_ANY 或具体 CPU 号。`ProcessId`
// 为 0 表示内核地址；非 0 时驱动 attach 到该进程并锁住目标页。
// `Handler` 是保留字段，普通调用填 0；用户断点未走驱动锁页时才会作为页
// 物理地址提示传给 hypervisor。
//
NTSTATUS
NoumenHookInstallEpt(
    _In_ UINT64 VirtualAddress,
    _In_ ULONG Kind,
    _In_ ULONG Processor,
    _In_ ULONG ProcessId,
    _In_ UINT64 Handler,
    _Out_ PNOUMEN_HOOK_RESULT Result
    );

//
// 移除 VirtualAddress 处的 EPT hook。`ProcessId` 用来匹配安装记录并把
// hypervisor 调用放在目标进程的 CR3 下；内核地址填 0。
//
NTSTATUS
NoumenHookRemoveEpt(
    _In_ UINT64 VirtualAddress,
    _In_ ULONG Processor,
    _In_ ULONG ProcessId,
    _Out_ PNOUMEN_HOOK_RESULT Result
    );

//
// 安装一个 SVM/NPT hook。`Method` 是 NOUMEN_SVM_METHOD_*，`Kind` 使用与
// EPT 相同的 NOUMEN_HOOK_KIND_* 编号。
//
// 普通 byte-patch/hide/detour-direct 调用把 `Handler`/`Trampoline` 填 0；
// NOUMEN_SVM_METHOD_NPT_HOOK 需要调用方提供内核 handler 和可执行
// trampoline。常规的 NtCreateFile 函数 hook 由下面的
// NoumenHookInstallNtCreateFile 封装，不需要调用方自行准备这两个地址。
//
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
    );

//
// 移除 VirtualAddress 处的 SVM/NPT hook。
//
NTSTATUS
NoumenHookRemoveSvm(
    _In_ UINT64 VirtualAddress,
    _In_ ULONG Processor,
    _In_ ULONG ProcessId,
    _Out_ PNOUMEN_HOOK_RESULT Result
    );

//
// 安装驱动内置的 NtCreateFile hook（SVM 走 NPT 函数 hook，VMX 走
// DetourTrampoline proxy）。`Response` 由驱动填充，`Reply`/`Installed` 等
// 字段语义与命令 14 相同。
//
NTSTATUS
NoumenHookInstallNtCreateFile(
    _In_ ULONG Processor,
    _Out_ PNOUMEN_NT_CREATE_FILE_RESPONSE Response
    );

//
// 移除驱动内置的 NtCreateFile hook。trampoline 页保留复用，释放时机由驱动
// 在停止 hypervisor 后统一处理。
//
NTSTATUS
NoumenHookRemoveNtCreateFile(
    _In_ ULONG Processor,
    _Out_ PNOUMEN_NT_CREATE_FILE_RESPONSE Response
    );

//
// 读取 NtCreateFile hook 的环形命中日志。`MaxRecords` 为本次最多返回的条数，
// 0 表示不限制（调用方按输出缓冲容量控制上限）。`RecordCount` 返回写入
// `Records` 的条数。
//
NTSTATUS
NoumenHookReadNtCreateFileLog(
    _In_ ULONG MaxRecords,
    _Out_ PNOUMEN_NT_CREATE_FILE_RESPONSE Response,
    _Out_writes_bytes_opt_(MaxRecords * sizeof(NOUMEN_NT_CREATE_FILE_LOG)) PNOUMEN_NT_CREATE_FILE_LOG Records,
    _Out_ PULONG RecordCount
    );

//
// 以下函数保留原有入口名和参数，供既有调用方使用。
//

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
    );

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
    );

//
// 解析 ntoskrnl 导出的 NtCreateFile 地址，供调用方自行安装测试断点。
//
NTSTATUS
NoumenHypervisorResolveNtCreateFile(
    _Out_ PUINT64 Address
    );

NTSTATUS
NoumenHypervisorHookNtCreateFile(
    _In_ ULONG Action,
    _In_ ULONG Processor,
    _In_ ULONG MaxRecords,
    _Out_ PNOUMEN_NT_CREATE_FILE_RESPONSE Response,
    _Out_writes_bytes_opt_(MaxRecords * sizeof(NOUMEN_NT_CREATE_FILE_LOG)) PNOUMEN_NT_CREATE_FILE_LOG Records,
    _Out_ PULONG RecordCount
    );
