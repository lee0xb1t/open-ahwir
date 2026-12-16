#pragma once

#include <ntddk.h>
#include "command.h"
#include "hypercall.h"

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
// 统一 hook 类型。数值与 hypercall ABI 的 NOUMEN_HOOK_KIND_* 一致；以后增加
// SVM hook 时继续复用这些类型，调用方不需要切换接口。
//
typedef enum _NOUMEN_HOOK_KIND
{
    NoumenHookKindDetourInternal = NOUMEN_HOOK_KIND_DETOUR_INTERNAL,
    NoumenHookKindHide = NOUMEN_HOOK_KIND_HIDE,
    NoumenHookKindDetourTrampoline = NOUMEN_HOOK_KIND_DETOUR_TRAMPOLINE,
    NoumenHookKindUserBreakpoint = NOUMEN_HOOK_KIND_USER_BREAKPOINT
} NOUMEN_HOOK_KIND, *PNOUMEN_HOOK_KIND;

//
// Handler 和 Trampoline 都是调用方提供的内核态虚拟地址：
// - NOUMEN_HOOK_HANDLER：hook 命中后执行的 handler 地址；
// - NOUMEN_HOOK_TRAMPOLINE：调用方准备的可执行 trampoline 页基址。
//
// 当前 VMX 通用入口只透传这两个值；普通 detour/hide/用户断点调用传 NULL。
// 需要自定义 handler/trampoline 的调用方必须提供内核可执行内存。
//
typedef PVOID NOUMEN_HOOK_HANDLER;
typedef PVOID NOUMEN_HOOK_TRAMPOLINE;

//
// 统一安装入口。
//
// VirtualAddress：目标 guest 虚拟地址；ProcessId == 0 表示内核地址，非 0 时
// 驱动 attach 到目标进程并锁住目标页。Processor 为
// NOUMEN_HYPERCALL_PROCESSOR_ANY 或具体 CPU 号。
//
// 当前只有 VMX/EPT hook 接入本入口；以后 SVM hook 支持后，由本入口按当前
// 后端分发，调用方接口不变。
//
NTSTATUS
NoumenHookInstall(
    _In_ UINT64 VirtualAddress,
    _In_ NOUMEN_HOOK_KIND Kind,
    _In_ ULONG Processor,
    _In_ ULONG ProcessId,
    _In_opt_ NOUMEN_HOOK_HANDLER Handler,
    _In_opt_ NOUMEN_HOOK_TRAMPOLINE Trampoline,
    _Out_ PNOUMEN_HOOK_RESULT Result
    );

//
// 统一移除入口。ProcessId 用于匹配安装记录并把 hypervisor 调用放到目标进程
// 的 CR3 下；内核地址填 0。
//
NTSTATUS
NoumenHookRemove(
    _In_ UINT64 VirtualAddress,
    _In_ ULONG Processor,
    _In_ ULONG ProcessId,
    _Out_ PNOUMEN_HOOK_RESULT Result
    );

//
// 以下函数保留原有入口名和参数，供既有调用方使用。NtCreateFile 是驱动内置的
// 组合 hook，仍然由 NoumenHypervisorHookNtCreateFile（命令 14 的实现）负责，
// 不属于通用 NoumenHookInstall 接口。
//

//
// 在运行 guest 的处理器上安装或移除 `VirtualAddress` 处的 EPT hook / 隐藏
// 断点；处理器选择方式与 ping hypercall 相同。`Kind` 是
// NOUMEN_HOOK_KIND_BREAKPOINT / USER_BREAKPOINT / DETOUR_INTERNAL / HIDE /
// DETOUR_TRAMPOLINE，`Remove` 置位时忽略。
//
// `ProcessId` 非 0 时，loader 查找进程、attach 到它、probe 并锁住目标页，并在
// 发 VMCALL 期间保持 attach，因此 hypervisor 看到的是目标进程的 CR3。r3 地址
// 必须这样做。锁页还会在 hook 存活期间固定该页，使页框号在换出/换入后不变。
//
// `DETOUR_TRAMPOLINE` 是驱动自有的 NtCreateFile proxy hook：驱动分配 origin
// 页、把 proxy（NoumenNtCreateFileHandler）和 origin VA 交给 hypervisor；
// `Handler` 参数被忽略，`Trampoline` 是驱动填好的 origin 页基址。
//
// `Reply` 接收 hypervisor 的原始 hook 状态：0 成功，否则是 command.h 里的
// HookError 编号。非 0 状态仍算传输成功。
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

//
// SVM/NPT hook with an explicit debug method (NOUMEN_SVM_METHOD_*).
// DR breakpoints use the linear VA directly and do not need a locked page.
//
// `Method == NOUMEN_SVM_METHOD_NPT_HOOK`（5）是 NPT 函数 hook：`Handler` 和
// `Trampoline` 必须是**内核** VA，且 trampoline 必须是非分页可执行内存——
// hypervisor 会往里写代码。这两个地址只有驱动能分配，所以正常入口是
// `NoumenHypervisorHookNtCreateFile`（命令 14）；这里保留通用入口是为了以后
// 加别的目标函数。
//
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
// 解析 ntoskrnl 导出的 NtCreateFile 地址，供 uapp 安装测试断点。
//
NTSTATUS
NoumenHypervisorResolveNtCreateFile(
    _Out_ PUINT64 Address
    );

//
// NtCreateFile 的 NPT 函数 hook（`NoumenCommandHookNtCreateFile` 的实现）。
//
// `Action` 是 NOUMEN_NTCF_ACTION_INSTALL / REMOVE / READ_LOG：
//
// - INSTALL：解析 `NtCreateFile`，确保 NonPagedPool trampoline 已分配，
//   然后发 hypercall 0x3A，把 handler/trampoline 交给 SVM 后端。返回的
//   `Response->Reply` 是 hypervisor 的 HookError（0 = 成功）；非 0 也是
//   “传输成功”，由调用方展示。
// - REMOVE：发 hypercall 0x31，成功则清除安装状态。trampoline 保留复用。
// - READ_LOG：把环形缓冲里最新的 `MaxRecords` 条记录复制到 `Records`。
//
// handler 在 guest 内核里执行，只记录 ObjectName/DesiredAccess/
// CreateDisposition 等参数，不阻塞、不修改调用。详细栈布局见 hook.c。
//
NTSTATUS
NoumenHypervisorHookNtCreateFile(
    _In_ ULONG Action,
    _In_ ULONG Processor,
    _In_ ULONG MaxRecords,
    _Out_ PNOUMEN_NT_CREATE_FILE_RESPONSE Response,
    _Out_writes_bytes_opt_(MaxRecords * sizeof(NOUMEN_NT_CREATE_FILE_LOG)) PNOUMEN_NT_CREATE_FILE_LOG Records,
    _Out_ PULONG RecordCount
    );
