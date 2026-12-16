#pragma once

#include <ntddk.h>
#include "hypercall.h"

//
// 调用方提供的内核态虚拟地址别名，避免用裸 UINT64 表达不了参数语义。
//
typedef PVOID NOUMEN_HOOK_HANDLER;
typedef PVOID NOUMEN_HOOK_TRAMPOLINE;
typedef PVOID NOUMEN_HOOK_ORIGINAL_FUNCTION;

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
    //
    // 仅 NoumenHookInstallDetourTrampoline 成功时填写：可直接按目标函数签名
    // 调用的原函数入口（origin trampoline 页基址）。其它 hook 类型为 NULL。
    //
    NOUMEN_HOOK_ORIGINAL_FUNCTION OriginalFunction;
} NOUMEN_HOOK_RESULT, *PNOUMEN_HOOK_RESULT;

//
// 安装 DetourInternal hook：hypervisor 在目标页私有副本入口写绝对跳转，
// 由自己生成内部 trampoline，执行被覆盖的原指令后跳回目标函数。目标必须是
// 内核虚拟地址（高半区），用户地址返回 Unsupported。
//
// VirtualAddress：
//   目标函数入口的 guest 内核虚拟地址。hypervisor 从该地址解码并被覆盖的
//   完整指令（不超过内部 trampoline 上限），不能位于页边界导致跨页。
//   hypercall HOOK_INSTALL(5) 的 Rdx 参数。
// Processor：
//   执行 VMCALL 的处理器。NOUMEN_HYPERCALL_PROCESSOR_ANY 表示由驱动选择
//   一个已虚拟化的 CPU，也可以传具体 CPU 号；驱动负责绑核和与 Start/Stop
//   串行化。
// Result：
//   输出参数。`Reply` 为 hypervisor 的 HookError（0 = 成功），没有空闲槽位、
//   地址未映射、指令不可搬迁等情况都在 `Reply` 中报告；`Processor` 为实际
//   执行 hypercall 的 CPU。返回值只表示驱动传输是否成功。
//
NTSTATUS
NoumenHookInstallDetourInternal(
    _In_ UINT64 VirtualAddress,
    _In_ ULONG Processor,
    _Out_ PNOUMEN_HOOK_RESULT Result
    );

//
// 安装 Hide hook：guest 读写该页时看到全 0 私有页，取指仍然执行真实页；
// 与 HideSelf 不同，hide 只作用于指定页。内核地址和用户地址都可以隐藏。
//
// VirtualAddress：
//   要隐藏的页内任意 guest 虚拟地址；hypervisor 按页粒度处理，并沿用该
//   地址所在页的原始 EPT 映射属性。hypercall HOOK_INSTALL(5) 的 Rdx 参数。
// ProcessId：
//   目标进程 PID。0 表示内核虚拟地址；非 0 时驱动 attach 到该进程、probe
//   并锁住目标页，用目标进程 CR3 翻译并向 hypervisor 传入目标页的物理地址
//   提示，同时用 MDL/进程引用保证 hook 存活期间页框号不变。用户态地址必须
//   填写目标进程 PID。
// Processor：
//   执行 VMCALL 的处理器，取值与 NoumenHookInstallDetourInternal 相同。
// Result：
//   与 NoumenHookInstallDetourInternal 相同，`Reply` 为 HookError，`Processor`
//   为实际 CPU。
//
NTSTATUS
NoumenHookInstallHide(
    _In_ UINT64 VirtualAddress,
    _In_ ULONG ProcessId,
    _In_ ULONG Processor,
    _Out_ PNOUMEN_HOOK_RESULT Result
    );

//
// 安装 DetourTrampoline hook：目标必须是内核虚拟地址。调用方提供 proxy
// handler 和 origin trampoline 页；hypervisor 在目标页私有副本入口跳到
// `Handler`，把被覆盖的原指令和跳回目标函数的跳转写入 `Trampoline` 页。
//
// VirtualAddress：
//   目标函数入口的 guest 内核虚拟地址（高半区）。hypercall HOOK_INSTALL(5)
//   的 Rdx 参数。
// Handler：
//   替换目标函数后首先执行的内核函数地址（proxy/replacement handler）。
//   目标页 fake 副本入口用绝对跳转直接进入这里，hypercall HOOK_INSTALL(5)
//   的 R9 参数。它不是 hypervisor 回调，不会收到统一的上下文参数：CPU 以
//   原调用约定直接执行该函数，因此 Handler 必须自行保存需要保存的寄存器，
//   在合适的时机通过普通函数调用进入 Trampoline 执行被覆盖的原指令，再把
//   原函数的返回值返回给调用者。必须是已映射的内核高半区地址，不能为空。
//   Handler 所在页不能使用 NoumenHookInstallHide 隐藏：它属于正常的驱动/内核
//   代码路径，必须保持数据可见和正常执行；隐藏该页会把数据读变成全 0 并
//   触发 Hide 页状态机，破坏 proxy 本身或其它调用方。
// Trampoline：
//   内核态可执行、非分页的 origin 页基址。hypervisor 会把被覆盖的原指令
//   和一条跳回 `VirtualAddress + stolen_len` 的绝对跳转写到该页；hypercall
//   HOOK_INSTALL(5) 的 R10 参数。它由 Handler 通过普通 call 进入：origin
//   执行完被覆盖的原指令后跳回目标函数继续执行，原函数 ret 时返回到 Handler，
//   再由 Handler 返回给原始调用者。页内空间必须足够容纳原指令和跳转，且不能
//   在 hook 存活期间被释放。Trampoline 页可以使用 NoumenHookInstallHide 隐藏：
//   hypervisor 只通过执行视图运行该页，数据读看到全 0，guest 无法读取或修改
//   被写进页里的原始指令；移除 detour 后应先移除 Hide hook，再等所有核 retire
//   且 origin 内调用退出后释放该页。
// Processor：
//   执行 VMCALL 的处理器，取值与 NoumenHookInstallDetourInternal 相同。
// Result：
//   与 NoumenHookInstallDetourInternal 相同；安装成功且 `Reply == 0` 时，
//   `OriginalFunction` 返回与 `Trampoline` 相同的可调用原函数入口，其它 hook
//   类型保持为 NULL。
//
NTSTATUS
NoumenHookInstallDetourTrampoline(
    _In_ UINT64 VirtualAddress,
    _In_ NOUMEN_HOOK_HANDLER Handler,
    _In_ NOUMEN_HOOK_TRAMPOLINE Trampoline,
    _In_ ULONG Processor,
    _Out_ PNOUMEN_HOOK_RESULT Result
    );

//
// 安装用户态（EPT 原生）断点：只接受低半区用户虚拟地址，命中后停在 INT3
// 等待 hypercall 等待表应答；需要在目标进程 CPL3 下执行才会命中。
//
// VirtualAddress：
//   目标用户态虚拟地址（低半区）。hypervisor 在私有 EPT 副本页中放置隐藏
//   的 0xCC，并保存目标偏移；内核地址返回 Unsupported。hypercall
//   HOOK_INSTALL(5) 的 Rdx 参数。
// ProcessId：
//   目标进程 PID，驱动 attach 到该进程并用 MDL 锁住该页，把锁页得到的物理
//   页地址作为 hypervisor 的页提示（避免 KVA shadow 下内核 CR3 翻译不到用户
//   页）。用户地址必须填写目标进程 PID。
// Processor：
//   执行 VMCALL 的处理器，取值与 NoumenHookInstallDetourInternal 相同。
// Result：
//   与 NoumenHookInstallDetourInternal 相同。
//
NTSTATUS
NoumenHookInstallUserBreakpoint(
    _In_ UINT64 VirtualAddress,
    _In_ ULONG ProcessId,
    _In_ ULONG Processor,
    _Out_ PNOUMEN_HOOK_RESULT Result
    );

//
// 移除目标虚拟地址处的 hook。移除由 hypervisor 按 VA 查找槽位并恢复目标页，
// Driver 同时取消该地址上的等待项并释放安装时记录的锁页资源。
//
// VirtualAddress：
//   安装 hook 时传入的 guest 虚拟地址；hypervisor 按安装时记录的 CR3 和
//   偏移匹配对应槽位。hypercall HOOK_REMOVE(6) 的 Rdx 参数。
// ProcessId：
//   目标进程 PID。0 表示内核地址；非 0 时驱动用安装记录里的 EPROCESS
//   attach 到目标进程后发送 VMCALL，并在成功后释放 MDL 和 EPROCESS 引用。
// Processor：
//   执行 VMCALL 的处理器，取值与 NoumenHookInstallDetourInternal 相同。
// Result：
//   与 NoumenHookInstallDetourInternal 相同。
//
NTSTATUS
NoumenHookRemove(
    _In_ UINT64 VirtualAddress,
    _In_ ULONG ProcessId,
    _In_ ULONG Processor,
    _Out_ PNOUMEN_HOOK_RESULT Result
    );
