#pragma once

#include <ntddk.h>

#define NOUMEN_HYPERCALL_KEY          0x10F2CULL
#define NOUMEN_HYPERCALL_FLUSH_LOGS    1ULL
#define NOUMEN_HYPERCALL_LOGGER_INFO   2ULL
#define NOUMEN_HYPERCALL_PING         3ULL
#define NOUMEN_HYPERCALL_STOP         4ULL
#define NOUMEN_HYPERCALL_HOOK_INSTALL 5ULL
#define NOUMEN_HYPERCALL_HOOK_REMOVE  6ULL
#define NOUMEN_HYPERCALL_HOOK_REMOVE_PAGE 7ULL
#define NOUMEN_HYPERCALL_HOOK_APPLY   20ULL
#define NOUMEN_HYPERCALL_USER_BREAKPOINT_COMMIT 21ULL
#define NOUMEN_HYPERCALL_HOOK_RETIRED 22ULL
#define NOUMEN_HYPERCALL_PONG_MAGIC   0x504F4E47UL
#define NOUMEN_HYPERCALL_HIDE_SELF    9ULL
#define NOUMEN_HYPERCALL_SET_PHYS_MEMORY_RANGE 0x25ULL
#define NOUMEN_HYPERCALL_SET_SYSTEM_CR3        0x26ULL
#define NOUMEN_HYPERCALL_GET_SYSTEM_CR3        0x27ULL
#define NOUMEN_HYPERCALL_GET_EXTRA_DATA        0x28ULL
#define NOUMEN_HYPERCALL_SET_EXTRA_DATA        0x29ULL
#define NOUMEN_HYPERCALL_GET_RUNTIME_STATE     0x2AULL
#define NOUMEN_HYPERCALL_READ_SELF             10ULL
#define NOUMEN_HYPERCALL_READ_SELF_EPT         11ULL
#define NOUMEN_HYPERCALL_MEM_QUERY             0x20ULL
#define NOUMEN_HYPERCALL_MEM_BATCH             0x21ULL
#define NOUMEN_HYPERCALL_MEM_SCAN              0x22ULL
#define NOUMEN_HYPERCALL_MEM_MAP               0x23ULL
#define NOUMEN_HYPERCALL_MEM_STATS             0x24ULL
#define NOUMEN_HYPERCALL_SET_WIN_OFFSETS       0x203ULL

//
// SVM-only (NPT) debug methods; ids deliberately distinct from the VMX hook
// commands so the loader can keep both backends behind one UI.
//
#define NOUMEN_HYPERCALL_SVM_HOOK_INSTALL 0x30ULL
#define NOUMEN_HYPERCALL_SVM_HOOK_INSTALL_NPT 0x3AULL
#define NOUMEN_HYPERCALL_SVM_HOOK_REMOVE  0x31ULL
#define NOUMEN_HYPERCALL_SVM_TF_STEP      0x32ULL

#define NOUMEN_SVM_METHOD_BYTE_PATCH   0UL
#define NOUMEN_SVM_METHOD_COPY_EXEC    1UL
#define NOUMEN_SVM_METHOD_TF_STEP      2UL
#define NOUMEN_SVM_METHOD_NX_TRAP      3UL
#define NOUMEN_SVM_METHOD_DR_BREAKPOINT 4UL
#define NOUMEN_SVM_METHOD_NPT_HOOK      5UL

//
// NOUMEN_EPT_HOOK_REQUEST.Kind
//
// 断点在私有页副本里放隐藏的 0xCC；detour_internal 放一条绝对跳转到
// hypervisor 自己的上报 stub；detour_trampoline 放一条绝对跳转到驱动的
// NtCreateFile proxy，并让 proxy 通过 origin 页调用原函数；hide 让读写看到
// 全 0 私有页、执行运行真实页；user_breakpoint 同样是隐藏 0xCC，但命中后
// 停在 INT3 等调试器应答（只支持用户态地址）。detour/hide 只支持内核 VA
// （r3 断点/hide 通过目标进程 PID + attach + 锁页支持）。
//
#define NOUMEN_HOOK_KIND_BREAKPOINT 0UL
#define NOUMEN_HOOK_KIND_DETOUR_INTERNAL     1UL
#define NOUMEN_HOOK_KIND_HIDE       2UL
#define NOUMEN_HOOK_KIND_DETOUR_TRAMPOLINE 3UL
#define NOUMEN_HOOK_KIND_USER_BREAKPOINT 4UL

UINT64
noumen_vmcall(
    _In_ UINT64 Key,
    _In_ UINT64 Function,
    _In_ UINT64 Argument0,
    _In_ UINT64 Argument1
    );

UINT64
noumen_vmcall3(
    _In_ UINT64 Key,
    _In_ UINT64 Function,
    _In_ UINT64 Argument0,
    _In_ UINT64 Argument1,
    _In_ UINT64 Argument2
    );

UINT64
noumen_vmcall4(
    _In_ UINT64 Key,
    _In_ UINT64 Function,
    _In_ UINT64 Argument0,
    _In_ UINT64 Argument1,
    _In_ UINT64 Argument2,
    _In_ UINT64 Argument3
    );

typedef struct _NOUMEN_VMCALL_RESULT
{
    UINT64 Rax;
    UINT64 Rdx;
    UINT64 R8;
    UINT64 R9;
} NOUMEN_VMCALL_RESULT, *PNOUMEN_VMCALL_RESULT;

//
// 捕获 hypercall 返回后的 RAX/RDX/R8/R9；常用命令（MemQuery、MemMap、
// MemStats、LoggerInfo）通过多寄存器返回结果，普通 noumen_vmcall 只能拿到
// RAX，测试和诊断需要完整结果。
//
VOID
noumen_vmcall_result(
    _In_ UINT64 Key,
    _In_ UINT64 Function,
    _In_ UINT64 Argument0,
    _In_ UINT64 Argument1,
    _Out_ PNOUMEN_VMCALL_RESULT Result
    );

UINT64
NoumenHypercallPing(
    _In_ UINT64 Key,
    _In_ UINT64 Nonce
    );

VOID
NoumenHypercallFlushLogs(
    _In_ UINT64 Key,
    _In_ PVOID Buffer,
    _In_ UINT64 Capacity,
    _Out_ PNOUMEN_VMCALL_RESULT Result
    );

VOID
NoumenHypercallLoggerInfo(
    _In_ UINT64 Key,
    _Out_ PNOUMEN_VMCALL_RESULT Result
    );

VOID
NoumenHypercallReadSelf(
    _In_ UINT64 Key,
    _In_ UINT64 PageIndex,
    _In_ PVOID Buffer,
    _Out_ PNOUMEN_VMCALL_RESULT Result
    );

VOID
NoumenHypercallReadSelfEpt(
    _In_ UINT64 Key,
    _In_ UINT64 PageIndex,
    _In_ PVOID Buffer,
    _Out_ PNOUMEN_VMCALL_RESULT Result
    );

VOID
NoumenHypercallMemQuery(
    _In_ UINT64 Key,
    _Out_ PNOUMEN_VMCALL_RESULT Result
    );

UINT64
NoumenHypercallMemBatch(
    _In_ UINT64 Key,
    _In_ UINT64 Ring,
    _In_ UINT64 RingSize,
    _In_ UINT64 DryRun
    );

UINT64
NoumenHypercallMemScan(
    _In_ UINT64 Key,
    _In_ UINT64 Request,
    _In_ UINT64 RequestSize
    );

VOID
NoumenHypercallMemMap(
    _In_ UINT64 Key,
    _In_ PVOID Buffer,
    _In_ UINT64 Capacity,
    _Out_ PNOUMEN_VMCALL_RESULT Result
    );

VOID
NoumenHypercallMemStats(
    _In_ UINT64 Key,
    _In_ PVOID Buffer,
    _In_ UINT64 Capacity,
    _Out_ PNOUMEN_VMCALL_RESULT Result
    );

UINT64
NoumenHypercallHookInstall(
    _In_ UINT64 Key,
    _In_ UINT64 VirtualAddress,
    _In_ UINT64 Kind,
    _In_ UINT64 Handler,
    _In_ UINT64 Trampoline
    );

UINT64
NoumenHypercallHookRemove(
    _In_ UINT64 Key,
    _In_ UINT64 VirtualAddress
    );

UINT64
NoumenHypercallSvmHookInstall(
    _In_ UINT64 Key,
    _In_ UINT64 VirtualAddress,
    _In_ UINT64 Method,
    _In_ UINT64 Kind
    );

UINT64
NoumenHypercallSvmHookInstallNpt(
    _In_ UINT64 Key,
    _In_ UINT64 VirtualAddress,
    _In_ UINT64 Handler,
    _In_ UINT64 Trampoline,
    _In_ UINT64 Kind
    );

UINT64
NoumenHypercallSvmHookRemove(
    _In_ UINT64 Key,
    _In_ UINT64 VirtualAddress
    );

UINT64
NoumenHypercallSvmTfStep(
    _In_ UINT64 Key
    );

//
// 移除 guest 物理页 `PagePhysicalAddress` 上的所有 hook。loader 在虚拟地址
// 不再可用时使用（进程退出或关闭），因此不需要 CR3，也不需要 attach 进程。
// 这是**按页**操作，不是全局 remove-all。
//
UINT64
NoumenHypercallHookRemovePage(
    _In_ UINT64 Key,
    _In_ UINT64 PagePhysicalAddress
    );

//
// 停止**调用 CPU** 的虚拟化：Intel 上 hypervisor 执行 VMXOFF，AMD 上清
// EFER.SVME，然后从 hypercall 指令之后继续运行 guest。返回后该 CPU 不再
// 虚拟化，再次发 hypercall 会 #UD。
//
UINT64
NoumenHypercallStop(
    _In_ UINT64 Key
    );

//
// 让**调用 CPU**立即应用最新一代 hook 状态。安装用户断点时 loader 会按核轮询，
// 保证所有核先把 leaf 切到 clean 视图，之后才写 0xCC（避免可检测窗口）。
//
UINT64
NoumenHypercallHookApply(
    _In_ UINT64 Key
    );

//
// 返回 1 表示所有在线 CPU 都已应用（retire）最新一代 hook；驱动在移除
// DETOUR_TRAMPOLINE 后先逐核 HookApply，再轮询这里，最后才释放 origin 页。
//
UINT64
NoumenHypercallHookRetired(
    _In_ UINT64 Key
    );

//
// 所有核切到 clean 视图之后，把用户断点的 0xCC 真正写进真实页。
//
UINT64
NoumenHypercallUserBreakpointCommit(
    _In_ UINT64 Key,
    _In_ UINT64 VirtualAddress
    );


UINT64
NoumenHypercallHideSelf(
    _In_ UINT64 Key
);

// 用 `PHYSICAL_MEMORY_RANGE[]` 替换 hypervisor 的物理区间缓存，返回复制的
// 区间数。数组布局为 { u64 start; u64 size; }，以 size == 0 结束。
UINT64
NoumenHypercallSetPhysMemoryRange(
    _In_ UINT64 Key,
    _In_ UINT64 Base,
    _In_ UINT64 Count
);

// 更新 hypervisor 使用的 system CR3；返回 0 成功，1 表示 CR3 无效。
UINT64
NoumenHypercallSetSystemCr3(
    _In_ UINT64 Key,
    _In_ UINT64 Cr3
);

UINT64
NoumenHypercallGetSystemCr3(
    _In_ UINT64 Key
    );

UINT64
NoumenHypercallGetExtraData(
    _In_ UINT64 Key
    );

UINT64
NoumenHypercallSetExtraData(
    _In_ UINT64 Key,
    _In_ UINT64 Value
    );

UINT64
NoumenHypercallSetWinOffsets(
    _In_ UINT64 Key,
    _In_ PVOID Offsets,
    _In_ UINT64 Size
    );
