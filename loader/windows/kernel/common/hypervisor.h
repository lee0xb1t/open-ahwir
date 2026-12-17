#pragma once

#include <ntddk.h>
#include "elfloader.h"
#include "command.h"
#include "hook.h"

#define NOUMEN_MAX_PROCESSORS     64

typedef struct _NOUMEN_HYPERVISOR_STATE
{
    volatile LONG State;
    NTSTATUS LastStatus;
    ULONG CpuCount;
    ULONG StartProcessor;
    BOOLEAN SingleCore;
    UINT64 HypercallKey;
    BOOLEAN EntryInvoked;
    BOOLEAN KernelArgsInitialized;
    BOOLEAN ImageFromMemory;
    NOUMEN_KERNEL_ARGS KernelArgs;
    //
    // uapp 通过 `NoumenCommandSetWinOffsets` 下发的偏移表；`Start` 里合并进
    // `KernelArgs.WinOffsets`。`WinOffsetsProvided` 为 FALSE 时保持全 0
// （hypervisor 侧据此认为“没有偏移表”）。
    //
    BOOLEAN WinOffsetsProvided;
    NOUMEN_WIN_OFFSETS WinOffsets;
    NOUMEN_ELF_IMAGE Image;
} NOUMEN_HYPERVISOR_STATE, *PNOUMEN_HYPERVISOR_STATE;

extern NOUMEN_HYPERVISOR_STATE g_NoumenHypervisor;
extern UNICODE_STRING g_NoumenImagePath;

int
call_elf2(
    _In_ void *Function,
    _In_ void *Parameter1,
    _In_ void *Parameter2
    );

VOID
NoumenHypervisorInitialize(
    VOID
    );

NTSTATUS
NoumenHypervisorStart(
    _In_ BOOLEAN SingleCore,
    _In_ BOOLEAN RandomizeCore
    );

//
// Devirtualizes every CPU that was virtualized (one affinity-pinned STOP
// hypercall per CPU). On success the state goes back to Unloaded and the image
// is freed on driver unload; a later Start requires reloading the driver.
//
NTSTATUS
NoumenHypervisorStop(
    VOID
    );

//
// Issues VMCALL(PING) on a processor that runs the guest and returns its raw
// reply. `Processor` is either a concrete processor number or
// NOUMEN_HYPERCALL_PROCESSOR_ANY, in which case the driver selects one:
// StartProcessor in single-core mode, the calling processor in multi-core mode
// (StartProcessor if the caller was not virtualized).
//
// A VMCALL from a processor that is not in VMX non-root operation raises #UD
// (or fails in VMX root operation without a VM exit), so the selection and the
// instruction must happen together. `ActualProcessor` may be NULL when the
// caller does not need the selected number. Returns STATUS_UNSUCCESSFUL when
// the calling thread could not be moved to the selected processor; the VMCALL
// is then not executed.
//
NTSTATUS
NoumenHypervisorHypercallPing(
    _In_ UINT64 Nonce,
    _In_ ULONG Processor,
    _Out_ PUINT64 Reply,
    _Out_opt_ PULONG ActualProcessor
    );

NTSTATUS
NoumenHypervisorBeginHypercall(
    _In_ ULONG Processor,
    _Out_ PKAFFINITY PreviousAffinity,
    _Out_ PULONG SelectedProcessor
    );

VOID
NoumenHypervisorEndHypercall(
    _In_ KAFFINITY PreviousAffinity
    );

// Run HideSelf on a virtualized processor and return the raw reply (hidden
// page count, or UINT32_MAX for failure).
NTSTATUS
NoumenHypervisorHideSelf(
    _In_ ULONG Processor,
    _Out_ PUINT64 Reply,
    _Out_opt_ PULONG ActualProcessor
    );

// Fetch the hypervisor runtime state snapshot through the 0x2A VMCALL.
NTSTATUS
NoumenHypervisorRuntimeState(
    _In_ ULONG Processor,
    _Out_ PNOUMEN_RUNTIME_STATE State,
    _Out_opt_ PULONG ActualProcessor
    );

//
// 从 guest 视角读 hypervisor 镜像的 KernelBase（走 guest 页表 + EPT）。
// HideSelf 之后应读到全 0；root 侧 READ_SELF hypercall 才读真实页。
//
NTSTATUS
NoumenHypervisorReadKernelImage(
    _In_ ULONG Offset,
    _In_ ULONG Length,
    _Out_writes_bytes_(Length) PVOID Output
    );

//
// OS 引导信息：ntoskrnl 基址/大小、NtBuildNumber、System EPROCESS。
//
// 操作系统语义由 uapp 负责；驱动只提供这一份“启动线索”，并且**不放进
// KernelArgs**（那是 hypervisor 的内存层契约）。
//
NTSTATUS
NoumenHypervisorGetOsInfo(
    _Out_ PNOUMEN_OS_INFO Info
    );

NTSTATUS
NoumenHypervisorGetKernelArgs(
    _Out_ PNOUMEN_KERNEL_ARGS Args
    );

NTSTATUS
NoumenHypervisorSetKernelArgs(
    _In_ const NOUMEN_KERNEL_ARGS *Args
    );

//
// 保存 uapp 按 build 选好的 Windows 结构偏移表；在下次 `Start` 时合并进
// `KernelArgs.WinOffsets`。`Build == 0` 视为清除。
//
NTSTATUS
NoumenHypervisorSetWinOffsets(
    _In_ const NOUMEN_WIN_OFFSETS *Offsets
    );

NTSTATUS
NoumenHypervisorSetImagePath(
    _In_reads_bytes_(Length) const WCHAR *Path,
    _In_ ULONG Length
    );

NTSTATUS
NoumenHypervisorLoadImageFromMemory(
    _In_reads_bytes_(Size) const VOID *Data,
    _In_ ULONG Size
    );

VOID
NoumenHypervisorCleanup(
    VOID
    );
