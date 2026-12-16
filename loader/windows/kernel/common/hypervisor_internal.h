#pragma once

#include "hypervisor.h"

//
// hypervisor.c 与 hook.c 之间共享的内部接口。公共调用方只应使用
// hypervisor.h / hook.h 中声明的入口。
//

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

VOID
NoumenHookInitialize(
    VOID
    );

VOID
NoumenHookReleaseAll(
    _In_ BOOLEAN RemoveFromHypervisor
    );

VOID
NoumenHookCleanup(
    VOID
    );
