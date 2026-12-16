#pragma once

#include <ntddk.h>
#include "command.h"

//
// deviceio 驱动的 EPT hook 自检。
//
// 只用于 uapp 的“测试”页：驱动分配一块可执行测试页，在受控的内核函数上
// 执行 detour、hide 和跨页 detour，并交替做取指/数据访问以覆盖 EPT leaf
// 状态切换和 INVEPT 失效路径。
//
VOID
NoumenEptTestInitialize(
    VOID
    );

NTSTATUS
NoumenEptTestRun(
    _In_ const NOUMEN_EPT_TEST_REQUEST *Request,
    _Out_ PNOUMEN_EPT_TEST_RESPONSE Response
    );
