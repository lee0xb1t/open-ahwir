#pragma once

#include <ntddk.h>
#include "command.h"

//
// deviceio 驱动的 VMCALL 自检。和 EPT 自检一样，所有检查都在内核态完成，
// 结果只通过命令响应返回，不向调用方输出内核指针。
//
NTSTATUS
NoumenVmcallTestRun(
    _In_ const NOUMEN_VMCALL_TEST_REQUEST *Request,
    _Out_ PNOUMEN_VMCALL_TEST_RESPONSE Response
    );
