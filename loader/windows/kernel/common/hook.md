# ahwir 驱动 Hook 审计与基线

本文件记录 ahwir Windows 内核驱动中 hook 相关实现的现状审计、接口基线，以及后续重构的边界。审计以提交 `3669769` 为代码基线，不包含工作区中尚未提交的文档重命名。

## 1. 范围与模块职责

Hook 实现分布在两个模块中：

| 文件 | 职责 |
| --- | --- |
| `common/hypercall.c/.h` | VMCALL/VMMCALL 寄存器和 hypercall 编号封装，不含状态。 |
| `common/command.h` | 驱动与用户态共享的 IOCTL/命令结构及 hook 请求/日志 ABI。 |
| `common/hypervisor.c/.h` | 镜像生命周期、处理器选择、hook 执行与记录、NtCreateFile hook、进程退出清理。 |
| `deviceio/command.c` | 命令 9/13/14 的输入校验、调用上述实现、回填响应结构。 |
| `deviceio/Driver.h` 等 | 驱动入口和通信；kdmapper 只使用公共初始化和基础 hypercall，不调用 hook 封装。 |

调用方向保持单向：

```text
deviceio/command.c
  -> common/hypervisor.h 中的 NoumenHypervisor* / 新增 NoumenHook*
  -> common/hypercall.h 中的 NoumenHypercall*
  -> VMCALL / VMMCALL
```

内核公共库不反向依赖 `deviceio`。新增 Hook 接口必须放在 `common/` 下，供两个 flavor 编译。

## 2. 现有接口基线

现有对外 kernel API 位于 `hypervisor.h`：

| 函数 | 参数特点 | 返回值 |
| --- | --- | --- |
| `NoumenHypervisorEptHook` | 9 个参数，`Remove` 布尔值混在安装参数中，`Reply`/`ActualProcessor` 为分离输出指针 | `NTSTATUS`；传输成功时 `*Reply` 为 hypervisor 的 `HookError` |
| `NoumenHypervisorSvmHook` | 10 个参数，方法、类型、处理器、进程分列 | 同上 |
| `NoumenHypervisorResolveNtCreateFile` | 输出 `UINT64 Address` | `NTSTATUS` |
| `NoumenHypervisorHookNtCreateFile` | action + processor + 日志容量/记录数组 | `NTSTATUS`，响应中的 `Reply` 为 `HookError` |

对应的 deviceio ABI（命令 9/13/14）和 `command.h` 中的请求/响应布局保持不变：

- 命令 9 `EptHook`：`NOUMEN_EPT_HOOK_REQUEST` -> `NOUMEN_EPT_HOOK_RESPONSE`。
- 命令 13 `SvmHook`：`NOUMEN_SVM_HOOK_REQUEST` -> `NOUMEN_EPT_HOOK_RESPONSE`。
- 命令 14 `HookNtCreateFile`：`NOUMEN_NT_CREATE_FILE_REQUEST` -> `NOUMEN_NT_CREATE_FILE_RESPONSE` + 若干条 `NOUMEN_NT_CREATE_FILE_LOG`。

错误约定：

- `NTSTATUS` 只表示驱动传输层结果；hypervisor 的 hook 状态放在 `Reply`/`Response->Reply`，0 为成功，其余为 `HookError` 编号。
- `Reply` 非 0 时 `NTSTATUS` 仍可为 `STATUS_SUCCESS`，现有调用方依赖这一语义。
- 处理器选择统一使用 `NOUMEN_HYPERCALL_PROCESSOR_ANY` 或具体 CPU 号；所有 hypercall 前必须经过处理器选择和绑核。

## 3. 重复代码、全局变量与资源所有权

### 3.1 重复逻辑

| 重复点 | 位置 | 处理方向 |
| --- | --- | --- |
| 锁页记录结构和查找/释放流程 | `NOUMEN_EPT_HOOK_RECORD` 与 `NOUMEN_SVM_HOOK_RECORD`，两套 `Release*` | 统一记录类型与资源释放 helper，保留两套记录表的独立锁和清理顺序。 |
| 逐核 `HOOK_APPLY` 循环 | `NoumenEptApplyOnAllProcessors` 与用户断点安装代码内联循环 | 复用同一个 helper。 |
| 超时/失败后标记 proxy 过期并回填 `Reply`/`Processor` 的代码 | `NoumenEptProxyHookRemove` 多处早退分支 | 提取统一的过期/回填 helper。 |
| hook 公共参数组合与响应回填 | `deviceio/command.c` 三个 handler 各自拆参数后重新拼响应 | 通过 `NoumenHook*` 接口收敛。 |

### 3.2 全局状态及资源所有权

| 状态 | 保护锁 | 所有权/释放点 |
| --- | --- | --- |
| `g_EptHookRecords[]`（最多 32 条） | `g_EptHookLock` | 每个有效记录拥有一个锁页 MDL 和一个 `EPROCESS` 引用；移除时释放，进程退出回调按 PID 释放，Stop/Cleanup 兜底释放。 |
| `g_SvmHookRecords[]`（最多 32 条） | `g_SvmHookLock` | 同上，但仅覆盖需要锁页的 SVM 方法；Stop 时按 VA 发 remove 后释放。 |
| `g_Ntcf`（安装状态/地址/trampoline） | `g_NtcfStateLock` | trampoline 是 NonPagedPool 页，安装时分配并跨安装复用；只在 hypervisor 已停止且驱动卸载时释放。 |
| `g_NtcfLog`/`g_NtcfSequence` | `g_NtcfLogLock`（自旋锁） | 初始化时分配，guest handler 与 IOCTL 读取共用；FreeResources 中释放。 |
| `g_Ept`（proxy 状态、origin 页、`InFlight`） | `g_EptLock`，`InFlight` 为原子计数 | origin 页在安装失败且可确认未使用时释放；移除先恢复入口、等所有核 retire、等 `InFlight` 归零后才释放；无法确认时置 `Stale` 并保留。 |
| `g_HypervisorLock` | 自带 mutex | 串行化 Start/Stop 与 hypercall 绑核窗口；已注册的 hook 不允许跨 Stop 存活。 |

生命周期规则：

1. MDL/`EPROCESS` 引用只有在确认页面锁成功且安装记录成功入表后才转交记录表；失败路径必须解锁并释放。
2. `InFlight`/`Stale` 是 origin 页的安全阀：不能确认所有核离开旧 fake 页或所有调用离开 origin 时，宁可保留页，不可释放。
3. Stop 先摘 NtCreateFile、proxy、SVM、EPT hook，再拿 `g_HypervisorLock` 停核；顺序和锁边界不能改变。

### 3.3 职责过多的函数

以下函数同时承担参数校验、加锁、hypercall、状态回滚和日志/响应拼装，后续在保持行为不变的前提下拆分：

- `NoumenHypervisorSvmHook`：锁页记录和 hypercall 发送混在一起。
- `NoumenHypervisorHookNtCreateFile`：install/remove/read-log 三个分支合一。
- `NoumenEptProxyHookRemove` / `NoumenEptProxyRelease`：退化和资源释放分支重复且偏长。
- `NoumenEptHookInstall`：锁页、记录入表、两阶段用户断点提交混在一起。

## 4. 重构边界与验收基线

必须保持：

- 命令 9/13/14 的请求/响应 ABI、字段布局和错误码语义不变；
- 现有 `NoumenHypervisor*` 导出符号保留，旧调用方可以继续编译；
- 现有全局锁顺序、Stop/Cleanup 顺序、进程退出清理和 `Stale` 保护语义不变；
- 不增加额外的每 hook 运行时分配或锁。

阶段交付：

1. 本审计文档单独提交。
2. 新增 `hook.h/.c` 和按 kind 拆分的 `NoumenHook*` 接口，并让 deviceio handler
   改用该接口。
3. 抽出 hook 实现模块、消除重复逻辑、拆分过长函数并补全资源生命周期注释。
4. 更新公共文档，完成 Debug/Release 构建和宿主回归测试。

## 5. 实施结果

- 新增 `hook.h` / `hook.c`，提供按 kind 拆分的
  `NoumenHookInstallDetourInternal`、`NoumenHookInstallHide`、
  `NoumenHookInstallDetourTrampoline`、`NoumenHookInstallUserBreakpoint` 以及
  `NoumenHookRemove`；`Handler` / `Trampoline` 使用
  `NOUMEN_HOOK_HANDLER` / `NOUMEN_HOOK_TRAMPOLINE` 别名表达内核态虚拟地址。
  公共函数内部统一调用下划线标记的内部后端入口；以后 SVM hook 支持后在内部
  入口补充分发，公共函数签名不变。
- `hook.h` 只保留通用公共函数；SVM/EPT 原始入口以 `_NoumenHypervisorSvmHook`、
  `_NoumenHypervisorEptHook` 命名，声明在 `hook_internal.h`，仅供驱动内部使用。
- 具体目标函数 hook 不在 common 库中：deviceio 驱动新增
  `function_hook.c/h`，实现 NtCreateFile 的 VMX EPT proxy 和 SVM NPT 函数
  hook（`NoumenFunctionHookNtCreateFile`、
  `NoumenFunctionHookNtCreateFileProxyInstall/Remove`、
  `NoumenFunctionHookResolveNtCreateFile`）以及命中日志/trampoline/origin
  生命周期。deviceio 的 `DriverEntry`/`DriverUnload` 和命令 7（Stop）分别
  调用模块初始化、清理和释放入口；common/hook.c 不再包含 NtCreateFile 逻辑。
- `NoumenHookInstallDetourTrampoline` 把调用方提供的 kernel handler 和 origin
  trampoline 页直接传给 hypervisor；命令 9 的历史 `DETOUR_TRAMPOLINE` 仍走
  deviceio 内置 NtCreateFile proxy 的内部路径
  （`NoumenFunctionHookNtCreateFileProxyInstall/Remove`，由命令 9 handler
  显式调用）。命令 9/13/14 的请求/响应布局未变。
- VMX NtCreateFile proxy 的 `NoumenEptProxyHookInstall`（位于
  `function_hook.c`）中使用公共接口：先用
  `NoumenHookInstallHide`
  隐藏 origin/Trampoline 页，再用 `NoumenHookInstallDetourTrampoline` 安装
  proxy hook。`NoumenNtCreateFileHandler` 作为 Handler 位于驱动正常代码页，
  不能隐藏；只有只供 hypervisor 写入和 CPU 执行的 origin 页可以隐藏。
- hook 实现（锁页记录、NtCreateFile 日志与 handler、EPT proxy、SVM 锁页）从
  `hypervisor.c` 移到 `hook.c`，`hypervisor.c` 只保留初始化、Stop、卸载时的
  生命周期调用；两个文件共享的声明集中在 `hypervisor_internal.h`。
- EPT/SVM 锁页记录共用 `NOUMEN_HOOK_PAGE_RECORD` 和资源释放 helper；用户断点
  安装复用 `_NoumenHookApplyOnAllProcessors`；`NoumenEptProxyHookRemove` 复用
  统一的 Stale 回复 helper；`_NoumenHypervisorSvmHook` 和
  `NoumenFunctionHookNtCreateFile` 拆出锁页、准备和 hypercall 发送 helper。
- 命令 9/13/14 的输入校验仍保留原有错误码；移除流程对旧的 `Kind`/`Method`
  校验语义保持不变。

关于 NtCreateFile 命令 14 内部的三个 helper（现在均位于
`deviceio/function_hook.c` 且为 static）：

- `NoumenNtCreateFilePrepare`：安装/移除前的状态检查、解析 NtCreateFile、
  分配/复用 SVM trampoline 页以及清空命中日志；这是命令 14 的状态准备，
  不是通用 hook API。
- `NoumenNtCreateFileSendHook`：在选定处理器上发送 0x3A（安装）或 0x31
  （移除）hypercall，是实际执行 SVM NPT 函数 hook 安装/移除的步骤。
- `NoumenNtCreateFileReadLog`：只服务命令 14 的 `READ_LOG` 动作，复制命中日志
  快照；它不是 hook 安装/移除所必需的。

## 6. 验证记录

- `python build.py --skip-hypervisor --skip-uapp --configuration Debug --flavor all`：
  通过，`common_deviceio`、`common_kdmapper` 和两个 flavor 的 `.sys` 均生成；
- `python build.py --skip-hypervisor --skip-uapp --configuration Release --flavor all`：
  通过，两个 flavor 的 `.sys` 均生成；
- 宿主测试：`test-ept-core.py` 63 项通过，`test-svm-core.py` 63 项通过，
  `test-mem-core.py` 6 项通过；
- 未执行硬件加载和真实 VMX/SVM 虚拟化验证，仍需要按 hypervisor 文档在目标机器
  上验收 hook 命中、移除和 Stop 清理路径。

## 7. `NoumenHookInstallDetourTrampoline` 示例

下面的示例 hook 一个内核函数 `TargetFunction(PVOID Context, ULONG Value)`：
`Handler` 是代理函数，`Trampoline` 是驱动分配的 origin 页。代理函数必须按
原函数调用约定声明；它通过普通函数调用进入 Trampoline，由 origin 执行被覆盖
的原入口指令后跳回目标函数，原函数返回时再回到代理函数。

```c
typedef NTSTATUS (NTAPI *PFN_TARGET_FUNCTION)(PVOID Context, ULONG Value);

static NOUMEN_HOOK_RESULT g_HookResult;

//
// 目标函数入口的替换函数。它不是 hypervisor 回调：fake 页入口直接跳到这里。
// 不能隐藏这个函数所在页，否则正常代码页的数据读会变成全 0。
//
static
NTSTATUS
NTAPI
TargetProxy(
    _In_ PVOID Context,
    _In_ ULONG Value
    )
{
    PFN_TARGET_FUNCTION original;

    // 从安装结果取得原函数入口（origin trampoline 页的可调用地址）。
    // 这里可以记录参数或修改值。
    original = (PFN_TARGET_FUNCTION)g_HookResult.OriginalFunction;

    if (original == NULL) {
        return STATUS_UNSUCCESSFUL;
    }

    // origin 内容是 stolen 原指令 + jmp TargetFunction+stolen。
    // 原函数 ret 时返回这里的调用点，再把返回值交给原始调用者。
    return original(Context, Value);
}

static
NTSTATUS
InstallTargetHook(
    _In_ PVOID TargetFunction,
    _In_ PVOID OriginPage,
    _In_ ULONG Processor
    )
{
    NOUMEN_HOOK_RESULT hideResult;
    NTSTATUS status;

    //
    // OriginPage 必须是 NonPagedPool 的、页对齐的可执行内核页，且在
    // hypervisor direct-map 范围内。隐藏它只影响数据视图：执行仍走真实页，
    // guest 数据读看到全 0，无法读取或修改 hypervisor 写进去的 origin 代码。
    status = NoumenHookInstallHide(
        (UINT64)(ULONG_PTR)OriginPage,
        0,                                  // 内核地址
        Processor,
        &hideResult);

    if (!NT_SUCCESS(status) || hideResult.Reply != 0) {
        return NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status;
    }

    //
    // Handler = TargetProxy（内核正常代码页，不能隐藏）。
    // Trampoline = OriginPage（可以隐藏的 origin 页）。
    //
    status = NoumenHookInstallDetourTrampoline(
        (UINT64)(ULONG_PTR)TargetFunction,
        (NOUMEN_HOOK_HANDLER)TargetProxy,
        (NOUMEN_HOOK_TRAMPOLINE)OriginPage,
        Processor,
        &g_HookResult);

    if (!NT_SUCCESS(status) || g_HookResult.Reply != 0) {
        NOUMEN_HOOK_RESULT removeHide;

        (VOID)NoumenHookRemove(
            (UINT64)(ULONG_PTR)OriginPage,
            0,
            Processor,
            &removeHide);

        return NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status;
    }

    // 此时 g_HookResult.OriginalFunction 指向可调用的 origin 入口。
    // 实际驱动也可以在安装前把 OriginPage 保存到自己的状态中（例如
    // function_hook.c 的 g_Ept.Origin），避免代理在安装完成前被并发调用。
    return STATUS_SUCCESS;
}
```

卸载时先 `NoumenHookRemove(TargetFunction, ...)` 移除 detour，等待所有在线核
retire 且已经进入 origin 的调用退出，再用 `NoumenHookRemove(OriginPage, ...)`
移除 Hide hook，最后才能释放 `OriginPage`。`NoumenNtCreateFileHandler` 在
`deviceio/function_hook.c` 中的实现就是这个流程的完整版本，并额外用
`InFlight`/`Closing` 保护
origin 页的释放时机。
