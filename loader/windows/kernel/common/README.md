# kernel/common

`deviceio` 和 `kdmapper` 共享的内核静态库（`noumen_common_<flavor>.lib`）。

两个驱动只保留自己的入口和装载方式：

- `deviceio/`：`Driver.c`、`comm.c`、`command.c`、`serial.c`、`function_hook.c/h`；
- `kdmapper/`：`main.c`、`noumen_data.h`。

其余代码在 common 中维护：

```text
common.h / Public.h       公共类型、池标签和 flavor 开关
command.h                 IOCTL/驱动命令 ABI
elf.h / elfloader.c/h     ELF 镜像装载
hook.c/h                  NoumenHook* 按 kind 拆分的通用公共接口、通用 EPT/SVM hook 记录
hook_internal.h           通用 hook 内部入口（_NoumenHypervisorEptHook/SvmHook、CPU 同步）
hypercall.c/h             hypercall 封装
hypervisor.c/h            镜像、KernelArgs、HideSelf、日志、处理器选择
hypervisor_internal.h     hypervisor.c 与 hook.c 共享的内部接口
noumenlog.c/h             日志环和落盘
path.c/h                  NT 路径转换
elf_stub.asm              ELF 跳板
hypercall_stub.asm        VMCALL/VMMCALL 跳板
```

## flavor 差异

`Public.h` 根据 `NOUMEN_FLAVOR_KDMAPPER` 选择：

| 项目 | deviceio | kdmapper |
|---|---|---|
| 池标签 | `Noum`/专用 tag | `NDIS` |
| `NOUMEN_ENABLE_LOGGER` | 1 | 0 |
| 进程退出通知 | 注册 | 不注册 |
| `KernelArgs.LogBase` | 日志环 | 0 |

common 工程本身不定义驱动入口；`ConfigurationType` 为 `StaticLibrary`。
`common_deviceio.vcxproj` 和 `common_kdmapper.vcxproj` 编译同一份源码，
分别固定对应的 flavor；两个驱动的 `driver.vcxproj` 各自引用匹配的工程。

单独构建某个 flavor：

```powershell
msbuild common_deviceio.vcxproj /p:Configuration=Release /p:Platform=x64
msbuild common_kdmapper.vcxproj /p:Configuration=Release /p:Platform=x64
```

正常构建使用根目录的 `build.py` / `build_deviceio.py` / `build_kdmapper.py`，
不需要手动调用 MSBuild。

## Hook 接口

对外 hook 接口统一在 `hook.h` 声明，`hook.c` 实现。所有入口返回 `NTSTATUS`
表示驱动传输层结果，hypervisor 的 `HookError` 放在 `NOUMEN_HOOK_RESULT.Reply`
：0 成功，非 0 时仍可能返回 `STATUS_SUCCESS`，调用方需要同时检查两者。

```c
typedef PVOID NOUMEN_HOOK_HANDLER;
typedef PVOID NOUMEN_HOOK_TRAMPOLINE;

NOUMEN_HOOK_RESULT result;
NTSTATUS status = NoumenHookInstallDetourInternal(
    virtualAddress,
    NOUMEN_HYPERCALL_PROCESSOR_ANY,
    &result);

if (!NT_SUCCESS(status) || result.Reply != 0) {
    /* 传输失败或 hypervisor 拒绝，原因见 result.Reply */
}
```

按 kind 拆分的公共函数：

- `NoumenHookInstallDetourInternal`：内核地址内部 trampoline detour；
- `NoumenHookInstallHide`：隐藏指定页的数据视图（内核/用户地址）；
- `NoumenHookInstallDetourTrampoline`：调用方提供 kernel handler 与 origin
  trampoline 页的 detour；Handler 是代理函数入口，必须保持正常可见/可执行，
  不能隐藏；Trampoline 是 origin 页，可以用 `NoumenHookInstallHide` 隐藏；
- `NoumenHookInstallUserBreakpoint`：用户态 EPT 原生断点；
- `NoumenHookRemove`：按 VA 移除上述 hook。

每个函数的参数含义（目标 VA、ProcessId、Handler、Trampoline、Processor、
Result）都直接写在 `hook.h` 的声明注释中，对应 hypervisor `HOOK_INSTALL`(5)/
`HOOK_REMOVE`(6) 的寄存器参数和驱动侧的处理器选择/锁页语义。
`NOUMEN_HOOK_HANDLER` / `NOUMEN_HOOK_TRAMPOLINE` 是内核态虚拟地址别名，不再用
裸 `UINT64` 表示。当前公共函数转发到 VMX/EPT 后端；以后 SVM hook 支持后由
`hook.c` 内部入口分发，公共函数签名不变。

`hook.h` 只放通用公共函数。后端原始入口（`_NoumenHypervisorEptHook`、
`_NoumenHypervisorSvmHook`）以下划线标记，声明在 `hook_internal.h`，仅供驱动
内部命令处理使用，不属于公共 API。NtCreateFile 是具体目标函数的 hook，不在
common 库或 `hook.h` 中，而是在 deviceio 驱动的
[function_hook.c/h](../deviceio/function_hook.c) 中实现；deviceio 命令 9 的
`DETOUR_TRAMPOLINE`（历史 NtCreateFile proxy）、命令 14（SVM NPT 函数 hook）
和命令 10（解析 NtCreateFile）都走该模块。命令 9/13/14 的请求和响应 ABI
没有变化。处理器选择、绑核、目标进程锁页、MDL/EPROCESS 生命周期以及
origin/trampoline 的释放规则由 common/hook.c 与 deviceio/function_hook.c
分别维护；具体函数 hook 的初始化、Stop 释放和卸载清理由 deviceio 的
`Driver.c`/`command.c` 调用模块入口完成。审计基线与资源所有权见
[hook.md](hook.md)。
