# kernel/common

`deviceio` 和 `kdmapper` 共享的内核静态库（`noumen_common_<flavor>.lib`）。

两个驱动只保留自己的入口和装载方式：

- `deviceio/`：`Driver.c`、`comm.c`、`command.c`、`serial.c`；
- `kdmapper/`：`main.c`、`noumen_data.h`。

其余代码在 common 中维护：

```text
common.h / Public.h       公共类型、池标签和 flavor 开关
command.h                 IOCTL/驱动命令 ABI
elf.h / elfloader.c/h     ELF 镜像装载
hook.c/h                  NoumenHook* 公共接口、hook 记录、NtCreateFile hook、EPT proxy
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
或 `NOUMEN_NT_CREATE_FILE_RESPONSE.Reply`：0 成功，非 0 时仍可能返回
`STATUS_SUCCESS`，调用方需要同时检查两者。

```c
typedef PVOID NOUMEN_HOOK_HANDLER;
typedef PVOID NOUMEN_HOOK_TRAMPOLINE;

NOUMEN_HOOK_RESULT result;
NTSTATUS status = NoumenHookInstall(
    virtualAddress,
    NoumenHookKindDetourInternal,
    NOUMEN_HYPERCALL_PROCESSOR_ANY,
    processId,  /* 0 = 内核地址 */
    NULL,       /* Handler：普通调用传 NULL */
    NULL,       /* Trampoline：普通调用传 NULL */
    &result);

if (!NT_SUCCESS(status) || result.Reply != 0) {
    /* 传输失败或 hypervisor 拒绝，原因见 result.Reply */
}
```

统一入口：

- `NoumenHookInstall` / `NoumenHookRemove`：当前转发到 VMX/EPT hook；以后 SVM
  hook 支持后由同一入口按后端分发，调用方接口不变。
- `NOUMEN_HOOK_KIND` 定义在 `hook.h`，取值
  `NoumenHookKindDetourInternal`、`NoumenHookKindHide`、
  `NoumenHookKindDetourTrampoline`、`NoumenHookKindUserBreakpoint`；其数值与
  hypercall ABI 的 `NOUMEN_HOOK_KIND_*` 一致。
- `NOUMEN_HOOK_HANDLER` / `NOUMEN_HOOK_TRAMPOLINE` 明确表示内核态虚拟地址；
  普通调用传 `NULL`，只有需要自定义 handler/trampoline 的后端 hook 才填写。
- NtCreateFile 是驱动内置组合 hook，不属于通用入口；命令 14 仍走
  `NoumenHypervisorHookNtCreateFile`。SVM 命令 13 仍走原有的
  `NoumenHypervisorSvmHook`，没有新增后端专用 `NoumenHook*` 接口。

`NoumenHypervisorEptHook`、`NoumenHypervisorSvmHook`、
`NoumenHypervisorHookNtCreateFile` 和 `NoumenHypervisorResolveNtCreateFile`
保留原名和原参数，继续供既有调用方使用；命令 9/13/14 的请求和响应 ABI
没有变化。处理器选择、绑核、目标进程锁页、MDL/EPROCESS 生命周期以及
origin/trampoline 的释放规则都在 `hook.c` 内维护；`hypervisor.c` 只通过
`hypervisor_internal.h` 调用 `NoumenHookInitialize`、`NoumenHookReleaseAll`
和 `NoumenHookCleanup`。审计基线与资源所有权见 [hook.md](hook.md)。
