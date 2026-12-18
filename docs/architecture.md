# 启动链、代码地图与 Backend

[返回维护者指南](README.md)

## 5. 启动链

```text
Windows driver
  → 分配 nonpaged 内存、构造 KernelArgs v4
  → 调用 ahwir 入口
  → 校验 KernelArgs（版本、CR3、物理区间、镜像/PFN 表、日志区）
  → 初始化内存池（`buffer-log` 的内部环从这里分配）
  → 初始化日志/panic（`log_base == 0` 时分配内部环）
  → 初始化 host 状态
  → 按 CPU vendor 选择 VMX 或 SVM
  → 每个 CPU 建立 Vcpu、进入虚拟化
```

### KernelArgs v4

- 大小 **168 字节**，`repr(C, packed(8))`；
- 首字段 `version` 必须是 `4`；
- 只包含内存层字段 + 一张 Windows 结构偏移表，不含 OS/进程/模块/PE 语义；
- 关键字段：`system_cr3`、`system_cr3_virt`、`kernel_base`、`sym_base`、`str_base`、`log_base`、`kernel_pfn_base/count`、`phys_map_base/count`；
- **v4 新增 `win_offsets`**（`WinOffsets`，56 字节）：`build` + `_EPROCESS`/`_KTHREAD` 字段偏移，由 uapp 按 build 号选表后经驱动 `SetWinOffsets`(15) 下发，`Start` 时合并进来。选择性 TSC 隐藏移除后，hypervisor **当前没有消费者**；字段保留是为了不破坏 `KernelArgs v4` 的 ABI，后续进程/模块自省可以复用。`kthread_process` 是 **KTHREAD 相对**偏移；表由仓库根 `tools/gen_win_offsets.py` 生成（memflow 的 offsets/*.toml + ntoskrnl.exe 导出反汇编）；
- 读 packed 字段时先拷到局部变量，避免未对齐引用；
- `validate()` 在日志初始化前运行，不能访问 guest 内存。

## 6. 代码地图

```text
src/
  main.rs                 入口、CPU 初始化、后端选择
  hv.rs                   hypervisor 全局状态/参数
  kargs.rs                KernelArgs v4（含 WinOffsets）
  error.rs                HvError / 结果类型
  panic.rs                panic 报告
  log.rs                  klog!/klog_verbose!/klog_try! 与日志环接口
  log/buffer.rs           日志环实现（loader 环 / 页池内部环）
  arch/x86_64/
    memory.rs             物理页池、POOL_PAGES
    paging.rs             直接映射/页表位
    guest_memory.rs       guest VA→PA、copy_to/from_guest
    hypercall.rs          共享 hypercall ABI（只有编号/参数）
    vcpu/                 Backend enum、每 CPU Vcpu
    vmx/                  Intel 后端
    svm/                  AMD 后端
    hook_events.rs        hook 命中事件环（两个后端共用）
    ldisasm.rs            最小 x86 指令长度解码（detour stolen bytes）
    tsc.rs                TSC 频率探测
    serial.rs             COM1/no-op 串口
```

`loader/windows/um/mcp-server/` 是独立的 hypercall-only MCP HTTP 服务，不属于 hypervisor crate；由 kdmapper 构建一起暂存。

### Windows 内核公共库

```text
loader/windows/kernel/
  common/                  deviceio 与 kdmapper 共享的静态库
    common.h/Public.h      公共类型、池标签、flavor 开关
    command.h              驱动命令/IOCTL ABI
    elf.h/elfloader.c/h    ELF 装载
    hypercall.c/h          hypercall 封装
    hypervisor.c/h         镜像/KernelArgs/hook/HideSelf/日志
    noumenlog.c/h          日志环和落盘
    path.c/h               NT 路径转换
    elf_stub.asm           ELF 跳板
    hypercall_stub.asm     VMCALL/VMMCALL 跳板
  deviceio/                驱动入口、IOCTL 通信、串口
  kdmapper/                手动映射入口和嵌入镜像
```

`common_deviceio.vcxproj` / `common_kdmapper.vcxproj` 编译同一份源码，分别固定
两个 flavor；两个驱动的 `driver.vcxproj` 各自通过 `ProjectReference` 引用匹配
的工程。共享实现的细节见
[loader/windows/kernel/common/README.md](../loader/windows/kernel/common/README.md)。

### VMX 代码

```text
vmx/
  state/                   VMXON、VMCS、controls、host/guest 状态
  exit_handler/            exit 分发、异常、CR、MSR、CPUID、EPT、TLB
  vmcs/                    完整 VMCS 字段访问器
  ept/
    hook/                  EPT hook 状态机、安装、命中、断点、EPT 原生断点
    mem/                   MEM_* 的 EPT 视图
    hide_self.rs           HideSelf
  hypercall/
    mod.rs                 VMCALL 分发
    hook.rs                EPT hook 命令
    wait.rs                EPT 原生断点等待
    diag.rs                ping/日志/HideSelf/ReadSelf
    mem.rs                 MEM_* 命令
  stub.rs                  VMX 进入/退出汇编边界
```

### SVM 代码

```text
svm/
  state/                   VMCB、controls、setup、init
  exit_handler/            VMRUN 退出分发、CPUID/MSR/NPF/异常
  vmcb/                    完整 VMCB 字段访问器
  npt/
    hook/                  NPT hook（byte-patch + NPT function hook）
    mem/                   MEM_* 的 identity NPT 视图
    hide_self.rs           HideSelf
    state.rs               NptView：OriginalExec/ShadowNx/ShadowExec
    tlb.rs                 TLB 失效
  hypercall/
    mod.rs                 VMMCALL 入口、key 校验、Stop/RIP
    command.rs             命令族路由
    hook.rs                NPT hook 命令
    wait.rs                等待协议（无 NPT 原生断点生产路径）
    diag.rs                ping/日志/HideSelf/ReadSelf
    mem.rs                 MEM_* / scan
  stub.rs                  VMRUN/#VMEXIT 汇编边界
```

## 7. Backend 抽象

`Backend` 是 VMX/SVM 的枚举，`Vcpu` 持有：

```text
Vcpu {
  backend: Backend,
  cpu_id: u32,
  ...
}
```

规则：

- 后端相关代码通过 `as_vmx()` / `as_vmx_mut()` / `as_svm()` 进入；
- 共享层不能依赖 `vmx::vmcs` 或 `svm::vmcb` 的具体字段；
- SVM 专属字段（如 `npt_shadow_view`）只放在 `SvmVcpu`，不要塞进共享 `Vcpu`；
- 后端 feature 关闭时，相关 accessor/模块必须 `cfg` 掉或返回 `3`。
