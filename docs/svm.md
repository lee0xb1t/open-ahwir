# AMD SVM 与上机验收

[返回维护者指南](README.md)

## 10. SVM 关键点与坑

> **TSC 虚拟化：SVM 暂不实现，VMX 也不做。** 拦截位（`Intercepts.rdtsc`/`rdtscp`）、`ControlArea.tsc_offset`
> 都保持不置位/为 0（代码显式 `set_rdtsc(false)`/`set_rdtscp(false)`），guest 读到的就是物理 TSC；VMX 侧见 [§9.8](vmx.md)。

### 10.1 VMCB / 启动顺序

- `EFER.SVME` 必须在 `VMRUN` 前置位；失败会 `#UD`；
- `HSAVE` 区域必须 4 KiB 对齐，且在 VMCB 之前初始化；
- `VMCB` 的 clean bits 只能置位“未修改”的字段；改字段后要清对应 clean bit；
- `ASID` 每个 vCPU 唯一；不要复用正在运行的 ASID；
- `nCR3` 必须指向当前 vCPU 的 NPT 根；
- `GIF`/`STGI`/`CLGI` 顺序错误会导致中断丢失或 host 卡死；devirt 时必须先 `STGI` 再清 `EFER.SVME`；
- MSRPM 位语义是 **1 = 拦截，0 = 放行**；位号写错会表现为 guest 频繁 `#VMEXIT` 或 MSR 读写直接穿透；
- SVM 没有 VMX 的 `skip_instruction`；`VMMCALL` 必须由 hypercall dispatch 自己 `advance_rip`；
- `NRIPS` 可用时写 `next_rip`；不可用时只能先改 `save.rip`。

### 10.2 NPT

- identity NPT 覆盖 `min(2^MAXPHYADDR, 1 TiB)`（`CPUID.8000_0001H:EDX[26]` 支持 1 GiB 页时用 1 GiB 叶），否则 2 MiB 叶覆盖 `min(2^MAXPHYADDR, 64 GiB)`；PML4 1 页 + PDPT 1 页 + PD 表按需（≤64 张），每 vCPU 约 3–66 页。NPT 叶没有内存类型字段，类型由 guest PAT + HPA 的 MTRR 决定；
- **SVM 的 CET 由 VMCB 保存区自动处理**：`save.s_cet`/`save.ssp`/`save.isst_addr` 在 VMRUN/#VMEXIT 时随 guest 状态换入换出。`capture_cet_state` 在首次 VMRUN 前把当前值写进 VMCB（否则 VMRUN 会把 guest 的 CET 状态清零），并把 root 的 `IA32_S_CET` 置 0，避免 root 的 `ret` 消费 guest 影子栈；
- 默认 2 MiB 大页；hook 页按需 split 到 4 KiB；
- **NPT 没有 execute-only**：`NX` 只控制执行，读/写/执行不能像 EPT 那样分离；
- 因此 NPT hook 用三种 leaf 视图：

```text
OriginalExec  : 原始页, NX=0，执行
ShadowNx      : 私有副本, NX=1，数据读/写
ShadowExec    : 私有副本, NX=0，执行带补丁
```

- 命中 hook 后先把 leaf 切到 `ShadowNx`（数据视图），需要执行时再切 `ShadowExec`；
- 每次 VM exit 开头根据 `npt_shadow_view` 恢复 `ShadowNx`，避免 guest 读到补丁；
- 切换 leaf 后必须失效 NPT TLB（`INVLPGA`/`TLB_CONTROL`）；HideSelf 一次改完所有页后只发一次 `TLB_CONTROL`（`apply()` 末尾统一 flush）；
- 没有 execute-only，意味着数据读窗口和执行窗口本质上是时间片切换；这是 NPT hook 的固有弱点，不要宣称“完全不可见”。
- **当前 NPT hook 是非完整实现**：只有 byte-patch/function hook；没有 NPT 原生断点，`UserBreakpoint`（kind 4）返回 `Unsupported`，等待表没有对应的安装路径。

### 10.3 NPT function hook

- 执行副本入口写 `0xCC`，读/写副本保持原样；
- trap 后用 trampoline 保存 15 个 GPR，调用 handler，执行 stolen 指令，再跳回 `va + stolen`；
- trampoline 栈布局必须和 handler 的 `GuestContext` 完全一致；
- `STOP` 前恢复所有真实页字节，否则 `EFER.SVME=0` 后 `#BP` 无人处理，guest 会 `0x3B`；
- 单步 `#DB`、外部中断、NPF 都可能打断 hook 窗口；必须 abort/重新武装；
- `INVLPGA` 只失效翻译，不清理已解码指令；需要 self-modifying-code 触发（同值写 + `CLFLUSH` + `MFENCE`）才能让热代码页重新取指。

### 10.4 SVM hypercall

- key 错误：注入 `#UD`，返回 `false`；
- 未知命令：`RAX = 3`；
- `Stop`：推进 RIP → `devirtualize`，不返回；
- SVM 专属 `0x30..0x3a` 在 SVM 分发；VMX 对它们返回 `3`；
- 不要把 SVM 的 `advance_rip` 移到共享层。

### 10.5 退出桩与状态保存

- 退出时先 `VMSAVE guest`，再 `VMLOAD host`；两者都操作当前 CPU 的段寄存器，顺序反了会把 guest 的 FS/GS 留在 host；
- 主机 HSAVE 页必须在启动时先用 `VMSAVE` 初始化；否则第一次 `VMLOAD` 会把全 0 装进 FS/GS，`Vcpu::current()` 立刻失效；
- 返回 guest 的路径是 `VMLOAD guest` → `VMRUN`；退出时已经 `VMSAVE` 过，不要重复；
- `TLB_CONTROL` 在**下一次 `VMRUN`** 生效，不是写完立即生效；不要在每个 exit 都写 `ALL`，否则会把“按需失效”退化成永久全刷；
- guest DR0–3 由 stub 在退出时保存、`VMRUN` 前加载；host DR0–3/6/7 在进入 Rust 前恢复；guest DR6 只在 VMCB save 区，不进 `GuestContext`；
- ASID 0 是 host 保留值；guest vCPU 用非 0 ASID，且不要复用正在运行的 ASID。

### 10.6 事件注入与 MSRPM

- SVM 没有 VMX 的“软件异常”注入类型；`#BP`/`#OF`/`#UD` 等软件异常必须用 exception 类型注入，并保证 `next_rip`/指令长度正确，否则 guest 会重复执行同一条指令；
- NMI 计数递减必须防下溢；下溢成 `u64::MAX` 会无限注入 NMI；
- MSRPM 是 4 个 2 KiB 区间、每 MSR 2 bit；不要按 VMX 的 4×1 KiB 布局写；
- `0xC0010000` 区间必须覆盖；区间外 MSR 默认拦截时，guest 读不存在的 MSR 会收到我们注入的 `#GP`，而不是硬件 `#GP`；
- `VM_CR.SVMDIS` 必须为 0；`CPUID.8000_0001H:ECX[2]` 必须为 1；
- `CPUID.8000_000AH` 要按 SVM 能力伪造；guest 执行 `VMRUN` 时应注入 `#UD`（与 CPUID 一致）。

## 20. SVM 上机验收

前置：

- AMD CPU，BIOS 未禁用 SVM，`CPUID.8000_0001H:ECX[2]=1`；
- 测试签名开启；串口或 `buffer-log` 可用；
- 构建含 `svm-npt,mem`（例如 `--no-default-features --features panic-detail,buffer-log,svm-npt,mem`）。

检查顺序：

| 项 | 期望 | 失败先看 |
| --- | --- | --- |
| SVM 特性 | 不返回 `UnsupportedCpu` | `VM_CR.SVMDIS`、BIOS |
| `PING(3)` | `RAX = PONG ^ RDX` | key、VMMCALL 拦截 |
| `CPUID.8000_0001H:ECX[2]` | guest 读到 0 | CPUID 过滤 |
| `CPUID.8000_000AH` | 按能力伪造 | CPUID 过滤 |
| EFER RDMSR | 无 SVME 位 | MSRPM 0xC0000080 |
| `VM_CR`/`VM_HSAVE_PA` | 0 | MSRPM 位号 |
| 首次 VMRUN | 不出现 `exit_code=0xFFFF_FFFF` | VMCB 保留位/clean bits、HSAVE |
| 正常退出 | 只有 CPUID/MSR/VMMCALL/NPF/异常 | 拦截位是否多开 |
| `STOP(4)` | 当前核 SVME=0，guest 继续 | devirt 顺序：先 STGI 再清 SVME |
| 其它核 | 仍虚拟化直到各自 STOP | 每核独立 |
| NPT 常规访问 | 无 NPF | identity 表、ncr3、NP_ENABLE |
| 超出覆盖（1 GiB 模式 >1 TiB，2 MiB 模式 >64 GiB） | 停机并打印 NPF/EPT violation | 预期限制 |
| hook 页 | 2 MiB 拆成 4 KiB | split_pde、页池 |
| `HIDE_SELF(9)` | 返回隐藏页数 | kernel_pfn_* |
| `READ_SELF(10)` | 读到真实镜像 | 直接映射范围 |
| `READ_SELF_EPT(11)` | 隐藏后读到 0 | leaf pfn、ShadowNx |
| `MEM_QUERY` | `RAX=1,RDX=126,R8=516096` | 常量 |
| `MEM_BATCH` | 条目 status 正确、载荷写入环 | CR3、翻译 |
| `MEM_MAP` | 物理区间 | range_total |
| `SET_PHYS_MEMORY_RANGE(0x25)` | 复制成功，`MEM_MAP` 返回新区间 | 数组布局、system CR3 |
| `SET_SYSTEM_CR3(0x26)` | 返回 0，后续翻译使用新 CR3 | 4 KiB 对齐、非零 |
| `GET_SYSTEM_CR3(0x27)` | 返回当前 system CR3 | 与 `mem_cr3` 一致 |
| `SET_EXTRA_DATA(0x29)` | 返回 0，`GET_EXTRA_DATA` 读回同值 | 任意 8 字节值 |
| `GET_EXTRA_DATA(0x28)` | 返回写入值 | 跨调用保存 |
| `MEM_SCAN` | 分段 cursor/done/status 正确 | 200 B 请求布局 |
| 多核 hook | 迁移后仍命中，事件 cpu 正确 | generation、sync |
| 每核 ASID | 不同且非 0 | setup 的 NASID 检查 |

> SVM 没有 NPT 原生断点，也没有对应的断点等待安装路径；`WAIT_*` 和断点单步不列入 SVM 验收，相关内容只适用于 VMX 的 EPT 原生断点。

常见失败：

| 症状 | 原因 |
| --- | --- |
| 第一次正常，之后 FS/GS/STAR 旧值 | 重入前漏了 `VMLOAD guest` |
| setup 阶段 0x1E/#GP，RIP 在 rdmsr | 读了 Intel-only MSR（如 0x1A0） |
| 日志刷 `code=0x7c`、系统极慢 | MSRPM 位值反了（1=拦截） |
| `Vcpu::current()` 错 | 宿主 FS base 没指向 Vcpu，或 VMLOAD host 漏了 |
| 宿主访问自身内存缺页 | 没切 host CR3 |
| NMI 在 host 乱入 | root 执行了 STGI（应保持 GIF=0） |
| 移除后其它核 NPF | sync 未生效或 leaf 恢复失败 |
| STOP 后 guest 收不到中断 | devirt 顺序错：STGI 必须在清 SVME 之前 |
