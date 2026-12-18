# Intel VMX

[返回维护者指南](README.md)

## 9. VMX 关键点与坑

### 9.1 VMCS / host 状态

- VMCS host 区的 `FS_BASE` 指向当前 `Vcpu` 本身；`Vcpu` 一旦建立**不能移动**，否则 `Vcpu::current` 和 host 相对访问会失效。
- 每个 CPU 的 VMXON/VMCS 区域必须 4 KiB 对齐；页面池按 4 KiB 分配。
- `VM_EXIT_MSR_LOAD/STORE` 区域、MSR bitmap、EPT pointer 都是物理地址；必须来自 nonpaged/identity 可访问内存。
- **读写 CR0/CR4 只能用 `cr::Cr0`/`cr::Cr4` 的裸 `mov` 实现**：`x86::controlregs::cr4()` 内部是 `from_bits_truncate`，会把 flags 里没定义的位（典型是 CET bit23）静默清掉；`enable_vmx()` 再把它写回，就真的把 CET 关掉了（表现为 loader 里 `__readcr4()` 是 `0xb50ef8`，ahwir 里读到的却是 `0x350ef8`）。
- `CR3` 不拦截，靠 VPID 区分地址空间；hook 页的 EPT 状态变化必须对当前核做 `INVEPT`/TLB 失效。
- **CR0/CR4 guest/host mask 里为 1 的位是 host-owned**（KVM 里 `CR4_GUEST_HOST_MASK = ~cr4_guest_owned_bits`，VM entry 时这些位取 HOST_CRx 的值，guest 写它们只改 read shadow）。**不要用全 1 掩码**：那会把 guest 的真实 CR4 永远钉在 HOST_CR4 上，CET/SMEP/SMAP/PCIDE 全都改不了，guest 执行 CET 指令直接 `#UD`，表现为线程启动 `STATUS_ILLEGAL_INSTRUCTION` → `0xEF`。debug 和 release 都必须用 `vmx_crX_fixed0 | !vmx_crX_fixed1`（CR0 另加 CD/WP）。CR4 read shadow 里清掉 VMXE，HOST_CR4 仍保留 VMXE 供 root 执行 VMX 指令。
- **exit stub 不保存 XMM**：`vmx/stub.S` 和 `svm/stub.S` 不再 `movaps` 保存/恢复 XMM0–15；`GuestContext` 仍保留 XMM 区域（0xC0–0x1BF）但内容未定义。root（Rust + `compiler_builtins`）**必须保持不使用 SSE/XMM**；当前 debug/release 反汇编在 stub 之外是 **0 条 XMM 指令**。以后引入浮点、SIMD 或 SSE `memcpy` 时，必须恢复 XMM 保存，或在构建时显式禁用 SSE 并重新验证反汇编。
- **DR 隔离**：VMX 慢路径保存 guest DR0–3 后将其清零，C 运行期间不可见；`vmresume` 前从 `GuestContext` 恢复。DR6 不存 `GuestContext`，硬件保留 guest 值。
- **vm_stop 前必须恢复全部 guest GPR**：`vm_stop` 只处理 RAX/RDX/RBP 的 iretq 帧；不要在恢复 RCX/RBX/…/R14 之前跳到 `vm_stop`。
- **exit 同步代**：EPT 内存类型、EPT hook、HideSelf 的变更共用一个 `EXIT_SYNC_GENERATION`；慢路径入口只读一次，变化时才分别检查各子系统的 applied generation。
- **skip_instruction 分层**：`advance_rip` 推进 RIP（含 4 GiB 边界的兼容模式截断）；`finish_instruction` 清 STI/MOV-SS shadow，TF=1 且 BTF=0 时置 pending BS，并把 DR7 使能的执行断点（匹配新 RIP）合并为 pending B0–B3 + enabled breakpoint。DR0–DR3 从 `GuestContext` 读，因为 C 运行期间硬件 DR 已被清零。
- **CPUID**：CPUID 在 VMX 中必然产生 VM-exit，因此所有 CPUID exit 都走 `emulate_cpuid`；handler 执行原生 `cpuid` 后把四个结果寄存器原样写回，**不做任何 leaf 过滤**。VMX、hypervisor-present、`0x4000_0000..=0x4000_00ff` 的 hypervisor leaves 全部按宿主原值透传；不存在的 leaf 由硬件按自身规则返回（Intel 通常返回最高 basic leaf 的数据）。随后 `skip_instruction` 统一处理 RIP 回绕、interrupt shadow、TF/DR pending debug。
- **INVPCID**：所有 INVPCID VM-exit 都走 C 的 `tlb::emulate_invpcid`，执行 `invvpid` 后由 `skip_instruction` 推进 RIP；没有 asm fast path。
- **当前开启的 VMX 控制位**（其余为 0；`write_adjust()` 可能清掉 CPU/外层 VMM 不支持的位）：
  - pin-based：`virtual_nmi`、`nmi_exiting`（仅 `native-bp`；关闭时为 0）；
  - primary：`use_msr_bitmaps`、`activate_secondary_controls`；`rdtsc_exiting`、`use_tsc_offsetting`、`cr3_load_exiting` **显式 0**；
  - secondary：`enable_ept`（`vmx-ept`）、`enable_rdtscp`、`enable_vpid`/`unrestricted_guest`（仅 `vmx-ept`；no-EPT 为 0）、`enable_invpcid`、`enable_xsaves`、`enable_user_wait_pause`、`conceal_vmx_from_pt`；
  - exit：`save_debug_controls`、`host_address_space_size`、`save_ia32_pat`、`load_ia32_pat`、`conceal_vmx_from_pt`、`load_ia32_cet_state`（CET 支持时）；
  - entry：`ia32e_mode_guest`、`load_debug_controls`、`load_ia32_pat`、`conceal_vmx_from_pt`、`load_cet_state`（CET 支持时）；
  - exception bitmap：`#BP`、`#CP`（仅 `native-bp`；关闭时为 0）；
  - MSR bitmap：`IA32_FEATURE_CONTROL` 读、`0x480..=0x491` 读、MTRR 写（`vmx-ept`）、`IA32_S_CET`/`IA32_INTERRUPT_SSP_TABLE_ADDR` 写（CET）、APERF/MPERF 读写（`ENABLE_PERF` 且支持）；**不拦 `IA32_TSC`**；
  - 运行时按需置位：`monitor_trap_flag`（hide/MTF 单步）、`interrupt_window_exiting`/`nmi_window_exiting`（异常窗口）。
- **MSR 探测语义**：
  - `0x480..=0x491` 是只读的 VMX capability MSR；guest 读走 `emulate_rdmsr` 注入 `#GP(0)`，写不拦截，由硬件直接 `#GP`。
  - `0x4000_0000..=0x4000_00FF` 的行为由 `hypervisor-msr` 决定：默认 `RDMSR`/`WRMSR` 都注入 `#GP(0)`；开启后 `RDMSR` 先透传真实 MSR，外层 `#GP` 时返回 0，`WRMSR` 外层失败时忽略。默认值用于真机隐藏；VMware/嵌套环境才应开启，否则 Windows 已初始化的 Hyper-V synthetic timer MSR 会触发 `#GP` → `0xC0000096` → 0x1E/0x3D。
  - `emulate_rdmsr` 顺序为 APERF/MPERF → CET → `IA32_FEATURE_CONTROL` → VMX capability → hypervisor MSR（feature 分支）→ safe fallback，并标记 `#[inline]`。

### 9.2 EPT hook

核心不变量：

1. guest 真实物理页永远不写 `0xCC`/detour；
2. 执行视图和目标数据视图分离；
3. fake 页是 **execute-only**（EPT 读位关闭），任何数据读必须落到真实页或专门的数据页；
4. 入口跳转用 `mov r11, imm64; jmp r11`，**不要用** `jmp qword ptr [rip+0]` 之类的内存操作数跳转，因为 execute-only 页不能读操作数；
5. 被覆盖的 stolen 字节写入 origin/trampoline，末尾写回 `target+stolen`；
6. `stolen_len` 由 `ldisasm` 计算，必须覆盖完整指令；跨页时拒绝安装；
7. detour 的绝对跳转是 14 字节（`49 BB ... 41 FF E3`），不要按 12/13 字节算；
8. 所有核都应用新 EPT 状态后，才能释放 origin 页/复用槽位（`HOOK_RETIRED`）；
9. `HOOK_APPLY` 只影响当前核；调用方必须在所有核上调用后再释放旧页；
10. `STOP` 前恢复所有 hook 的真实页内容，否则 guest 带着补丁继续跑会 `0x3B`/`0xCC`。

状态机（概念）：

```text
Free → InFlight → Active → Closing → Retired → Free
```

- `InFlight`：已分配但尚未在所有核生效；不能命中；
- `Stale`/旧 generation：落后核必须先 `sync` 到最新代，不能直接读新页；
- `Retired`：所有在线 vCPU 都确认退役后才能复用。

### 9.3 EPT 页状态

- `CopyExecOnly`：执行副本，读位关闭，写位关闭；
- `RealDataOnly`：真实页，读/写打开，执行关闭；
- 数据读命中 fake 页会触发 EPT violation；根据 access 类型切到正确视图；
- MTF 用来单步一条指令；`#BP`/MTF 期间不能被别的 exit 打断状态机；
- 非 MTF 的 exit 如果发生在单步窗口内，必须 abort 单步并重新武装 one-shot。

### 9.4 HideSelf

- 隐藏 ahwir 镜像的物理页：VMX 把 guest 读/写/取指都导向本核 dummy 页；SVM 指向 `ShadowNx` 零页（NX），取指会在 NPT 上触发异常，不会执行真实镜像；
- guest 的写只落在 dummy/零页，不修改真实镜像；guest 写入后能读到自己的写，但读不到 hypervisor 代码；
- 需要隐藏整个镜像分配，包括 PFN 表；
- root（host）仍可通过宿主页表读真实页；
- `KernelArgs.kernel_pfn_base/count` 由 loader 填，hypervisor 只消费；
- 隐藏页的 EPT/NPT 状态变化同样要所有核同步。

### 9.5 EPT mem

- `mem::available()` 只在 VM-exit 上下文为真；
- 直接映射只存在于 host 页表，guest 的 CR3 下访问会错，所以必须用当前 guest CR3 翻译；
- 所有 `MEM_*` 失败通过 `RAX = MemError` 返回，不注入 `#PF`；
- `MemScan` 的请求结构在 guest 内存，先 `read_struct`，扫描后 `write_struct` 回写；
- `MemMap` 只输出物理区间，不暴露 host 虚拟地址。

### 9.6 CET（影子栈）

- **注意：VMX CPUID 现在是裸透传，CET 未虚拟化时 leaf 7 的 CET 位不会被屏蔽；如果 guest 因此启用 CET，可能出现 `#CP`/`0xEF`。**
- VMX 不自动保存 XCR0/CET。不开 "load CET state"/"load IA32_CET state" 时，VM exit 不保存 guest 的 `SSP`/`IA32_S_CET`，用户态 `ret` 会在影子栈上失配 → `#CP` → Windows 转成 `FAST_FAIL_CONTROL_INVALID_RETURN_ADDRESS`（`0xC0000409`）；critical process 因此退出 → `0xEF`；
- 控制位：VM-entry bit 20 `load_cet_state`、VM-exit bit 28 `load_ia32_cet_state`；字段：guest `S_CET`/`SSP`/`INTR_SSP_TABLE` = `0x6828/0x682a/0x682c`，host 对应 `0x6c18/0x6c1a/0x6c1c`（`x86` crate 没有这些常量，定义在 `vmcs/guest.rs`、`vmcs/host.rs`）；
- root 侧必须关闭 supervisor 影子栈：`HOST_S_CET = HOST_SSP = HOST_INTR_SSP_TABLE = 0`。否则 ahwir 在 root 里的 `call`/`ret` 会消费 guest 的影子栈；
- `configure_cet_state()` 只有在两个控制位**读回都生效**时才置 `cached.cet_virtualized`；CPUID 现在是裸透传，**不再根据该状态屏蔽 leaf 7 的 CET**。如果控制位不可用，guest 仍可能看到 CET 支持并启用影子栈，从而出现 `#CP`；
- VMX 没有 `IA32_U_CET`/`IA32_PL0_SSP`/`IA32_PL1_SSP`/`IA32_PL2_SSP`/`IA32_PL3_SSP` 的 VMCS 字段，但 VM exit/entry 不会改动这些 MSR，所以**透传**（不拦截）；拦截它们会让 guest 每次 syscall 写 `PL3_SSP` 都产生 VM exit；
- `#CP`（vector 21）只有在 `native-bp` 打开时才进异常位图并原样注入回 guest；关闭时由 guest 自己处理。日志只保留限流后的 `Unhandled` 类记录，不再打印 CET 快照；
- **只有加载时 CET 已经打开（`CR4.CET=1`）才接管 CET**：`cet_virtualized = cet_active_at_setup`。CPUID 裸透传后，guest 是否启用 CET 由原始 leaf 7 决定；加载后才打开 CET 时，已经在跑的线程没有影子栈条目，下一次 `ret` 就 `#CP`（`FAST_FAIL_CONTROL_INVALID_RETURN_ADDRESS`）。
- 开了 load-CET 后，guest 的 `IA32_S_CET`/`IA32_INTERRUPT_SSP_TABLE_ADDR` 每次 entry 都从 VMCS 字段加载，所以这两个 MSR 的 `WRMSR` 必须拦截（`setup_msr_bitmap`）并写字段，不能写真实 MSR；`RDMSR` 不拦截（entry 已把 MSR 装成字段值）；
- `IA32_U_CET`/`IA32_PL0_SSP`/`IA32_PL3_SSP` 透传给 guest，root 不使用它们；
- setup 时用 `RDSSPQ` 读当前 SSP，但只在真实 `CR4.CET=1` 时执行；CET 未开时 guest 字段写 0，下一次 exit 由硬件写入实际值；
- ahwir 晚于 Windows 打开 CET 启动时也能接管：先把当前 `S_CET`/`SSP`/表地址写进 guest 字段，之后硬件随每次 exit 更新。

### 9.7 APERF/MPERF

- `IA32_MPERF`(0xE7)/`IA32_APERF`(0xE8) 是 per logical processor 的物理计数器，VMCS 里**没有固定字段**；想让硬件自动换入换出，只能把它们放进 VM-exit MSR-store / VM-entry MSR-load 列表。**本实现没有这么做**，改用软件按需同步（原因见下一条）；
- 为什么不用 MSR 列表：store 在退出时把 guest 值写进区域，load 在进入/退出时装回，但**列表里的值本身要在 root 里持续维护**（host 的 `APERF`/`MPERF` 也得跟着真实时间推进），成本与软件同步相同，还多两次记录写入。而且这两个计数器只有被读时才有意义，没有“每退出必须同步”的语义；
- 直接放行会让 guest 读到包含 host 执行时间的值；
- 安装条件：`CPUID.06H:ECX[0]`（硬件协调反馈）为 1；MSR bitmap 同时拦截**读和写**（`setup_msr_bitmap` 调 `perf.init()`）；
- `VirtualPerfCounters` **按需同步**（`vmx/state/perf.rs`）：
  - `ENABLE_PERF`（`state/mod.rs`）默认 **true**；`setup_msr_bitmap` 里 `perf.init()` 探支持并记首个基准；
  - `ENABLE_PERF = false` 时不调用 `perf.init()`、不设置 APERF/MPERF 的 MSR bitmap：guest 直接读写物理计数器；用于减少退出/测速时，要接受 guest 看到 root 时间和写入落到真实 MSR；
  - guest `RDMSR` 调 `perf.value(msr)` → 先 `sync()`：读硬件计数器，把「上次基准以来的增量」加进 guest 视图，再重记基准；增量不是常量，就是两个计数器各自的差值；
  - guest `WRMSR` **保留写入值**（`perf.set`），绝不写真实 MSR；
  - **退出路径不再碰它**：`dispatch_vm_exit` 里没有 `accumulate()`/`mark_entry()`，不读这两个 MSR 时零开销；
- 代价：guest 每读一次这两个 MSR 产生一个 VM exit（只有这时才 `rdmsr`）；不支持该特性的 CPU 上整套逻辑不安装；
- 两次同步之间的 root 时间会算进增量（每次读最多多算一个 handler 的时长，之后不累积）；这是时间切片模拟，不等同硬件虚拟计数器。

### 9.8 TSC

- **当前不做 TSC 虚拟化**：`use_tsc_offsetting=false`，`TSC_OFFSET` 不使用；`rdtsc_exiting` 显式 `false`，`RDTSC`/`RDTSCP`/`RDMSR(0x10)` 正常直接读物理 TSC（`enable_rdtscp=true`，MSR bitmap 不拦 `IA32_TSC`）。`write_adjust()` 之后读回 primary controls；如果 `rdtsc_exiting` 仍为 1，说明 CPU/外层 VMM 强制该位，启动日志会打 `rdtsc_exiting is forced on`。
- **为什么不用 `TSC_OFFSET`**：它是 per-vCPU 的。多核各自扣减自己那段 host 时间，累积后同一物理时刻不同核读到的 TSC 会差很多；Windows HAL 跨核比较会 `0x5C HAL_INITIALIZATION_FAILED`。要让 offset 全局一致必须 IPI 同步所有核的 VMCS，成本和竞态都不划算。
- **按进程选择性隐藏已移除**：之前用 `RDTSC_EXITING` + 全局慢时钟 + PID/模块匹配，只对目标进程/模块隐藏 VM-exit 开销；它没有同步 `RDMSR(0x10)`、`TSC_ADJUST`、`IA32_TSC_DEADLINE`，也和墙钟/CPUID.15H 不一致，现整体删除。
- **相关 ABI**：hypercall `0x200..0x206` 保留编号，VMX/SVM 都返回 `3`；`KernelArgs v4` 的 `win_offsets` 字段保留（ABI 不变），当前无消费者。
- **后续**：如果要重新做 TSC 虚拟化，先决定是 passthrough + 一次性读补偿（stealth），还是 TSC offset/scaling + 软件 deadline（correctness），不要恢复“按进程慢时钟”。
- **ahwir 初始化必须跑在自己的栈上**：`_init` 只是 `init_stack.S::run_on_init_stack` 的薄壳，切到 64 KiB 静态栈再调 `init_body`，返回前把 rsp 还给 loader。loader 线程的内核栈只有十几 KiB，`setup` 链（VMCS 配置 + EPT 建表 + `_klog_fmt` 的 0x130 帧 + fmt 临时量）会把它用到守卫页，症状是 **0x7F / Arg1=8（DOUBLE_FAULT）**，dump 里 RSP 停在 `StackLimit` 上方几百字节、`KiInterruptDispatch` 的 TrapFrame 落在未映射页。
