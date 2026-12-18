# 快速开始、Feature 与工具链

[返回维护者指南](README.md)

## 3. 快速开始

以下命令在 `hypervisor/` 下执行：

```powershell
# 默认：logbuffer + panic 明细 + VMX EPT + SVM NPT + mem
cargo build
cargo build --release

# 单后端
cargo build --no-default-features --features vmx-ept
cargo build --no-default-features --features svm-npt

# 最小镜像
cargo build --release --no-default-features
```

完整构建（hypervisor + loader）用**仓库根**的脚本，产物按 loader 版本分开暂存：

```powershell
python build.py              # 两版都构建
python build_deviceio.py     # 只构建 deviceio 版
python build_kdmapper.py     # 只构建 kdmapper 版（临时生成 noumen_data.h，编译后恢复）
python build_kdmapper.py --hypervisor-msr   # VMware/嵌套环境：透传外层 MSR
python build.py --debug --skip-driver
python build.py --no-serial
```

`--hypervisor-msr` 只控制 `0x4000_0000..=0x4000_00ff` 的外层 hypervisor MSR；VMX CPUID 始终全量裸透传。默认关闭，真机保持严格 MSR 行为；VMware/嵌套环境才建议显式开启。

产出：

```text
hypervisor\target\x86_64-unknown-none\<profile>\noumen   # hypervisor 镜像
target\deviceio\noumen, noumen_loader.sys, uapp.exe      # 暂存目录
target\kdmapper\noumen, noumen_kdmapper.sys, nsvr.exe, mcp-server.exe, test_mcp_server.exe
```

常用参数：

```powershell
python build.py --clean             # 先清中间产物再构建
python build.py --clean-only        # 只清理（cargo target + MSBuild build 目录），保留 target\<flavor>
python build.py --flavor kdmapper   # 只构建一版
python build.py --hypercall-key 0x2b3d   # nsvr 的默认 key（缺省 0x10F2C）
```

文件转 C 数组：

```powershell
python tools/file_to_c_array.py input.bin -o output.h -n noumen_data
```

省略 `-o` 时输出到 stdout；kdmapper 构建内部也复用它生成临时的 `noumen_data.h`。

kdmapper 构建还会生成 `mcp-server.exe`，它把 hypercall 暴露成具名 REST 资源和同名 MCP 工具；完整说明见 [MCP.md](../MCP.md)。

`--no-serial` 用独立的 `hypervisor\target\no-serial`，不会覆盖带串口的镜像。

## 4. Feature 矩阵

| feature | 默认 | 作用 |
| --- | --- | --- |
| `serial-console` | 否 | COM1 串口输出；需显式开启 |
| `buffer-log` | 是 | 512 条日志环（约 76 KiB）；loader 提供，或 `log_base == 0` 时从页池分配内部环 |
| `panic-detail` | 是 | panic 寄存器快照、KernelArgs、符号回溯 |
| `vmx-ept` | 是 | Intel 后端 + identity EPT + EPT hook/mem |
| `native-bp` | 否 | VMX 原生断点、`#BP`/`#CP`/NMI 拦截；需要时显式开启，依赖 `vmx-ept` |
| `hypervisor-msr` | 否 | 透传外层 hypervisor MSR `0x4000_0000..=0x4000_00ff`；默认严格注入 `#GP`，仅用于 VMware/嵌套环境 |
| `svm-npt` | 是 | AMD 的 identity NPT、NPF、NPT hook/mem、HideSelf |
| `mem` | 是 | `MEM_*` 通用内存服务；后端各自实现 |

关键规则：

- `mem` **不再隐含** `vmx-ept`。构建时若只要内存服务，必须显式同时给后端 feature。
- **`native-bp` 依赖 `vmx-ept`，默认关闭**：控制 VMX 原生断点（`UserBreakpoint`）、`#BP`/`#CP` 异常位图和 NMI exiting。需要时显式加 `native-bp`；关闭时不拦截 `#BP`/`#CP`/NMI，原生断点和等待命令返回 `3`，适合只用 `MEM_*`/HideSelf 的镜像；此时 EPT detour/HideSelf 仍可用。
- **`hypervisor-msr` 默认关闭**：VMX CPUID 始终裸透传，和这个 feature 无关。关闭时 `emulate_rdmsr`/`emulate_wrmsr` 对 `0x4000_0000..=0x4000_00ff` 注入 `#GP(0)`；开启后先尝试真实 MSR，外层不支持时读返回 0、写忽略。只应在 guest 启动时已经发现外层 hypervisor（典型是 VMware 下 Windows 已经在用 Hyper-V synthetic timer MSR）时开启，否则既暴露外层 MSR，也失去 MSR 探测隔离。
- `POOL_PAGES`：开启 `vmx-ept` 或 `svm-npt` 时为 8192（32 MiB），否则 2048；页池不够时 EPT/NPT 初始化会失败。
  页池预算（`MAX_CPUS == 32`，最坏情况=2 MiB 模式覆盖 64 GiB）：每 vCPU 约 79 页（1 PML4 + 1 PDPT + 64 个 PD 表 + 1 dummy + 12 页 VMXON/VMCS/MSR bitmap/hide/host），32 核约 2528 页；宿主页表 514 页，内部日志环 20 页，合计约 3062 页；hook 拆表页和 fake/trampoline 副本再预留 2048 页，峰值约 5110 页（20 MiB）。1 GiB 模式每 vCPU 约 3 页（1 PML4 + 1 PDPT + 1 dummy），混合 MTRR 段每段再加 1 张 PD 表。NPT 同样按 `min(2^MAXPHYADDR, 1 TiB)`（1 GiB 叶）或 64 GiB（2 MiB 叶）覆盖，每 vCPU 约 3–66 页。
- **CET**：VMX 用 VM-exit bit 28 `load_ia32_cet_state` + VM-entry bit 20 `load_cet_state` 虚拟化 `IA32_S_CET`/`SSP`/`IA32_INTERRUPT_SSP_TABLE_ADDR`；另外五个没有 VMCS 字段的 CET MSR（`IA32_U_CET`、`IA32_PL0..PL3_SSP`）**透传**（见 [§9.6](vmx.md)）。CPUID 当前是裸透传，不再屏蔽 leaf 7；如果 CET 控制位读回不生效或加载时 CET 未打开，guest 仍可能看到 CET 支持，从而触发 `#CP`/`0xEF`。SVM 的 VMCB 保存区本来就有 `s_cet`/`ssp`/`isst_addr`，由 VMRUN/#VMEXIT 自动换入换出（见 [§10.2](svm.md)）。
- `vmx-ept` 关闭时，VMX 仍可编译（guest 直接跑宿主页表），但 EPT hook/mem、HideSelf 代码不编译，且 `enable_vpid`/`unrestricted_guest` 这两个 EPT 依赖控制位会关闭；相关 hypercall 返回 `RAX = 3`。
- `svm-npt` 关闭时：SVM 核心仍编译（VMCB、VMRUN、CPUID/MSR、异常、devirt、ping/log/Stop），只关闭 `svm/npt`、NPF、NPT hook/mem、HideSelf 和 `NP_ENABLE`；guest 运行在宿主页表上，NPT 相关 hypercall 返回 `3`。共享 `Hypercall` enum 仍保留 `0x30..0x3a` 编号（ABI 不变）。`tests/svm-core-tests` 仍会把纯 SVM 模块按路径编进宿主测试，和主二进制的 feature 无关。
- `buffer-log` 关闭时，`klog!` 的调用点仍在（参数参与类型检查），但不会写日志。
- `buffer-log` 的环有两种来源：loader 通过 `KernelArgs.log_base/log_size` 提供；或 `log::init(0, _)` 从页池分配 hypervisor 自有的内部环（当前 20 页 = 77872 字节），此时 `log_size` 被忽略，guest 用 `FLUSH_LOGS` 取走记录。内部环要求页池已初始化，所以 `memory::init()` 必须在 `log::init()` 之前。
- `serial-console` 和 `buffer-log` 都关闭时，`klog!`/`klog_verbose!`/`klog_try!` 展开为 `if false { let _ = format_args!(...); }`，用于保留参数使用、避免 feature 构建的 unused 警告。
- 这个死分支仍会**类型检查参数**：只在某个 `cfg` 下存在的名字（例如调试用的 `mtrr`）必须让调用点和 import 使用同一个 `cfg`，否则 release/无日志构建会报未解析名称。

## 14. 构建/工具链坑

1. **工具链已固定**：`hypervisor/rust-toolchain.toml` 指定 `nightly-x86_64-pc-windows-msvc` + `rust-src`；在 `hypervisor/` 下直接 `cargo build` 即可，不要依赖 rustup 的 `nightly` 别名（本机该别名可能指向 GNU，导致 `rust-src` 缺失或 `#![feature]` 被 stable 拒绝）。
2. **`rust-lld` 缺失**：当前 nightly 不自带 `rust-lld`，`.cargo/config.toml` 使用绝对路径 `C:\Program Files\LLVM\bin\ld.lld.exe`。换机器要改路径。
3. **clang 临时目录**：`build.rs` 把 `TMP/TEMP` 指到 `OUT_DIR/cc-tmp`；否则某些 Windows ACL 配置下 clang 会失败。
4. **target 目录**：每个 crate 用自己的 `target/`（`hypervisor/`、`loader/windows/um/uapp/`、`loader/windows/um/nsvr/`、`loader/windows/um/mcp-server/`、`tools/rdtsc_probe/`、`tools/test_mcp_server/`），仓库根 `target/` 只放暂存产物。不要恢复 `.cargo-target`，也不要把 `target-dir` 指到别的 crate。如果 `target` 被其他进程锁定，先关掉占用进程，不要换目录绕过。
5. **SVM 宿主测试的 cargo 配置**：`tests/test-svm-core.py` 默认在仓库外临时目录编译；不要把测试 crate 放到仓库 `target/` 下，否则会继承 `.cargo/config.toml` 的 `x86_64-unknown-none` + `build-std`，出现 `panic_handler` 缺失等假错误。
6. **feature 组合**：每次改 `cfg` 后至少跑默认、release、`vmx-ept` only、`svm-npt` only、无 feature 五种构建；涉及外层兼容时再跑 `--features hypervisor-msr`。
