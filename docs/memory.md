# 内存服务与 MEM_* ABI

[返回维护者指南](README.md)

## 12. 内存服务 `MEM_*`

- `0x20 MEM_QUERY`：返回 ABI 版本、批量上限、最大字节、直接映射大小；
- `0x21 MEM_BATCH`：guest 提供请求环，批量读/写/翻译；`R9 bit0` 为 dry-run；
- `0x22 MEM_SCAN`：分段扫描 guest VA；
- `0x23 MEM_MAP`：输出物理区间 `(start,size)`；
- `0x24 MEM_STATS`：每 CPU 统计快照；
- `0x25 SET_PHYS_MEMORY_RANGE`：`RDX` = `PHYSICAL_MEMORY_RANGE[]` 的内核 VA，`R8` = 条数；数组布局 `{ u64 start; u64 size; }`，以 `size == 0` 结束，hypervisor 在调用内复制到自己的缓存；
- `0x26 SET_SYSTEM_CR3`：`RDX` = 新 CR3；返回 `0` 成功、`1` 无效；只接受 4 KiB 对齐的非零值。
- `0x27 GET_SYSTEM_CR3`：返回 hypervisor 当前 `system_cr3`，供 MCP/uapp 取实时值；不要使用启动日志里的旧 CR3。
- `0x28 GET_EXTRA_DATA`：返回 hypervisor 保存的 8 字节额外数据。
- `0x29 SET_EXTRA_DATA`：`RDX` = 8 字节值；返回 `0`。可用于把 ntoskrnl 基址等数据通过 VMCALL 传给后续调用方，无需 deviceio 驱动。

kdmapper 的 `CustomDriverEntry` 在 `Start` 后用 `NoumenHypervisorGetOsInfo()` 取得 `NtosBase`，
再调用 `NoumenHypercallSetExtraData` 写入 ExtraData；MCP 的 `ntos_*` REST API 会优先读取它。

`0x25`/`0x26` 是全局状态，不是 per-CPU 状态，调用一次即可。kdmapper 的
`CustomDriverEntry` 在逐核 `HideSelf` 循环之后调用它们：先用
`MmGetPhysicalMemoryRanges()` 重新提供物理区间，再刷新 system CR3。

规则：

- VMX 使用 EPT 视图；SVM 使用 identity NPT + 直接映射；
- 所有入口先检查 `available()`；不可用返回 `RAX = Unsupported`；
- 读/写 guest 用 `copy_to_guest`/`copy_from_guest`，不要直接解引用 guest VA；
- CR3 低 12 位是 PCID，翻译前掩掉；
- `MEM_BATCH` 的环头必须满足：`capacity` 为 `64 KiB` 到 `4 MiB` 的 2 的幂且 4 KiB 对齐，`entry_capacity == 126`，`head == 0`、`tail == 提交条数`；MCP server 单次限制为 1 条（64 KiB 环），`VirtualLock` 失败只告警不致命；
- `MEM_BATCH` 失败条目返回 `MemError`，不要把整个环丢掉；
- `MEM_SCAN` 的请求结构按值读入、按值写回，注意并发/TOCTOU；
- `MemMap` 的区间表默认来自 `KernelArgs.phys_map_base`，也可由 `0x25` 替换；数组以全 0 项结尾；
- 统计按 CPU 分槽，槽数取在线 CPU 数。

## 21. `MEM_*` ABI 细节

### 21.1 常量

```text
RING_MAGIC      0x4D45_4D4E ("NMEM")
RING_ABI        1
MAX_BATCH_OPS   126
DATA_OFFSET     0x1000
MAX_OP_BYTES    0x1000
MIN_RING_BYTES  64 KiB
MAX_RING_BYTES  4 MiB
MAX_BATCH_BYTES 126 * 4 KiB = 516096
DIRECT_MAP_SIZE 512 GiB
```

`DIRECT_MAP_SIZE` 是**宿主**直接映射的窗口，仍是 512 GiB（占满一个 PML4 槽，`DIRECT_PML4_INDEX = 255`）。**guest 的 EPT 恒等映射是另一套**，粒度与覆盖在 `check_vmx_features()` 里决定：

| 条件 | 页粒度 | 覆盖 |
| --- | --- | --- |
| 支持 `IA32_VMX_EPT_VPID_CAP.PDPTE_1GB` | 1 GiB | `min(1 << MAXPHYADDR, 1 TiB)` |
| 不支持 | 2 MiB | `min(1 << MAXPHYADDR, 64 GiB)` |

PDPT/PD 表按实际用到的段按需分配；`hide_self` 等批量改表路径用 `begin_batch()`/`end_batch()` 把 INVEPT 合并成一次。hook/HideSelf 需要的 4 KiB 视图按 1 GiB → 2 MiB → 4 KiB 逐级拆。

**1 GiB 叶的 MTRR 约束**：EPT 叶自带内存类型，一个 1 GiB 叶只能写一个类型，而 MTRR 区间比 1 GiB 细（fixed MTRR、PCI 空洞、变量区间边界）。`prepare_1gb` 用 `MtrrData::is_uniform_1gb()`（只比较区间边界，不采样）判断：段内无 MTRR 边界 → 1 GiB 叶；否则分配 1 张 PD 表拆成 512 个 2 MiB 叶，各自取 `memory_type()`。混合段数量的日志只打一行汇总。

**SVM 的 NPT 是同一套覆盖策略**，但叶子没有内存类型字段：`CPUID.8000_0001H:EDX[26]`（Page1GB）为 1 时用 1 GiB 叶覆盖 `min(2^MAXPHYADDR, 1 TiB)`，否则用 2 MiB 叶覆盖 `min(2^MAXPHYADDR, 64 GiB)`；PDPT 1 页 + PD 表按需分配（≤64）。内存类型由 guest PAT + HPA 的 MTRR 决定，和裸机一致，不需要（也无法）在 NPT 叶里写。

### 21.2 环

`MemRingHeader` 64 字节：

```text
magic u32 | abi u16 | flags u16 | capacity u32
entry_capacity u16 | head u16 | tail u16 | reserved0 u16
seq u32 | error u32 | reserved1 u32
batches u64 | ops u64 | bytes u64 | root_tsc u64
```

`MemOp` 32 字节：

```text
op u16 | status u16 | len u32 | cr3 u64
addr u64 | off u32 | aux u32
```

操作码：

```text
0 READ_VIRT   1 WRITE_VIRT   2 READ_PHYS
3 WRITE_PHYS  4 TRANSLATE
```

规则：

- 单生产者/单消费者，无锁；同一时刻只允许一个 VMCALL 在飞；
- 环在调用方用户内存，hypervisor 用当前 CR3 翻译后做 GPA→GPA 拷贝；
- 不需要 MDL/PFN 数组/会话状态；
- `flags` 必须 0；`entry_capacity ≤ 126`；
- 头错误：1 = 头非法，2 = 下标非法，3 = 环不可访问；
- `dry_run` 只校验，不执行、不写载荷。

### 21.3 `MEM_SCAN`

`MemScanRequest` 固定 200 字节：

```text
abi u16 | space u8 | flags u8 | status u16 | pattern_len u16
max_matches u16 | matches u16 | done u8 ...
```

- 请求按值读入、按值写回；
- 游标由调用方持有；每次调用保证至少前进一页；
- 并发扫描第二个调用返回 `Busy`；
- 不访问不可用页时按 `SKIP_INACCESSIBLE`/`NotPresent` 处理。

### 21.4 `MemError`

```text
0 Ok          1 NotPresent   2 NonCanonical  3 OutOfMap
4 BadCr3      5 NotRam       6 TooLarge      7 BadEntry
8 Busy        9 HostFault    10 Unsupported  11 Hooked
12 Unaligned
```

`MEM_*` 失败通过 `RAX` 或条目 `status` 返回，不注入异常；写被 hook 的页返回 `Hooked`。
