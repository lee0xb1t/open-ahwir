# EPT 断点协议与 Hook

[返回维护者指南](README.md)

## 11. EPT 原生断点等待协议

> **术语**：VMX 的 `UserBreakpoint` / `user_breakpoint` 在文档中称为 **EPT 原生断点**。它通过 EPT 视图和 `INT3` 在用户 VA 命中，等待调用方通过 hypercall 应答，不是硬件 DR 断点。
>
> SVM 没有实现 NPT 原生断点：`UserBreakpoint`（kind 4）返回 `Unsupported`，`npt/hook/wait` 的等待表没有对应的断点生产/安装路径。

- 命令 `13`：只读快照，不消费等待项；
- `14`：ACK，`seq` 必须匹配；动作 `Continue/SingleStep/...`；
- `15`：设置超时，`-1` 无限，`0` 默认，>60000 截断；
- `16`：修改等待项寄存器；
- `17`：线程过滤（`ETHREAD` 或 0）；
- `18`：取消等待项；
- `19`：一次性断点（命中后禁用）。

约束：

- 等待项在 hook 命中时建立，线程可能迁移；单步断点不能只放在 per-vCPU 状态；
- `#DB`/MTF 被其他 exit 打断时，one-shot 必须重新武装，因为原指令没有执行；
- ACK 后写回寄存器再继续；
- 断点字节必须在所有核切换 clean 视图后提交（`21`），不能提前写。

## 19. EPT hook 细节

### 19.1 Hook 类型与错误码

| 值 | `HookKind` | 用途 |
| --- | --- | --- |
| 0 | `Breakpoint` | 内核/用户 VA 的 `0xCC` 断点，恢复原页 + MTF 单步 |
| 1 | `DetourInternal` | hypervisor 内部 trampoline detour |
| 2 | `Hide` | 数据读零页；取指切回真实页（与 HideSelf 的“全零页”不同） |
| 3 | `DetourTrampoline` | 调用方提供 proxy/origin 的 detour（仅内核 VA） |
| 4 | `UserBreakpoint` | EPT 原生断点（VMX）：仅用户 VA，`INT3` 自旋等待调用方应答；SVM 返回 `Unsupported` |

`HookError`（`RAX` 返回，不注入异常）：

```text
1 InvalidAddress   2 NotMapped      3 Unsupported    4 NoFreeSlot
5 NoMemory         6 AlreadyExists  7 NotFound       8 HypercallsDisabled
9 WrongPageKind    10 UnsupportedCpu
```

限制：

- 最多 32 个槽位；同页最多 8 个普通/EPT 原生断点；每页最多 1 个 detour/hide；
- `UserBreakpoint`（kind 4）需要 `native-bp`；该 feature 关闭时安装返回 `Unsupported`，因为 `#BP` 位图不再设置；
- 跨页 detour 占一个槽位、两个物理页；
- EPT 原生断点只接受低半区 VA，命中要求 CPL3，否则退回普通 MTF；
- 事件环 256 条，满了丢最旧；非 owner 核跳过的断点不产生事件。

### 19.2 EPT 页状态

| 状态 | R | W | X | 指向 | 用途 |
| --- | --- | --- | --- | --- | --- |
| `RealDataOnly` | 1 | 1 | 0 | 真实页 | 静止：数据原生通过，取指陷入 |
| `CopyExecOnly` | 0 | 0 | 1 | 私有副本 | 执行含 `0xCC`/跳转的副本 |
| `CopyDataOnly` | 1 | 1 | 0 | clean 副本 | 字节补丁的数据视图 |
| `RealPassthrough` | 1 | 1 | 1 | 真实页 | 已移除或 MTF 临时放行 |

转换：

```text
RealDataOnly --取指 violation--> CopyExecOnly
CopyExecOnly --数据 violation--> RealDataOnly（不推进 RIP，重试）
```

要点：

- fake/origin 都是 execute-only，数据访问必须切回真实页；
- 入口用 `mov r11, imm64; jmp r11`，不要用 `jmp [rip+0]`；
- `stolen_len` 覆盖完整指令，跨页拒绝；
- 非 MTF exit 打断单步窗口时，abort 单步并重新武装 one-shot；
- `HOOK_APPLY` 只作用当前核，所有核 retire 后才能释放旧 origin。

### 19.3 HideSelf

- 隐藏整个镜像分配：PT_LOAD、`.noumen.pool`、`.noumen.pfns`、`.symtab/.strtab`、尾部 PFN 表；
- VMX 把 guest 读/写/取指都导向本核 dummy 零页；SVM 指向 `ShadowNx` 零页（NX），取指触发 NPT 异常；
- host 仍可通过宿主页表读真实页；
- dummy/零页每核一份，guest 写它不影响真实镜像；
- HideSelf 的代价和镜像大小成正比：页池 32 MiB 时镜像约 8.4 千页，每页一次 EPT 叶改写；批量窗口内只发一次 `INVEPT`，每核首次 `sync` 的停顿在毫秒级；
- Stop 只停虚拟化，不释放镜像；镜像 PFN 表随镜像卸载释放。
