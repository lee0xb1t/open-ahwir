# Hypercall ABI

[返回维护者指南](README.md)

## 8. Hypercall ABI

### 寄存器约定

```text
RAX = loader 提供的 key
RCX = command
RDX = arg0
R8  = arg1
R9  = arg2
R10 = arg3（少量命令）
RAX = 返回值
```

未知 key：

- VMX：注入 `#UD`；
- SVM：注入 `#UD`。

未知/后端不支持的 command：

- VMX：`RAX = 3`（少数路径返回 `#UD`）；
- SVM：`RAX = 3`。

### 分层

```text
arch/x86_64/hypercall.rs        共享 ABI：Hypercall enum、from_raw、PONG_MAGIC
vmx/hypercall/                  VMX 命令实现
svm/hypercall/                  SVM 命令实现
```

公共文件只允许放：

- 编号；
- 参数/返回约定；
- `from_raw`；
- 与后端无关的常量。

**不要**把某个后端的 handler、`Vcpu`、EPT/NPT 类型放进公共 ABI 文件。

### 入口

VMX：

```text
EXECUTE_VMCALL
  → vmx::exit_handler::misc::emulate_vmcall
  → vmx::hypercall::dispatch
  → 成功后 skip_instruction
  → Stop：先推进 RIP，再 VMXOFF
```

SVM：

```text
VMMCALL
  → svm::exit_handler::dispatch
  → svm::hypercall::dispatch
  → 内部 key 校验、命令分发、advance_rip
  → Stop：先推进 RIP，再 devirtualize
```

RIP 推进只能有一个所有者：

- VMX：exit handler 推进；
- SVM：SVM hypercall dispatch 推进。

不要在 handler 内再次推进，否则 guest 会跳过/重执行指令。

### 命令族

- `1..=4`：日志、ping、Stop；
- `5..=7`、`9..=11`、`13..=22`、`0x100`：hook/EPT 原生断点/自省；SVM 没有 NPT 原生断点路径；`13..=22` 中的用户断点等待命令需要 `native-bp`，关闭时返回 `3`；
- `0x20..=0x29`：`MEM_*`、`SET_PHYS_MEMORY_RANGE`、`SET_SYSTEM_CR3`、`GET_SYSTEM_CR3`、`GET_EXTRA_DATA`、`SET_EXTRA_DATA`；
- `0x200..=0x206`：保留编号（选择性 TSC 已移除），VMX/SVM 都返回 `3`；
- `0x30..=0x3a`：SVM 专属命令（VMX 返回 `3`）。
