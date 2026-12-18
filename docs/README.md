# ahwir 维护者指南

本指南介绍 ahwir 的当前实现。新维护者可先读本页，再读[项目概览](../README.md)。

## 1. 项目是什么

ahwir 是一个运行在 x86_64 上的 Type-1 风格 hypervisor：

- Rust `no_std`，编译为 `x86_64-unknown-none`；
- 当前由 Windows 内核驱动加载，驱动只负责分配内存、传 `KernelArgs`、调用入口；hypervisor 核心只依赖 x86_64 虚拟化扩展；
- 同时支持 Intel VMX/EPT 和 AMD SVM/NPT；
- 提供 EPT/NPT hook、EPT 原生断点、日志、HideSelf 和 `MEM_*` 内存服务；SVM 没有实现 NPT 原生断点。

**范围说明**：本指南只描述 ahwir hypervisor 本身。Windows 驱动 `loader/` 和用户态调用方不在本文范围；只在 ABI 边界提到 `KernelArgs` 和 hypercall 的调用方。

## 按主题阅读

保留原章节编号，方便查阅旧引用。命令默认从仓库根目录执行。

- [快速开始、Feature 与工具链](build.md)（第 3、4、14 节）
- [启动链、代码地图与 Backend](architecture.md)（第 5、6、7 节）
- [Hypercall ABI](hypercall.md)（第 8 节）
- [内存服务与 MEM_* ABI](memory.md)（第 12、21 节）
- [Intel VMX](vmx.md)（第 9 节）
- [EPT 断点协议与 Hook](ept.md)（第 11、19 节）
- [AMD SVM 与上机验收](svm.md)（第 10、20 节）
- [日志、测试与调试](testing.md)（第 13、15、16 节）
- [维护规则与修改检查清单](maintenance.md)（第 2、18 节）

## 17. 文档状态

仓库长期文档：

- [README.md](../README.md)：中文项目概览、feature、构建、日志；
- [README_en.md](../README_en.md)：英文项目概览；
- [loader/windows/kernel/deviceio/README.md](../loader/windows/kernel/deviceio/README.md)：deviceio 驱动的 IOCTL/命令 ABI；
- [MCP.md](../MCP.md)：MCP/REST hypercall 服务的构建、端点、参数和安全边界；
- 本指南：架构、ABI、全部坑、EPT/SVM/mem 细节。

`hypervisor/tests/` 保留宿主测试脚本和 SVM harness；不要重新引入外部项目分析或旧移植计划。deviceio README 只维护现有 IOCTL/命令 ABI。
