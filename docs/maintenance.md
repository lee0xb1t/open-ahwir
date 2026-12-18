# 维护规则与修改检查清单

[返回维护者指南](README.md)

## 2. 硬性规则

1. **不要引入对其他 hypervisor/项目的依赖或比较**。文档和注释只描述 ahwir 自己的行为、约束和取舍。
2. **文档必须和代码一致**。改 ABI、feature、路径、测试数量、退出语义时，同时改相关专题文档及 README。
3. **不要用全局 `#![allow(dead_code)]` 掩盖问题**。只允许在完整硬件 ABI 模块或明确保留的 API 上做局部 allow，并写清原因。
4. **不要把 `#[cfg(test)]` 当成消 dead_code 警告的工具**。生产 API 即使当前只有测试调用，也必须保留在非 test 构建中。
5. **不要修改 guest 真实物理页来做 hook**。所有代码 hook 都走 EPT/NPT 私有副本。
6. **任何 hook 路径都必须能在 `STOP`/devirt 前恢复**；否则 guest 会带着 `0xCC` 或 detour 字节继续运行。
7. **每个 crate 就地构建**：产物落在自己的 `target/`（`hypervisor/`、`loader/windows/um/uapp/`、`loader/windows/um/nsvr/`、`loader/windows/um/mcp-server/`、`tools/rdtsc_probe/`、`tools/test_mcp_server/`）。仓库根 `target/` **只放暂存产物** `deviceio/`、`kdmapper/`；内核静态库中间产物在 `loader/windows/kernel/common/build/`，编译器临时目录走系统 temp（`%TEMP%/noumen-build`）。不要用 `.cargo-target`，也不要把 target 指到别的 crate。
8. **默认、release、`vmx-ept` only、`svm-npt` only、无 feature 五种配置都必须 0 warning 通过**。

## 18. 修改检查清单

改代码前：

- [ ] 确认属于哪个后端；共享层是否被污染；
- [ ] 确认 feature 关闭时的行为（返回 `3`、不编译、或 `#UD`）；
- [ ] 确认是否需要所有核同步；
- [ ] 确认 STOP/devirt 时能恢复。

改代码后：

- [ ] `cargo build`
- [ ] `cargo build --release`
- [ ] `cargo build --no-default-features --features vmx-ept`
- [ ] `cargo build --no-default-features --features svm-npt`
- [ ] `cargo build --release --features hypervisor-msr`
- [ ] `cargo build --no-default-features`
- [ ] `python tests/test-ept-core.py`
- [ ] `python tests/test-svm-core.py`
- [ ] `python tests/test-mem-core.py`
- [ ] 更新相关专题文档/README 的路径、编号和语义
