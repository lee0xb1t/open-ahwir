# ahwir 仓库工作指南

## 开始修改前

- 先读[维护者指南](docs/README.md)和[维护规则](docs/maintenance.md)，再按任务查看[代码地图](docs/architecture.md)。保留用户已有改动。
- Hypervisor 核心使用 Rust no_std。区分核心、Windows 驱动和用户态调用方，不把平台依赖带入核心。
- 修改共享驱动逻辑前查看 [kernel/common](loader/windows/kernel/common/README.md)，确认对两个驱动的影响。

## 修改与验证

- 每个 crate 就地构建。按[构建说明](docs/build.md)选择受影响的 feature，按[测试说明](docs/testing.md)运行对应宿主测试。
- 不用全局 allow(dead_code) 或 cfg(test) 隐藏生产 API 的警告。
- 宿主测试不能代替硬件验收。未经明确要求，不加载驱动或启动虚拟化。交付时列出实际验证结果和未验证项。

## 文档同步

- 修改 ABI、feature、路径或行为时同步更新 docs 对应专题和中英文 README。新增专题要加入索引。
- 驱动命令维护在 [deviceio](loader/windows/kernel/deviceio/README.md)，服务接口维护在 [MCP.md](MCP.md)，其他位置优先链接而非复制。
- 提交前检查相对链接和 git diff --check。
