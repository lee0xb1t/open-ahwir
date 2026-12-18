# 日志、测试与调试

[返回维护者指南](README.md)

## 13. 日志与 panic

- `klog!`：普通日志；没有 sink 时编译为死分支，参数仍参与类型检查；
- `klog_verbose!`：只在 `debug_assertions` 且存在 sink 时输出；release 默认丢弃；
- `klog_try!`：非阻塞，host exception/panic 路径使用；
- 日志环有两种来源：loader 分配并通过 `KernelArgs.log_base/log_size` 传入；或 `log::init(0, _)` 让 hypervisor 从页池分配内部环（`LOGGER_BUFFER_SIZE` = 77872 字节，占 20 页），此时 `log_size` 被忽略，guest 用 `FLUSH_LOGS`(1) 取走记录；
- 内部环要求页池已初始化：`main` 先 `memory::init()`，再 `log::init()`；页池不可用时日志保持关闭，不 panic；
- 环是 512 条、每条 152 字节；满后覆盖最旧记录；
- 读取方用 seqlock：读 `sequence`（奇数表示写入中）→ 复制 → 再读，变化则重试；
- panic 报告写到所有已编译 sink；`panic-detail` 不隐含串口；
- 不要在 panic 路径分配内存或拿阻塞锁。

## 15. 测试

以下命令在 `hypervisor/` 下执行：

```powershell
# EPT hook 纯逻辑
python tests/test-ept-core.py

# SVM 纯逻辑
python tests/test-svm-core.py

# mem 纯逻辑
python tests/test-mem-core.py
```

测试脚本在 `hypervisor/tests/`；`tests/svm-core-tests` 是独立的宿主 harness crate，不能直接对主 crate 执行 `cargo test`。

测试边界：

- 宿主测试不覆盖真实 VMX/SVM 硬件路径；
- EPT 测试不覆盖 EPT violation、`#BP`、MTF；
- SVM 测试不覆盖 VMRUN、NPT TLB、真实 NPF；
- 硬件路径必须按[第 19 节](ept.md)和[第 20 节](svm.md)上机验证。

## 16. 调试与验证

### 日志

- 默认只有 logbuffer；显式开启 `serial-console` 才有 COM1；
- no-serial 镜像用 logbuffer，loader 周期线程落盘（默认 `C:\noumen.log`）；
- `log_base == 0` 的内部环不在 loader 手里，驱动不会落盘；调用方用 `FLUSH_LOGS`(1) 取记录；
- 崩溃转储搜索 `noumen.hv.log`，按 header 的 `msg_start/msg_count` 解析；
- `id` 断号表示记录被覆盖。

### 常见失败

| 现象 | 优先检查 |
| --- | --- |
| 调用 hypercall 直接 `#UD` | key 是否为 0/错误；该核是否已虚拟化；feature 是否关闭 |
| guest 蓝屏 `0x3B` | STOP 前 hook 字节是否恢复；`EFER.SVME`/VMXOFF 顺序 |
| 单核正常、多核蓝屏 | hook generation/`HOOK_APPLY`/`HOOK_RETIRED`；每核 EPT/NPT 是否同步 |
| 读 guest 内存失败 | CR3 是否当前 guest、PCID 是否掩掉、直接映射是否可用 |
| NPT hook 偶发不命中 | 视图切换/TLB 失效/热代码页未重新取指 |
| EPT 原生断点卡住 | ACK `seq`、超时、线程过滤、单步是否被其他 exit 打断 |
