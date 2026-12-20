# TachyAware 开发计划

> 文内版本 **v0.2**（2026-12-19）。

- v0.2（2026-12-19）：统一 RouteScope、RouteRequest 和 DataLease 的严格过期边界，`now >= expiry` 直接拒绝，并增加精确边界测试。
## 原则

数据安全和性能双优先。每一项性能工作先通过身份、权限、租户、版本、布局、完整性、租约、RunEpoch、fencing、预算和 Completion 门，再进入评分和传输优化。

## 阶段

| 阶段 | 产出 | 退出条件 |
|---|---|---|
| TA0 | RouteScope、RouteRequest、RouteDecision、ResidencyEvidence、拒绝码和威胁模型 | Schema 往返、签名、版本、租约、纪元、fencing、Completion、幂等和跨租户负向测试通过 |
| TA1 | Rust 核心、有限投影、脱敏回放 | 确定性重放，过期事实不能通过安全门 |
| TA2 | Data Layer Registry、CachePolicy、CacheReconciler、Transfer 接口 | 事件丢失/重复/乱序和断档重列安全收敛 |
| TA3 | EPP/ext-proc、Dynamo、SGLang、vLLM 适配器和 Warp Node Agent | 适配器只执行批准计划，激活二次校验 |
| TA4 | 模型/专家驻留和 Agent continuation | 权重、专家、KV、工具结果的租户与版本隔离通过 |
| TA5 | M6 与 Spark 双节点联合测试 | 真实取消、回滚、fencing、Completion 和性能证据齐全 |
| TA6 | Global/Cell/Node 分层与 Console 运维闭环 | 无逐请求全局查询，故障和回退可证明安全 |

## 代码门

```bash
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

真实框架和 GPU 性能必须使用冻结的模型、硬件、输入、质量、SLO 和故障条件进行同窗对照。没有证据包只能记录设计目标或未测状态。

## 更改记录

- v0.1（2026-12-19）：创建 TachyAware Rust 参考实现、架构文档、硬门测试和分阶段计划。
