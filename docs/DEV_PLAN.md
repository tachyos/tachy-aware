# TachyAware 开发计划

> 文内版本 **v0.6**（2026-12-22）。

## 原则

数据安全和性能双优先。每一项性能工作先通过身份、权限、租户、版本、布局、完整性、租约、RunEpoch、fencing、预算和 Completion 门，再进入评分和传输优化。

按生态纪律 D-E38，数据安全与计算正确性是计算的基本前提。Tachy 相对同类系统的竞争优势，只能由同等约束下可复现的端到端性能和计算效率净收益证明。

## 阶段

| 阶段 | 产出 | 退出条件 |
|---|---|---|
| TA0 | RouteScope、RouteRequest、RouteDecision、ResidencyEvidence、拒绝码和威胁模型 | Schema 往返、签名、版本、租约、纪元、fencing、Completion、幂等和跨租户负向测试通过 |
| TA1 | Rust 核心、有限投影、脱敏回放 | 确定性重放，过期事实不能通过安全门 |
| TA2 | Data Layer Registry、CachePolicy、CacheReconciler、Transfer 接口 | 事件丢失/重复/乱序和断档重列安全收敛 |
| TA3 | Warp NodeAgent 与原生选路接缝，按需提供 EPP/ext-proc、Dynamo、SGLang、vLLM 兼容适配 | 适配器只执行批准计划，激活二次校验 |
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

## CT 联调检查点

承接 [生态备忘录](https://gitee.com/klcola/tachy-ecosystem/blob/main/docs/memo/INFERENCE_CORRECTNESS_AND_TENANCY/INFERENCE_CORRECTNESS_AND_TENANCY_MEMO.md)和[联合计划](https://gitee.com/klcola/tachy-ecosystem/blob/main/docs/memo/AI_FACTORY_RUNTIME_ORCHESTRATION/JOINT_DEVELOPMENT_PLAN.md)。既有 TA 序列继续有效，优先实现原生路径。使用外部网关作性能对照不要求生产部署依赖该网关。

| 阶段 | 交付 | 验收 |
|---|---|---|
| TA0–1 · CT0 | 与 Loom、Warp 固定签发、请求、端点与决策的作用域字段，使用真实签名验证结果及规范化摘要。区分缺失、未知和不适用 | CT-T04、05。在请求或事实单侧替换域、需求、资源、签发者、变体或修订，均不得选中。保留同键跨租户独立正例 |
| TA1–2 · CT1 | 核对 Connector 提供的单位和连续前缀，绑定 Completion 到当前端点、需求及使用权。建立分域有界索引和订阅断档重列 | CT-T01–03。45 个 Token 仅有块 0、2 时连续 16 个 Token。错序、超界、空引用与相似度高不能转换为完整就绪 |
| TA3–4 · CT2 | 收紧 `RouteEngine` 有效期，交叉检查 `allowed_fallbacks` 与当前路径，重验预算。对接 Warp 激活和 Loom 受控回退 | CT-T05–08、12。租约早于范围、决策后撤权、旧实际路径、未授权回退、候选耗尽与隔离能力不足均须拒绝。旧决定不得复活 |
| TA5–6 · CT4/5 | 跑双工厂轨迹和控制面断连，再按十一项判据放行性能对照 | CT-T09–12。验证 Console 投影不越权、日志有界。报告候选数上限、拒绝、重列、路由 p99、实际就绪成本及各租户合格产出。回退至前一有效策略，旧决定全部重验 |

## 同组多入口的有界选路

[多机服务联合计划](https://gitee.com/klcola/tachy-ecosystem/blob/main/docs/CELL_SERVICE_DEVELOPMENT_PLAN.md) · CELL-06　见[本仓架构](ARCHITECTURE.md)。以下为待验工作。

以 `crates/tachy-aware-core/src/authority.rs` 的授权校验和既有 `projected_score` 为对照。保持原始回放，新增一组只改变单个条件的样本。

1. **TA0–2。** 同一实例注册两个入口，另一实例只有一个。给前者更多 rank 心跳，去重后仍只有两份服务。交换输入顺序应得到同一结果。相同修订下清单冲突时剔除该组，过期的可选热度只取消相应软排序。
2. **TA3–4。** 与 Loom、Warp 竞争最后一份增量额度。选中后撤回一个必需成员或更换目标注册代次，原决定不得启动。候选与重试都设上限，穷尽后不扩大范围。已就绪组缺本次必需数据时拒绝消费。
3. **TA5–6。** 固定授权和到达轨迹。一次只换排序，一次只换提前准备。分别报告去重、决策、激活冲突和暴露等待。若更复杂的排序不能在同等输入下带来可复现的净改善，保留简单基线。

## Token 工厂优先的选路回放

沿用 TA 顺序，先在 `crates/tachy-aware-core/src/replicas.rs` 上按[核算样例](https://gitee.com/klcola/tachy-ecosystem/blob/main/docs/TOKEN_FACTORY_ACCOUNTING.md)给 C43–C45 交候选、选择和实际领取的差异。临近截止时分别注入单个端点换代、共享链路排队和预取后取消。TF-04、06、10 必须能追到原组，未领取不得算使用，废弃搬运保留消耗。

C47 用 TF-12 关闭估计后检查原排序、预算和范围。单独改变价目时，选路结果不变。Agent 续体保持现有回归，新增专用适配后置。

## 性能验收与交付边界

TA5–6 按[成本评分](ARCHITECTURE.md)做两类实验。先以同一批合法候选和脱敏时序回放，比较只看队列、缓存与队列联合、逐项加入搬运与激活代价以及完整评分，记录决策变化和每次选路开销。回放只能解释选择，未选端点的真实执行时间仍属未知。

进入 CT5 对照后，用相同起始驻留条件和到达轨迹，与调优后的 Dynamo 或适用的现有路由组合独立跑同一负载。允许排队和缓存随策略变化。记录投影维护成本、首 Token P99、单位设备时间内达标的输出和逐租户退化，纳入拒绝、失联、误判与回退。保留单端点、热点拥堵、低复用和陈旧观测场景。无净收益时停用新增排序项，保留原有授权、就绪与发布要求。

## 更改记录

- v0.6（2026-12-22）　对接 C43–C45 候选至领取轨迹，增加价格独立、旧代和废弃传输验证。
- v0.5（2026-12-22）　增加入口去重、陈旧事实、最后一份额度竞争和准备收益归因用例。
- v0.4（2026-12-20）：按 D-E38 分开检验投影估计、选路开销和现有路由组合下的端到端结果。

- v0.3（2026-12-20）：把签发事实、期限交集、前缀单位与激活重验纳入 TA0–6 的联合验收。

- v0.2（2026-12-19）：统一 RouteScope、RouteRequest 和 DataLease 的严格过期边界，`now >= expiry` 直接拒绝，并增加精确边界测试。

- v0.1（2026-12-19）：创建 TachyAware Rust 参考实现、架构文档、硬门测试和分阶段计划。
