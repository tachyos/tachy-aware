# TachyAware 架构设计

> 文内版本 **v0.4**（2026-12-20）。
> 状态：参考实现初版，已包含无网络依赖的确定性路由核心和有界本地事实投影。网关适配、真实 Data Layer、Warp 激活和 GPU 路径尚待联合验收。

## 核心原则

数据安全和性能两手都要抓，两手都要硬，数据安全和性能在我们的生态系统中永远都是第一位重要的。

## 组件边界

```text
Loom RouteScope
      ↓
TachyAware Core → Bounded Residency Index → RouteDecision
      ↓                                      ↓
Gateway/EPP/ext-proc adapters          Warp activation re-check
      ↑                                      ↑
Tachy Data Layer facts ← Completion       Provider / inference engine
```

TachyAware 是路由策略执行器。它不发行租约，不修改运行纪元，不维护第二套 KV 索引，不发布 Completion，不承担模型计算，也不替代 Loom 的阶段级决策。

## 硬门

路由顺序固定为身份和租户、RouteScope 签名与有效期、RunEpoch、模型与布局、DataLease 和 fencing、Completion 可用性、Provider 能力、环境纪元、数据预算，最后才进行成本排序。权威事实过期或订阅断档时停止使用受影响候选，重列并验证连续性后再恢复。性能估计陈旧可以降权或丢弃。

## 成本评分

合法候选端点按以下投影排序：

```text
queue + transfer + missing-prefix-prefill + activation + staleness-penalty
```

Tie-break 使用端点 ID，确保回放确定性。`DataPerformanceCommitment::Estimate` 可以成为校准输入，`Reservation` 可以成为条件可行性门，二者都不能替代 Completion。

## 安全命名空间

Connector 与数据层维护稳定前缀身份，包含租户、隔离域、复用分区与盐版本、有效输入、前缀链、位置、模型与适配器、状态语义和布局等。路由的短期投影另行绑定当前主体、项目、用途、Run、工作流、权限修订和有效期。新 Run 可重新解析相同内容，但不得继承旧授权或命中回执。日志不记录原始提示词、租户明文或可跨域关联的键。

### 决定的有效范围

1. 签发的 `RouteScope` 确定候选、运行、阶段、资源与允许的主路径和回退。请求、端点事实、数据需求和驻留证据必须各自绑定到可验证的同一作用域。命名空间摘要由可信映射生成。不能直接回显请求中的值证明绑定。
2. 决定的最迟激活时间取本地 TTL、签发范围、请求期限、数据租约、授权与策略、驻留证据、相关预留及其他必需事实的最早安全截止。跨时钟域保守换算。每一项均需满足 `now < expiry`，未来生效、溢出、缺必需期限或不能确定时拒绝。Warp 激活时独立重验。
3. 只将数据层连续且已验证的区间投影为 `hit_prefix_length`，单位 Token。首缺从 0 计，尾块使用实际有效长度。分片取共同连续前缀。当前核心仅接受 `Ready`，不能通过改状态放行 `partial_hit`。未就绪、需重算或缺完成事实时回到 Loom 批准路径准备，取得新证据后再选。
4. 历史 `actual_path` 只证明过去的执行。当前 `actual_path_intent` 必须在签发集合内并满足当次授权与预算，不能从历史回执自动复制。语义候选只用于已批准的可选准备，不能签发精确命中。没有合法端点时返回受范围保护的拒绝，不把无权限端点明细提供给调用者。

## 规模化分层

Global Control 负责策略、制品、跨 Cell 复制和容量。Cell Control 负责局部驻留摘要和候选集合。Node/Warp 负责短时预留、设备 fencing 和激活入口二次验证。TachyAware 不逐请求访问全球 Registry。

## 参考实现对象与适配边界

`RouteScope` 由 Loom 在阶段边界签发，`RouteRequest` 由已批准的 DataDemand/推理阶段形成，`EndpointFacts` 由 Control、Data Layer 和 NodeAgent 的版本化投影组合。`RouteDecision` 只表达候选端点和批准的路径意图，Warp 在 Activation 入口重新执行所有安全硬门。生产适配器应把签名验证、事件订阅、缓存失效和 RPC 绑定放在仓库外层，核心 crate 保持纯函数、可重放和无网络依赖。

TachyAware 可以适配 Gateway API Inference Extension、SGLang Router、NVIDIA Dynamo 或其他网关的扩展点。适配层只能把 TachyAware 的决定翻译成目标系统的端点选择，不能将目标系统的缓存命中率、队列深度或健康检查提升为 Tachy 语义权威。

## 当前实现边界

已实现：纯 Rust 硬门、确定性评分、稳定 tie-break、无端点信息泄露的拒绝、过期投影标识、RouteScope/RouteRequest/RouteDecision Schema 和单元测试。

未实现：生产密码学签名验证、真实租约服务、Completion 服务、EPP/ext-proc、Dynamo/SGLang/vLLM 适配、真实 Transfer、Warp RPC、M6/Spark Provider、跨 Cell 复制和生产性能证据。Schema 中的 `signature_verified` 是输入硬门，不代表本仓已经实现密码学验签。

当前 `crates/tachy-aware-core/src/lib.rs` 的 `RouteDecision` 复制请求的命名空间，`RouteScope` 和 `EndpointFacts` 尚缺独立比对依据。决定期限只合并本地 TTL 与范围到期，尚未收紧到所有有效期限。`signature_verified`、非空引用和本地 `stable_digest` 都不能作生产验签凭据。以上差距见[开发计划](DEV_PLAN.md)。

## 更改记录

- v0.4（2026-12-20）：分离稳定身份与短期授权，规定决定有效期、前缀单位和历史路径的使用边界。
