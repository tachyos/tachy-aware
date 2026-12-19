# TachyAware 架构设计

> 文内版本 **v0.3**（2026-12-19）。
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

路由顺序固定为身份和租户、RouteScope 签名与有效期、RunEpoch、模型与布局、DataLease 和 fencing、Completion 可用性、Provider 能力、环境纪元、数据预算，最后才进行成本排序。过期投影只能影响排序，不能通过安全硬门。

## 成本评分

合法候选端点按以下投影排序：

```text
queue + transfer + missing-prefix-prefill + activation + staleness-penalty
```

Tie-break 使用端点 ID，确保回放确定性。`DataPerformanceCommitment::Estimate` 可以成为校准输入，`Reservation` 可以成为条件可行性门，二者都不能替代 Completion。

## 安全命名空间

路由键必须先包含 tenant、subject、数据域、模型修订、Tokenizer、模板、适配器、量化、布局、并行策略、模态摘要、Agent/工作流版本、RunEpoch、环境纪元和缓存盐，再使用可复用前缀。原始提示词和租户明文不进入日志。

## 规模化分层

Global Control 负责策略、制品、跨 Cell 复制和容量。Cell Control 负责局部驻留摘要和候选集合。Node/Warp 负责短时预留、设备 fencing 和激活入口二次验证。TachyAware 不逐请求访问全球 Registry。

## 参考实现对象与适配边界

`RouteScope` 由 Loom 在阶段边界签发，`RouteRequest` 由已批准的 DataDemand/推理阶段形成，`EndpointFacts` 由 Control、Data Layer 和 NodeAgent 的版本化投影组合。`RouteDecision` 只表达候选端点和批准的路径意图，Warp 在 Activation 入口重新执行所有安全硬门。生产适配器应把签名验证、事件订阅、缓存失效和 RPC 绑定放在仓库外层，核心 crate 保持纯函数、可重放和无网络依赖。

TachyAware 可以适配 Gateway API Inference Extension、SGLang Router、NVIDIA Dynamo 或其他网关的扩展点。适配层只能把 TachyAware 的决定翻译成目标系统的端点选择，不能将目标系统的缓存命中率、队列深度或健康检查提升为 Tachy 语义权威。

## 当前实现边界

已实现：纯 Rust 硬门、确定性评分、稳定 tie-break、无端点信息泄露的拒绝、过期投影标识、RouteScope/RouteRequest/RouteDecision Schema 和单元测试。

未实现：生产密码学签名验证、真实租约服务、Completion 服务、EPP/ext-proc、Dynamo/SGLang/vLLM 适配、真实 Transfer、Warp RPC、M6/Spark Provider、跨 Cell 复制和生产性能证据。Schema 中的 `signature_verified` 是输入硬门，不代表本仓已经实现密码学验签。
