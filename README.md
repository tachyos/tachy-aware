# tachy-aware

> 文内版本 **v0.1**（2026-12-20）。

有缓存的节点可能正在排长队。TachyAware 要判断，在已获准且状态就绪的端点间，哪一个能让请求更早开始有效计算。目标是减少排队和等待数据的时间，实际收益须与已有缓存感知路由器比较。

## 核心原则

**数据安全和性能两手都要抓，两手都要硬，数据安全和性能在我们的生态系统中永远都是第一位重要的。**

按生态纪律 D-E38，数据安全与计算正确性是计算的基本前提。Tachy 相对同类系统的竞争优势，只能由同等约束下可复现的端到端性能和计算效率净收益证明。见[架构设计](docs/ARCHITECTURE.md)和[开发计划](docs/DEV_PLAN.md)。

TachyAware 是 TachyOS 的语义路由参考实现。当前使用本地输入模拟 Loom 批准的 `RouteScope` 和 Tachy Data Layer 的驻留与 `Completion` 事实，先执行租户、模型、布局、租约、运行纪元、fencing、Provider 和预算硬门，再在合法端点之间选择投影数据就绪成本最低的路径。

本仓库不是通用七层网关，也不发行模型或推理引擎。Schema 位于 `schemas/`，用于跨仓合同检查和适配器边界校验。它不修改 `RunEpoch`、`DataLease`、`DataObjectRef`、`Completion` 或租户权限。Warp 必须在激活入口重新验证返回的 `RouteDecision`。

```bash
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

## 开源目标

按 D-E39，Tachy 计划通过开源软件发展新一代智算集群生态。TachyAware 的开源目标是让网关和推理框架开发者能复用选路核心，以脱敏轨迹检验路由策略，并通过公开接口接入 Tachy Data Layer 的标准系统实现。各项软件的公开范围和许可以实际发布版本为准。

## 更改记录

- v0.1（2026-12-20）：按 D-E38、D-E39 说明端点选择的延迟目标、验证范围和开源目标。
