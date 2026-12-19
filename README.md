# tachy-aware

TachyAware 是 TachyOS 的语义路由参考实现。它在 Loom 批准的 `RouteScope` 内消费 Tachy Data Layer 的驻留和 `Completion` 事实，先执行租户、模型、布局、租约、运行纪元、fencing、Provider 和预算硬门，再在合法端点之间选择投影数据就绪成本最低的路径。

本仓库不是通用七层网关，也不发行模型或推理引擎。Schema 位于 `schemas/`，用于跨仓合同检查和适配器边界校验。它不修改 `RunEpoch`、`DataLease`、`DataObjectRef`、`Completion` 或租户权限。Warp 必须在激活入口重新验证返回的 `RouteDecision`。

```bash
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```
