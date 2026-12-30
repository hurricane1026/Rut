# Rut 兼容 Envoy 实施计划

基线：`origin/main` `1c21d09fb`（截至 `#1624` 与 SafeCpp `#1630`–`#1633`）；对照版本：Envoy v1.39.1。  
关联文档：[envoy-replacement-gaps.md](envoy-replacement-gaps.md)、[envoy-compatibility.md](envoy-compatibility.md)、[envoy-converter.md](envoy-converter.md)、[k8s-ingress-mesh-plan.md](k8s-ingress-mesh-plan.md)、[kong-plan.md](kong-plan.md)、[language-card.md](language-card.md)。

本文档在 [envoy-replacement-gaps.md](envoy-replacement-gaps.md) 的缺口审计基础上，制定 Rut 替代 Envoy（静态边缘代理、K8s Envoy Gateway 及 xDS/Mesh 数据面）的**务实边界、分层架构、分阶段实施计划与成对差分验收门槛**。

---

## 1. 战略原则与兼容边界

遵循 [AGENTS.md](../AGENTS.md) 核心约束：不向 `rut_runtime` 引入 C++ stdlib、异常/RTTI、LLVM、Protobuf 或 gRPC-C++，不新增非必要语言关键字，不把数据面做回 Envoy 式的 ~100MB+ 解释型单体。

采用 **80/20 兼容原则**，聚焦真实生产替换场景，并与 [k8s-ingress-mesh-plan.md](k8s-ingress-mesh-plan.md) 共享同一套 `rut-runtime` Hotload 与快路径 RCU 底座：

| 类别 | 明确兼容（覆盖主流生产 Envoy 场景） | 明确不兼容（裁撤，不投入研发） |
|---|---|---|
| **协议** | HTTP/1.1 完整流式语义、HTTP/2、gRPC、gRPC-Web、WebSocket、L4 TCP/UDP 与 TLS Passthrough | HTTP/3（单列远期评估）、冷门 L4 私有协议 Filter（Thrift/ZooKeeper/Postgres 深度解析等） |
| **路由与流量** | 多 vhost/通配 Host、Exact/Prefix/Header/Query 匹配、路径/Host 重写、加权分流、`direct_response`/`redirect`、完整超时、重试预算、Outlier Detection、主被动健康检查 | Envoy 历史遗留的复杂 regex 边缘方言 |
| **安全与限流** | TLS/mTLS、多证书 SNI、JWT/JWKS、`ext_authz`（Forward Auth 语义）、本地与全局限流、SPIFFE SAN 身份 | Envoy 私有 C++ Filter ABI、Lua/Wasm 插件二进制兼容（统一由 `.rut` 编译替代） |
| **控制面** | 静态配置转换（[`helpers/envoy/`](../helpers/envoy/README.md)）、**K8s Gateway API 无缝替换**、**外置 Go `rut-xds-bridge`** 对接标准 ADS/Delta xDS（LDS/RDS/CDS/EDS/SDS） | 在 C++ `rut_runtime` 内嵌 Protobuf / gRPC-C++ / xDS 客户端 |
| **运维与可观测** | Prometheus 指标、结构化访问日志、W3C `traceparent`/OTLP、优雅排空 | Envoy 内部全量 stats 名称与 `/admin` JSON 逐字段兼容（按需由独立适配层映射） |

---

## 2. 总体架构：外置控制面 + 薄数据面 Hotload

```text
  [路径 A：静态迁移]               [路径 B：K8s Gateway]             [路径 C：存量 xDS / Istio]
  Envoy YAML/JSON                  K8s Gateway API / Ingress        标准 ADS / Delta xDS Server
         │                                    │                                  │
         ▼                                    ▼                                  ▼
   helpers/envoy                    rut-gateway-controller (Go)         rut-xds-bridge (Go)
  (离线转换 + 兼容性评估)            (内含 rut-compile + 防抖合并)        (LDS/RDS/CDS → 编译; EDS/SDS → 快照)
         └──────────────────────────┬─────────┴──────────────────────────────────┘
                                    │
                  ┌─────────────────┴─────────────────┐
                  │ 慢路径（拓扑/路由/策略，分钟级）     │ 快路径（EDS/SDS/权重，秒级零编译）
                  ▼                                   ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│  rut-serve / rut-runtime (C++23 薄数据面, ~5 MB, 无 LLVM / 无 Protobuf / 无 stdlib)      │
│  ├─ Program Hotload:  memfd + dlopen → ConfigReloadBatch RCU → 旧 epoch 排空安全 dlclose │
│  ├─ EndpointTable:    RCU 原子替换集群端点/权重/可用区，保留未变更连接池与健康状态          │
│  ├─ SniCertTable:     RCU 原子替换精确/通配 SNI → SSL_CTX*，握手期间零断连轮换             │
│  └─ Control Channel:  本地 UDS / 原子 mmap 快照 + prepare/commit + ACK/NACK 事务反馈      │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

### Hotload vs. 重新部署（Rolling Restart）边界

- **默认走 Hotload（99% 变更）**：路由、策略、Endpoint、证书变更均不重启数据面 Pod，避免打断 gRPC / HTTP/2 / WebSocket / SSE 长连接，并消除滚动更新的双倍内存峰值。
- **仅以下基础设施变更走 Rolling Restart**：`rut-serve` 运行时自身升级（ABI 变更）、监听端口集合或 CPU shard/内存预算规格调整、或特殊合规场景强制启用 `noexec` 不可变模式。

---

## 3. 分阶段实施计划（Batch `E1` ～ `E5`）

每个代码阶段严格遵循工程闭环：**Rut 语义与运行时 → 手写 `.rut` 双后端（`io_uring` / `epoll`）测试 → `helpers/envoy` 映射 → [`test_envoy_differential.cc`](../tests/test_envoy_differential.cc) 真实 Envoy v1.39.1 成对差分回归**。

状态约定：`📋 待排期` ｜ `🔜 下一批` ｜ `🟡 进行中` ｜ `✅ 已完成`

| Phase | 状态 | 目标与交付内容 | 依赖 | 验收门槛（Release Gate） |
|---|---|---|---|---|
| **E0** | ✅ 已完成 | 建立缺口审计 [envoy-replacement-gaps.md](envoy-replacement-gaps.md)、[`helpers/envoy/`](../helpers/envoy/README.md) 静态原型、9 条强制断言差分用例与本实施计划 | 无 | 既有 Envoy 差分 CI 通过，文档与 `origin/main` 实测一致 |
| **E1** | 🔜 下一批 | **HTTP/1.1 静态代理彻底闭环（P1 缺口）**：<br>1. 解除 `header_order: .upstream` 对 chunked、1xx、204/205/304、trailers、close-delimited、Upgrade 及定长 body 物化的限制；<br>2. 放开 64 头硬上限，对齐重复头合并、OWS 与 hop-by-hop 透传/删除顺序；<br>3. 补齐非零 route timeout、connect/首字节/idle/per-try 超时及连接失败/重置的状态码与关闭时机语义 | E0 | `test_envoy_differential` 强制断言用例从 9 条扩充至 **35+ 条**；覆盖流式/取消/超时/错误分类，且 `io_uring` 与 `epoll` 结果一致 |
| **E2** | 📋 待排期 | **路由表达力、TLS/H2/gRPC 与集群弹性（P2 缺口）**：<br>1. 解除 `helpers/envoy`（8 routes / 8 clusters / 单 IPv4）与运行时（`kMaxBackends = 8`、`kMaxRoutes = 128`、`kMaxHostScopes = 16`）硬上限，支持 IPv6 双栈；<br>2. 打通 `direct_response`、`redirect`、多 vhost、Header/Query 匹配、路径/Host 重写、加权路由；<br>3. 打通下游多证书 SNI 终结（`SSL_CTX_set_tlsext_servername_callback`）与上游 H2/gRPC/mTLS 复用；<br>4. 复用现有双后端（`epoll`/`io_uring`）主动健康检查底座对齐 Envoy 探活策略，补齐可配置 Outlier Detection 与带 Retry Budget 的 Per-try 重试 | E1 | 真实多域名/多集群/TLS/H2/gRPC/故障注入 Envoy 配置经 `helpers/envoy` 转换后通过成对差分，无资源泄漏 |
| **E3** | 📋 待排期 | **`rut-runtime` 完整 Hotload 闭环（与 K8s 共用底座）**：<br>1. 慢路径：基于 [`native_program.cc`](../src/native_program.cc)（sealed `memfd` + `dlopen`）与 [`config_reload_batch.h`](../include/rut/runtime/config_reload_batch.h)，实现运行期持续加载新 `.so` 产物，补齐 `ConfigBatchOutcome::Partial` 的跨 shard 收敛/回滚协调，并在**全 shard 旧 epoch 在途引用归零后安全 `dlclose`**；<br>2. 快路径：实现 `EndpointTable` 与 `SniCertTable` 不可变 RCU 表（零编译、零 `dlopen`、保留连接池）；<br>3. 统一控制通道：本地 UDS / 原子 mmap 快照 + `prepare → commit → ACK/NACK` 契约，坏快照 fail-closed | E1 | 长连接（H2/gRPC/WS）压测下，每分钟多次慢路径 `.so` 替换 + 每秒 10 次快路径 Endpoint churn，零断连、零 UAF、零内存/fd 泄漏 |
| **E4** | 📋 待排期 | **动态控制面双轨接入**：<br>1. **轨 A（主推）**：Go `rut-gateway-controller` 实现 K8s Gateway API（无缝替代 Envoy Gateway / Contour），详见 [k8s-ingress-mesh-plan.md](k8s-ingress-mesh-plan.md)；<br>2. **轨 B（存量 xDS）**：外置 Go `rut-xds-bridge` 消费标准 ADS/Delta xDS（LDS/RDS/CDS → debounce 后编译 `.rut` 走慢路径；EDS/SDS → 零编译直转快路径快照；透传 `ACK/NACK`） | E2, E3 | 轨 A 通过 Gateway API Conformance 核心集；轨 B 接入 `go-control-plane` 验证断线重连、坏配置 NACK、EDS 秒级扩缩容与 SDS 证书轮换 |
| **E5** | 📋 待排期 | **企业级安全、可观测与迁移工具链**：<br>1. W3C `traceparent`/`tracestate` 透传、异步 OTLP 导出、Envoy 风格访问日志与指标映射适配；<br>2. `ext_authz` / JWT / OIDC / SPIFFE SAN 身份鉴权、全局分布式限流、编译产物 KMS 签名验签与企业级灰度/自动回滚；<br>3. 升级 `helpers/envoy` 为迁移评估器：输入客户 Envoy 配置，自动输出兼容/差异/风险报告，支持影子流量成对差分验证 | E4 | 慢 OTLP/鉴权后端背压不阻塞主请求；签名篡改 fail-closed；迁移评估器在真实样本集上零误报 |

---

## 4. 执行优先级建议

1. **优先并行推进 E1 与 E3**：E1 消除核心 HTTP/1.1 代理语义缺口，E3 补齐 `rut-runtime` Hotload 底座（同时支撑 Envoy 兼容与 K8s Gateway 两条线）。
2. **随后推进 E2 与 E4（先轨 A Gateway API，后轨 B `xds-bridge`）**：Gateway API 标准化程度最高、无私有配置包袱，最适合作为首批替代 Envoy Gateway 的生产入口；`xds-bridge` 按存量 Istio / 自建 xDS 迁移需求跟进。
3. **最后在 E5 完善迁移评估器与企业级安全/发布治理**，降低客户替换风险并形成清晰的企业版能力边界。

---

## 5. 统一合入门槛（Release Gate）

1. `./dev.sh all` 通过；普通 `rut` 数据面保持无 C++ stdlib 链接、无异常/RTTI、热路径零堆分配、`rut_runtime` 不依赖 LLVM。
2. 所有数据面改动同时通过 `io_uring` 与 `epoll` 的正常、失败、超时、取消、关闭与资源回收测试。
3. 任何宣称“兼容 Envoy”的能力必须同时满足三项独立证据：**手写 `.rut` 行为正确**、**converter/控制面正确映射**、**与固定 Envoy v1.39.1 成对差分一致**。
4. 同步更新 [envoy-compatibility.md](envoy-compatibility.md)、[envoy-replacement-gaps.md](envoy-replacement-gaps.md)、[language-card.md](language-card.md) 与本文档状态表。
