# Rut 支持 Kubernetes Ingress / Gateway API 与 Service Mesh 实施计划

基线：`origin/main` `1c21d09fb`（截至 `#1624` 与 SafeCpp `#1630`–`#1633`）。  
关联文档：[envoy-compatibility-plan.md](envoy-compatibility-plan.md)、[envoy-replacement-gaps.md](envoy-replacement-gaps.md)、[kong-plan.md](kong-plan.md)、[kong-mapping.md](kong-mapping.md)（`K133`）、[ingress-translation.md](ingress-translation.md)、[config-snapshots.md](config-snapshots.md)、[language-card.md](language-card.md)。

本文档定义 Rut 替代 **Envoy（Ingress / Gateway / Sidecar）** 与 **Linkerd（Service Mesh）** 的总体架构、能力缺口、分阶段实施计划与合入门槛。

---

## 1. 核心架构原则与非目标

严格遵循 [AGENTS.md](../AGENTS.md) 与 [kong-plan.md](kong-plan.md) 的核心约束：

1. **严禁把 K8s / xDS / Protobuf 塞进 C++ `rut_runtime`**
   - `rut_runtime` 保持无 C++ 标准库、无异常/RTTI、热路径零堆分配、不依赖 LLVM、不引入外部 C++ 库（不引 Protobuf、gRPC-C++ 或 K8s SDK）。
   - 控制面使用独立 Go 进程（`rut-gateway-controller`）运行在 K8s 集群中，负责 Watch API Server、编排 `rut-compile` 与下发快照；数据面保持无 LLVM 的薄运行时（~5 MB）。
2. **快慢双路径 RCU（Compiled Policy vs. Dynamic Runtime Tables）**
   - **慢路径（路由/策略/鉴权，分钟～小时级变更）**：控制面将 K8s 路由与策略翻译为 `.rut`，在控制面 Pod 内调用 `rut-compile` 生成原生产物，通过现有 [`ConfigReloadBatch`](../include/rut/runtime/config_reload_batch.h) 对各 shard 发布 RCU 切换（注意：现有 `ConfigReloadBatch` 为 per-shard 逐核队列发布，支持返回 `ConfigBatchOutcome::Partial`；本计划在 `K8S-1b` / `E3` 中补齐 partial-install 协调与失败收敛，使控制面可精确感知并收敛跨 shard 一致性），热路径继续保持原生机器码与零虚函数分派。
   - **快路径（Pod IP / TLS Secret / 权重，秒～亚秒级变更）**：**绝不触发重编译**。数据面新增 Arena/mmap 托管的不可变 RCU 运行时表（`EndpointTable`、`SniCertTable`、`TrustBundle`），由控制面通过极简二进制快照（本地 UDS 或原子文件替换）推送，指针交换即生效，不丢长连接池与健康状态。
3. **以 Kubernetes Gateway API + GAMMA 为一等模型**
   - 南北向统一基于 `GatewayClass`、`Gateway`、`HTTPRoute`、`GRPCRoute`、`TCPRoute`、`TLSRoute`、`ReferenceGrant`。
   - 东西向 Mesh 复用 Gateway API **GAMMA** 规范（`HTTPRoute` 挂载 `Service`）。
   - 传统 `networking.k8s.io/v1` `Ingress` 仅作为控制面内的薄翻译层（承接并扩展现有 [ingress-translation.md](ingress-translation.md)），不把 NGINX/Envoy 的海量 annotation 语义污染进数据面或 `.rut` 语言。
4. **零新增语言关键字**
   - 复用现有 `upstream` / `route` / `forward` 语法；动态 Endpoint 与多证书 SNI 通过运行时表绑定暴露，不发明 K8s 专用语言关键字。
5. **Service Mesh 优先 Ambient / Waypoint L7 模式**
   - 先落地命名空间级 L7 Waypoint Proxy（与 Rut 多核 share-nothing 架构天然契合），再按需补齐经典 Sidecar 所需的 `SO_ORIGINAL_DST` / `IP_TRANSPARENT` 与协议嗅探。

### 明确裁撤 / 不做清单

| 裁撤项 | 替代方案 | 原因 |
|---|---|---|
| 在 `rut_runtime` 中内嵌 Envoy xDS / Protobuf 客户端 | 控制面外置；如需对接 Istio，由独立 `xds-bridge` 转为同一份 Rut 二进制快照 | 防止数据面膨胀并违背零外部依赖与无 stdlib 约束 |
| 每次 `EndpointSlice` / `Secret` 变动重编译 `.rut` | 快路径 `EndpointTable` / `SniCertTable` RCU 原子表 | 避免滚动发布和 HPA 扩缩容时引发编译风暴和连接池重建 |
| 支持全量 NGINX Ingress annotations | 控制面仅翻译标准 `Ingress v1` 最小交集，高级能力统一走 Gateway API | 消除 annotation 兼容性泥潭 |
| 在数据面引入 Envoy 风格的虚函数 Filter Chain 或 Wasm/Lua 插件 | 策略统一编译为 `.rut` 原生 Handler | 保持热路径零虚分派与确定性内存预算 |

---

## 2. 总体架构

```text
Kubernetes API Server (Gateway / HTTPRoute / GRPCRoute / Ingress / EndpointSlice / Secret)
        │  Informer Watch + Status 回写
        ▼
┌────────────────────────────────────────────────────────────────────┐
│  rut-gateway-controller (Go Deployment, 内含 rut-compile)           │
│  ├─ Translator: Gateway API / GAMMA / Ingress v1 → 内部 IR → .rut   │
│  ├─ Slow Path:  调用 rut-compile 生成签名原生产物 (AOT artifact)     │
│  └─ Fast Path:  EndpointSlice / TLS Secret / 权重 → 紧凑二进制快照   │
└───────────────────┬────────────────────────────────┬───────────────┘
                    │ 慢路径（拓扑/策略变更）          │ 快路径（秒级、零编译）
                    ▼                                ▼
┌────────────────────────────────────────────────────────────────────┐
│  rut-serve (C++23 薄数据面, 每核独立 shard, 无 LLVM / 无 Protobuf)   │
│  ├─ ConfigReloadBatch  ── RCU 切换编译后的路由与 Handler 产物        │
│  ├─ EndpointTable      ── RCU 切换 upstream_id → IPv4/IPv6 池与权重  │
│  ├─ SniCertTable       ── RCU 切换 精确/通配 SNI → SSL_CTX* 映射     │
│  └─ TrustBundle / SVID ── RCU 切换 SPIFFE 信任根与工作负载证书       │
└────────────────────────────────────────────────────────────────────┘
```

---

## 3. 现状基线与缺口盘点（基于 `1c21d09fb` 源码核实）

### 3.1 已有底座（直接复用）

- **协议栈**：HTTP/1.1、HTTP/2、gRPC、gRPC-Web、WebSocket（H1/H2）、L4 TCP/UDP 代理，以及按精确可见 SNI 的 TLS Passthrough（`#1621` / `K009`）。
- **TLS / mTLS**：静态 OpenSSL 3.5 + kTLS、ALPN、客户端 CA/CRL 校验、客户端证书 SHA-256 指纹采集，以及单身份文件原子轮换（[`tls.h`](../include/rut/runtime/tls.h)）。
- **路由与流量治理**：1024 条路由 + 16 个定时器（`RouteTrie` 节点与 `kMaxRoutes` 解耦，静态容量四上限 `kMaxRoutes = 1024` / `kMaxUpstreams = 128` / `kMaxHostScopes = 128` / `kMaxHeaders = 128` 均已提升）、有界 Header/Query 路由（`#1622`）、Host 重写校验（`#1624` / `K016a`）、`RoundRobin` / `LeastRequests` / `ConsistentHash` + 平滑加权（[`load_balance.h`](../include/rut/common/load_balance.h)）、双后端主动健康检查（`epoll` 与 `io_uring` 均已实现，见 [`iouring_event_loop.h`](../include/rut/runtime/iouring_event_loop.h) `kSupportsHealthProbe = true` 与 [`test_health_probes.cc`](../tests/test_health_probes.cc)）、限流、JWT/JWKS、Forward Auth、Prometheus 与访问日志。
- **热更新与薄运行时**：[`ConfigReloadBatch`](../include/rut/runtime/config_reload_batch.h)、`rut-compile` 与无 LLVM 加载器分离、离线 Ingress 翻译原型 [`helpers/config/ingress.py`](../helpers/config/ingress.py)。

### 3.2 核心缺口

| 场景 | 缺口类别 | 当前源码实测限制 | 目标能力 |
|---|---|---|---|
| **南北向 Ingress / Gateway** | 静态容量上限 | Hard Boundary #1 四项静态上限已全部提升：[`route_table.h`](../include/rut/runtime/route_table.h) / [`hir.h`](../include/rut/compiler/hir.h) `kMaxRoutes = 1024`（`RouteTrie::TrieNode` 解耦为 O(1) 扁平索引链表）、`kMaxUpstreams = 128`、`kMaxHostScopes = 128`、`kMaxHeaders = 128`、`kMaxStaticBackends = 16`（静态兜底，动态 Pod 走 `EndpointTable`） | Arena/Slab 托管动态表；单 Service 支持 256+ Pod Endpoint；集群级支持 1000+ 路由与多域名 |
| **南北向** | IPv6 / 双栈 | `UpstreamTarget::addrs` 为 `sockaddr_in`（仅 IPv4） | 统一 IPv4/IPv6 地址结构，支持双栈 K8s 集群 |
| **南北向** | 多证书 SNI 终结 | [`tls.h`](../include/rut/runtime/tls.h) 仅有单 `active_ctx`，未接入 `SSL_CTX_set_tlsext_servername_callback` | 精确 + 通配 SNI 多证书终结，单 Secret 变更独立热更新零断连 |
| **南北向** | Endpoint 变更解耦 | 后端 IP 列表硬编码在编译产物中 | 快路径 `EndpointTable` RCU 原子表，Pod 增删零编译 |
| **南北向** | 协议与多 Listener 缺口 | [envoy-replacement-gaps.md](envoy-replacement-gaps.md) 记录的 H1 流式/1xx/trailers/204/304 边界、多端口 Listener、Envoy 风格可配置主动探活策略对齐（注：底层 `io_uring`/`epoll` 主动探活已具备，可复用）、Outlier Detection、重试预算、W3C `traceparent` / OTLP | 补齐生产级 Envoy 语义等价与双后端一致 |
| **东西向 Mesh** | SPIFFE 身份与 AuthZ | 无 X.509 SAN URI（`GEN_URI`）解析，无 SVID 自动签发轮换 | 提取 `spiffe://<trust-domain>/ns/<ns>/sa/<sa>` 并绑定 L7 授权策略 |
| **东西向 Mesh** | 延迟感知 LB | 无 Peak EWMA 负载均衡 | 实现 per-shard Peak EWMA，平滑处理尾部延迟抖动 |
| **东西向 Mesh** | 透明代理（经典 Sidecar） | 无 `SO_ORIGINAL_DST` / `IP_TRANSPARENT`（TPROXY），无首包协议嗅探 | 支持 iptables/eBPF 透明劫持与 TLS/H2/H1/Opaque TCP 自动识别 |

---

## 4. 快路径运行时原语设计要点

### 4.1 `EndpointTable`（解耦 Pod 扩缩容与编译）

- **结构**：不可变 RCU 快照对象，按稳定 `upstream_id` 索引连续切片 `[offset, count)`，每个 Endpoint 包含：
  - `EndpointAddr`（`family` + IPv4/IPv6 16 字节地址 + `port`）
  - `weight`（`u16`）、`zone_id`（`u16`，支持拓扑感知优先同可用区路由）、`flags`（draining / terminating）
- **连接池与健康状态保留**：按 `(upstream_id, addr, port)` 稳定键关联被动健康状态与空闲连接池；快照切换时保留未变更 Pod 的连接池，仅对移除的 Endpoint 标记 drain 并在在途请求结束后回收。
- **热路径约束**：单次读路径仅做一次 `acquire` 指针加载与有界下标访问，零堆分配、零锁。

### 4.2 `SniCertTable`（多证书 SNI 与零断连轮换）

- **结构**：不可变 RCU 快照，包含精确域名表、单级通配符表（`*.example.com`）与默认回退 `SSL_CTX*`，复用现有 OpenSSL `UniquePtr<SSL_CTX>` 生命周期管理。
- **匹配路径**：在 `SSL_CTX_set_tlsext_servername_callback` 中读取当前 RCU `SniCertTable`，按规范化小写 SNI 精确匹配 → 单级通配匹配 → 默认回退，调用 `SSL_set_SSL_CTX` 切换上下文。
- **内存安全**：旧快照在所有已开始握手的连接释放 `SSL*` 引用后由既定 RCU epoch 回收；证书解析/校验失败 fail-closed，保留旧快照不变。

### 4.3 `rut-runtime` 原生产物 Hotload 与安全卸载（慢路径闭环）

- **现状缺口**：[`src/native_program.cc`](../src/native_program.cc) 已实现匿名 sealed `memfd` + `dlopen(RTLD_NOW | RTLD_LOCAL)`，[`config_reload_batch.h`](../include/rut/runtime/config_reload_batch.h) 已实现 per-shard 队列发布（可返回 `Installed` / `Partial` / `Rejected` / `Cancelled`），但 [`src/main.cc`](../src/main.cc) 目前仅能在启动时预加载的双静态程序间切换，且缺少 `Partial` 状态下的跨 shard 收敛/重试协调。
- **闭环设计**：运行期持续接收控制面编译的新 `.so` 产物 → 校验 ABI 版本与 SHA-256/签名 → `memfd` + `dlopen` 构建新 `RouteConfig` → 通过 `ConfigReloadBatch` 发布并在出现 `Partial` 时按 generation 协调重试或回滚收敛，确保全 shard 达成一致后再返回 `ACK`。旧 `.so` 不得在 `Installed` 时立即 `dlclose`，必须等待**所有 shard 的旧 epoch 在途引用计数归零**后再安全 `dlclose` 并回收内存，避免长连接或挂起异步帧触发 UAF。
- **Hotload vs. 滚动重启边界**：路由、策略、Endpoint、证书变更默认全部走 Hotload（不断长连接、无双倍 Pod 内存峰值）；仅当 `rut-serve` 运行时升级、监听端口/资源规格变更或启用 `noexec` 不可变安全档位时才执行 K8s Rolling Update。

### 4.4 快照下发契约（控制面 ↔ 数据面）

- **传输**：本地 Unix Domain Socket（带长度前缀帧）或同目录 `write + fsync + atomic rename` 的 mmap 快照文件（与现有 [config-snapshots.md](config-snapshots.md) 信任边界一致）。
- **帧格式**：固定 Header（`magic`、`schema_version`、`generation`、`payload_len`、`sha256`）+ 定长紧凑表，无动态解析树或递归结构；数据面控制线程做完整边界与校验和验证后再通过 `ConfigReloadBatch` / RCU 发布，采用 `prepare → commit → ACK(generation)/NACK(reason)` 事务反馈，任何非法输入 fail-closed 保留旧版本。

---

## 5. 分阶段实施计划（Batch 追踪）

状态约定：`📋 待排期` ｜ `🔜 下一批` ｜ `🟡 进行中` ｜ `✅ 已完成`

| Batch | 状态 | 交付内容 | 依赖 | 准出门槛（Release Gate） |
|---|---|---|---|---|
| **K8S-0** | ✅ 已完成 | 输出本架构与实施计划文档（`#1634`），明确快慢双路径 RCU、Gateway API 一等公民与裁撤边界 | 无 | 文档与 `origin/main` 实测代码零矛盾，链接有效 |
| **K8S-1a** | ✅ 已完成 | **数据面去硬上限与双栈底座**：已交付 `EndpointAddr` IPv4/IPv6 双栈、`EndpointTable` Arena 托管动态表、`HotloadUdsServer` + `--hotload-uds` 实时接入 `ApplyEndpointSnapshot`（`RUTE` v1）与 RCU shard barrier 安全回收（`#1637`、`#1646`、`#1658`），并完成 Hard Boundary #1 全部四项静态上限提升：`kMaxUpstreams = 128` / `kMaxHostScopes = 128`（`#1663`）、`kMaxHeaders = 128`（`#1664`）、`RouteTrie` 节点解耦与 `kMaxRoutes = 1024` | K8S-0 | 压测 1000 路由 + 单 Service 256 Pod 双后端（`io_uring` / `epoll`）通过；热路径零堆分配；无 C++ stdlib 链接检查通过 |
| **K8S-1b** | ✅ 已完成 | **快路径 `EndpointTable` RCU 原子表与慢路径 `.so` 热加载闭环**：实现 `RUTE` v1 快照加载与 `RUTH` v1 控制帧、`HotloadCoordinator` + `HotloadEpochRing`、`PrepareProgram`/`Commit`/`Rollback`、`ConfigBatchOutcome::Partial` 回滚收敛与全 shard pin 归零后 `dlclose` 回收（`#1637`、`#1638`、`#1646`、`#1654`、`#1658`） | K8S-1a | 畸形/截断/构型不匹配快照 fail-closed；H2/gRPC/WS 在途引用排空后安全回收；无泄漏 |
| **K8S-1c** | ✅ 已完成 | **快路径 `SniCertTable` 多证书终结与 UDS 轮换**：接入 `SSL_CTX_set_tlsext_servername_callback`，支持精确/通配 SNI 与 `RUTS` v1 原子轮换并通过 `--hotload-uds` 实时下发（`#1636`、`#1650`） | K8S-1a | 并发握手期间热轮换与过期/损坏证书 fail-closed 拒绝测试通过 |
| **K8S-2a** | 🟡 进行中 | **Envoy 生产等价补齐（协议与多 Listener）**：已交付 `header_order: .upstream` 对 204/205/304、chunked 流式 + trailers、1xx 中间响应与 close-delimited 响应的支持，将 `test_envoy_differential` 成对 Envoy v1.39.1 强制断言用例扩展至 27 条并验证 `io_uring` 与 `epoll` 双后端一致（`#1656`）；**待补齐**：单进程多端口 Listener（80+443+TCP/TLS）与 H2/gRPC/超时成对差分 | K8S-1a | Envoy 成对差分测试覆盖 H1/H2/gRPC、超时、取消、重置与双后端一致 |
| **K8S-2b** | 🟡 进行中 | **弹性与可观测性原语**：已交付 `OutlierDetection`/`RetryBudget`、W3C `traceparent`/`tracestate` 与零堆分配 per-shard `OtlpSpanRing` + OTLP/HTTP JSON (`v1/traces`) 序列化独立原语（`#1639`、`#1641`、`#1649`）；**待补齐**：请求转发热路径接入、per-try 超时定时器驱动与异步 OTLP 网络导出 | K8S-1b, K8S-2a | 重试风暴保护、故障注入与慢 OTLP 收集端背压丢弃计数端到端验证通过，不阻塞主请求 |
| **K8S-3a** | 🟡 进行中 | **纯 Go 标准库控制面 `rut-gateway-controller`（Gateway API 核心）**：已交付零外部依赖 K8s API List/Watch（含 ServiceAccount token 轮转与 410 重建）、Gateway API 翻译器、`RUTE` 端点 UDS 推送、`Gateway`/`HTTPRoute` `/status` 乐观锁回写（`#1642`、`#1648`、`#1652`、`#1657`），以及控制器内慢路径 `rut-compile` 编排与 `PrepareProgram`/`Commit`/`Rollback` 路由程序热推送；**待补齐**：kind 集群 Gateway API Conformance 实测与在线慢路径端到端回归 | K8S-1b, K8S-1c, K8S-2a | 零第三方 Go 依赖；在 kind 集群通过 Gateway API Conformance 核心用例且路由/端点变更均支持在线下发 |
| **K8S-3b** | 🟡 进行中 | **`Ingress v1` 兼容翻译层与生产打包**：已交付控制面在线 `Ingress v1` 翻译、`ingressClassName` 归属隔离与 `deploy/k8s/` 基础清单（`#1642`、`#1648`、`#1657`）；**待补齐**：Helm Chart、优雅退出端到端与 Prometheus 监控模板 | K8S-3a | 常见多域名/TLS/前缀/精确路径 `Ingress v1` 端到端测试与优雅退出零丢包通过 |
| **K8S-4a** | 🟡 进行中 | **Service Mesh 身份与 Ambient Waypoint 原语**：已交付 X.509 SPIFFE SAN URI（`GEN_URI`）提取与 L7 AuthZ 匹配器、Peak EWMA + P2C 延迟感知负载均衡独立原语（`#1640`、`#1643`）；**待补齐**：热路径 mTLS/LB 接入、TrustBundle 快路径轮换与 GAMMA | K8S-2b, K8S-3a | mTLS 双向 SPIFFE 鉴权、过期/伪造 SAN 拒绝、证书轮换零中断与尾部延迟压测通过 |
| **K8S-4b** | 🟡 进行中 | **经典 Sidecar 透明代理原语**：已交付双栈 `SO_ORIGINAL_DST` / `IP_TRANSPARENT` 原始目标还原与首包线协议自动探测（TLS / H2 / H1 / Opaque）独立原语（`#1644`）；**待补齐**：监听器热路径接入与 initContainer / CNI 流量劫持端到端验证 | K8S-4a | 在 kind 集群验证无业务改造的 HTTP/gRPC/MySQL 透明劫持、mTLS 升级与连接回收 |

---

## 6. 统一合入门槛（Release Gate）

除各 Batch 专属验收外，每个代码 PR 合并前必须满足：

1. **构建与依赖纯净**：`./dev.sh all` 通过；普通 `rut` 数据面保持无 C++ stdlib 链接、无异常/RTTI、热路径零堆分配、`rut_runtime` 不依赖 LLVM。
2. **双后端一致**：所有网络、超时、取消、探活、热更新与透明代理改动同时通过 `io_uring` 与 `epoll` 测试。
3. **资源生命周期与 Fail-Closed**：覆盖断连、取消、半关闭、快照损坏、证书过期、容量超限等负面用例，确认无 fd/内存泄漏且旧生效配置不被破坏。
4. **文档同步**：语言与运行时能力变更同步更新 [language-card.md](language-card.md)、[kong-mapping.md](kong-mapping.md)（`K133`）与本文档状态表。
