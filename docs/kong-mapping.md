# Kong / APISIX 140 项场景映射台账（S0.1 基线）

基线：pinned `main` `0d7649160`（截至 `#1475`）。
固定编号继承自 [scenario-audit-index.md](scenario-audit-index.md)（`K001`–`K140`），对应收敛计划见 [kong-plan.md](kong-plan.md) 与 [TODO.md](../TODO.md)。

## 图例

- **状态**：
  - `已支持`：当前编译器 + JIT/运行时 + 测试已端到端验证。
  - `部分支持`：已有核心能力或子集，但存在边界限制或缺少组合能力（如仅静态配置、仅 H1、仅透传等）。
  - `缺失`：当前无对应实现（含仅在枚举/设计中存在但未接入 codegen/运行时的项）。
  - `待评估`：协议底座可行性与依赖边界尚待专项评估（如 HTTP/3、受限进程桥接）。
  - `不纳入`：明确不建设（如外语 Plugin Runner / Wasm 二进制兼容，统一以 `.rut` 模块替代）。
- **底座原语组**（见 [kong-plan.md §3](kong-plan.md#3-底座仍需补齐的最小正交原语相对-pinned-main)）：
  `P1` 异步 `httpCall`/`fire` ｜ `P2` Stream-owned `Response`+流式钩子 ｜ `P3` 标量/循环/时间/密码/动态 `tcp`/`udp` ｜ `P4` 精确状态表+解除容量上限 ｜ `P5` 传输/TLS/O11y/控制面底座。

> 台账状态必须区分“已有受限实现”和“缺失”。当前基线已具备固定端点、顺序 `httpCall`、HTTP/1 上游 TLS、Host-scoped route、消息级 WebSocket payload rewrite、Redis/JWT/OAuth/session/replay 的多个 `.rut` profiles，以及 `forward(..., set_path:)` 的完整 target replacement。对应条目只安排其剩余边界（响应消费、动态地址/注册、缓存/刷新、结构化 query 编辑、主动注帧等），不得把这些能力重新列为初始实现。

---

基线 pinned `main`：`0d7649160`（截至 `#1475`）。S1.2a–d、S1.3、S2.1a/b、
有界企业认证/会话子集（`#1404`/`#1408`/`#1411`/`#1416`/`#1417`/`#1420`/`#1427`）
及流式 HTTP 响应压缩（`#1467`/`#1468`）已合并；本表只记录当前 main 已验证的边界，
不把合并状态误写成 140 项整体完成。

## 1. 流量入口与协议（K001–K012）

| 编号 | TODO 条目 | 当前状态 | 已有代码 / 文档证据 | 缺口与所需原语 | 目标 Batch |
|---|---|---|---|---|---|
| K001 | REST API 统一入口、HTTP/HTTPS 反向代理 | 部分支持 | H1/H2 下游、固定端点 H1 HTTPS 转发；默认关闭的单 shard 空闲槽单次 TLS 复用，见 [测试](../tests/test_h1_tls_source.py) | 缺通用 HTTPS TLS 池、动态身份与可选 `host:` 索引（`P5`） | S3.2 |
| K002 | HTTP/2、gRPC 服务入口 | 已支持 | [examples/grpc.rut](../examples/grpc.rut)、`callbacks_grpc.h`（h2c/TLS/mTLS 上游 + deadline + 指标） | 非透传的请求/响应体改写需 `P2` | S2.3 |
| K003 | 浏览器 gRPC-Web | 部分支持 | [专用 TLS H2 binary unary 桥接](usage.md#binary-grpc-web-unary-bridge)，固定 h2c 上游 | 缺 text、H1、跨域、流式及多消息 | S4.1 |
| K004 | HTTP/JSON 到 gRPC 转码 | 部分支持 | TLS H2 固定 schema unary JSON ↔ h2c gRPC [usage.md](usage.md#fixed-schema-json-to-grpc-unary-bridge) | 缺 HTTP/1、通用 descriptor/ProtoJSON、流式及上游 TLS | S4.1 |
| K005 | WebSocket 长连接代理 | 已支持 | `websocket(up)` 透传与 [websocket-terminate.md](websocket-terminate.md) | 高阶帧改写见 K006 | — |
| K006 | WebSocket 逐消息大小限制与内容校验 | 部分支持 | 分片重组及解码后文本增量 UTF-8 校验；`message.forward(text)`、`message.forward(bytes)` 消息级替换 | 缺主动帧注入与流式业务回调（`P2`） | S4.1 |
| K007 | SSE、流式接口 | 部分支持 | 明文 HTTP/1 的 `forward` 透传分块响应，并可选上游读取空闲超时；下游阻塞时暂停计时 | 缺 SSE 事件解析、改写、主动心跳和脚本级取消钩子；该空闲超时不覆盖 TLS、HTTP/2 或 close-delimited 响应（`P2`） | S4.1 |
| K008 | TCP/UDP 四层代理 | 部分支持 | Linux 单 shard 固定 IPv4 [TCP](usage.md#fixed-endpoint-tcp-proxy-linux) 和 [UDP](usage.md#fixed-endpoint-udp-proxy-linux) 入口；出站已有固定端点 [net-clients.md](net-clients.md) | 缺动态目标及通用 L4 负载均衡（`P5`） | S4.2 |
| K009 | TLS 终止、SNI 分流及 TLS 透传 | 部分支持 | 下游单 `TlsServerContext`（[tls.h](../include/rut/runtime/tls.h)）；固定目标及 [可见 SNI 精确分流](usage.md#visible-sni-routing-for-tls-passthrough-linux)（基于 #1599） | 缺 SNI 多证书（`P5`）、动态目标和 ECH 内层路由 | S3.2 / S4.2 |
| K010 | HTTP/3/QUIC | 待评估 | 固定单源 UDP 可透传 QUIC，详见 [部署与验证](quic-relay.md) | 不支持原生 HTTP/3 终止或上游客户端，需独立评估协议底座与无 stdlib/静态加密约束（`P5`） | S4.2 |
| K011 | MQTT 按 client_id 分流 | 部分支持 | Linux 明文 MQTT 3.1.1 受限 CONNECT、两个固定 ID 路由 [usage.md](usage.md#mqtt-client-id-routing-linux) | 缺通用 MQTT 路由和 `.rut` 字节解析模块 | S4.2 |
| K012 | HTTP 到 Dubbo | 部分支持 | 纯 Rut 固定 Dubbo2 Echo profile；32 次经 Rut 到 Apache Dubbo Go 3.3.2 的端到端请求通过，见 [使用说明](usage.md#fixed-dubbo-echo-example) | 缺通用调用、动态目标及服务发现 | S4.2 |

## 2. 路由、服务发现与高可用（K013–K026）

| 编号 | TODO 条目 | 当前状态 | 已有代码 / 文档证据 | 缺口与所需原语 | 目标 Batch |
|---|---|---|---|---|---|
| K013 | Host 多域名、路径、请求方法路由 | 部分支持 | `@host("...") route`、ART 分段前缀、`:param`、方法匹配、`RouteTable::lookup` 精确/通配/全局回退 | 缺可选 `host:` 字段迁移与完整兼容优先序 | S3.2 |
| K014 | 请求头、查询条件与表达式路由 | 部分支持 | [离线生成器](header-query-routing.md)支持最多 512 个唯一 header/query 精确组合，生成普通 `.rut` 并分发至最多 4 个静态目标 | 缺通用表达式、通配、优先级覆盖和热更新 API；选择器不构成身份授权（`P3`/`P4`） | S1.3 / S3.1 |
| K015 | API 多版本共存 | 部分支持 | 静态路径前缀路由全局最多 128 条，另可配置 16 个独立定时器；例如 16 版本 × 8 资源 | 其他配置上限独立，缺动态版本管理和任意规模路由（`P4`） | S1.2 |
| K016 | URL 前缀剥离、Host/URI 重写 | 部分支持 | `set_path` 替换完整 target（含 query），`req.set("Host", ...)` 改写 Host，参见 `examples/catalog-rewrite.rut`；固定 POST 到 PUT 使用 `set_method: "PUT"` | 缺动态 `req.setMethod` | S1.2 |
| K017 | 多实例与加权负载均衡 | 部分支持 | `.roundRobin`/`.leastRequests`、静态权重与禁用目标（[kong-upstream-weights.md](kong-upstream-weights.md)） | 缺可编程 `forward(backend: idx)`（`P5`）+ 解除后端数量上限（`P4`） | S1.2 / S3.2 |
| K018 | 根据客户端或请求属性进行哈希、保持后端选择 | 部分支持 | 显式 `.consistentHash` 与加权 rendezvous（[consistent-hash-design.md](consistent-hash-design.md)） | 完整 Kong Ketama 等价性与自定义动态路由需 `P5` | S3.2 |
| K019 | 主动健康检查、被动失败检测、故障摘除与恢复 | 部分支持 | `epoll`/`io_uring`/`kqueue` 均支持主动探测（[kong-active-health.md](kong-active-health.md)）与被动阈值 | 缺 HTTPS 探活完整策略、控制面与 `.rut` 熔断写（`P5`） | S3.2 |
| K020 | 上游连接/读写超时与重试 | 部分支持 | 分阶段超时（connect/header/body_idle/write）与 connect deadline 重试（`#1373`） | 缺通用请求级重试条件/退避/预算（`P5`） | S3.2 |
| K021 | DNS 服务发现 | 部分支持 | 配置端点支持 ASCII DNS A/CNAME 解析、TTL 边界与可选 TCP `poolIdleMs` 复用；上游仍有启动快照/受限刷新 | 缺 SRV 权重、多记录与 IPv6 DNS、通用发现注册中心 | S3.2 |
| K022 | 注册中心发现（Consul/Nacos/Eureka/K8s） | 部分支持 | 固定候选 Consul 健康查询，见 [Consul discovery](consul-discovery.md) | 动态端点、其他注册中心和后台更新未提供 | S4.2 |
| K023 | 蓝绿、金丝雀发布 | 部分支持 | 可在 handler 内按头/哈希/比例分支到不同 `forward` | 缺通用 `forward(backend: idx)`（`P5`）与动态配置发布 | S3.2 |
| K024 | 按用户或请求条件灰度 | 部分支持 | 可基于头/方法/`ReqSetHash` 分支转发 | 完整流量标签与动态策略依赖 `P1`/`P5` | S3.2 |
| K025 | 镜像与影子流量 | 部分支持 | 固定只读双调用，见 [traffic mirror](traffic-mirror.md) | 非阻塞镜像、独立配额和丢弃计数未提供 | S2.2 |
| K026 | 健康熔断与 API 熔断 | 部分支持 | 主动/被动健康摘除（`PassiveHealthPolicy`） | 缺 `P4`（精确计数）+ `P5`（`upstream.setHealthy`）+ `.rut` | S3.1 / S3.2 |

## 3. 身份认证与授权（K027–K042，详见 [auth-coverage.md](auth-coverage.md)）

| 编号 | TODO 条目 | 当前状态 | 已有代码 / 文档证据 | 缺口与所需原语 | 目标 Batch |
|---|---|---|---|---|---|
| K027 | API Key、Basic、JWT、HMAC | 部分支持 | Bearer/Basic/HeaderKey、GitHub & Standard Webhooks、`SignedRequestValid`、HS256–512、RS256 & ES256 JWT、Remote-JWKS policy/store refresh | 动态注册表（`P4`）、发现/轮换缓存与故障 fencing（`P1`） | S2.4 / S3.1 |
| K028 | LDAP 企业目录 | 部分支持 | 固定目录有界 LDAPS simple Bind 示例（[#1416](https://github.com/hurricane1026/Rut/pull/1416)） | 缺目录搜索、动态 `tcp`（`P3`）与完整 ASN.1/BER 目录协议模块 | S3.3 |
| K029 | OIDC 单点登录、OAuth2 Token 内省 | 部分支持 | [examples/middleware/opa.rut](../examples/middleware/opa.rut)、[examples/middleware/introspection.rut](../examples/middleware/introspection.rut)、OIDC 浏览器登录/Consumer 重载/签名密钥轮换（[#1411](https://github.com/hurricane1026/Rut/pull/1411)） | 缺动态 OIDC discovery、通用动态注册与完整多 IdP 缓存边界 | S2.4 / S3.3 |
| K030 | 网关 OAuth2 认证端点 | 部分支持 | 单 shard 固定 client_credentials 示例 [usage.md](usage.md#limited-oauth-client-credentials-example)； `randomBytes(n)` 已合并（[#1383](https://github.com/hurricane1026/Rut/pull/1383)），但没有 OAuth2 端点本身 | 缺 `P4`（精确状态）+ `.rut` OAuth2 端点模块 | S3.3 |
| K031 | SAML 单点登录 | 部分支持 | 外部 SP 的固定 mTLS 身份接入 [saml-sp-auth.md](saml-sp-auth.md)；真实 SSO 尚未实测 | 缺原生 ACS、SLO、动态元数据、签名校验及集群重放验证 | S3.3 |
| K032 | CAS、Keycloak、Casdoor | 部分支持 | 固定 mTLS 调用方的 CAS service ticket 校验（[#1420](https://github.com/hurricane1026/Rut/pull/1420)）与 OIDC 浏览器登录子集（[#1411](https://github.com/hurricane1026/Rut/pull/1411)） | 缺完整 CAS/Keycloak/Casdoor 发现与全量适配器 | S3.3 |
| K033 | 多种认证共存与匿名回退策略 | 部分支持 | `auth.multiAuth`、`auth.apiKeyOrAnonymous`、`auth.headerKeyAndBasic`。[可选 Consumer 认证](../examples/optional-consumer-registry-auth.rut)支持 Bearer、Basic、API Key，只有 `Authorization` 和 `X-API-Key` 都缺失才允许匿名 204，空值、混合、重复或认证失败返回 401。[双后端 HTTP/1 与 HTTP/2 测试](../tests/test_optional_consumer_registry.py)覆盖静态与在线增停 Consumer | 仅以上两个请求头参与此策略，注册表上限为 32 个 Consumer、64 份凭证，缺跨实例统一发布 | S3.1 |
| K034 | Consumer、分组及 API 访问范围 | 部分支持 | [Consumer 代理示例](../examples/consumer-registry-proxy.rut)按 GET 与 POST 分别要求读写组。凭证继承 Consumer 分组或限定为子集。代理移除凭证和客户端声明的分组，仅向源站传递一个经验证的 `X-Consumer-ID` | 单个注册表最多 32 个 Consumer、64 份凭证。路由与所需分组的映射仍为静态配置 | S3.1 |
| K035 | OPA 策略授权 | 部分支持 | [examples/middleware/opa.rut](../examples/middleware/opa.rut) 以固定 `httpCall` 组合 OPA 授权 | 缺可消费响应的完整异步编排与生产策略缓存边界 | S2.4 |
| K036 | Casbin/Wolf RBAC | 部分支持 | 独立的 Casbin domain 与 Wolf 访问检查适配器（[#1417](https://github.com/hurricane1026/Rut/pull/1417)） | 缺本地精确策略表缓存与动态策略下发（`P4`） | S2.4 / S3.1 |
| K037 | 外部认证委托（Forward Auth） | 部分支持 | `forwardAuthHeader` codegen profile、`test_forward_auth.py` 双后端覆盖 | 缺通用响应消费、动态策略和失败/取消组合 | S2.4 |
| K038 | JWE 解密 | 部分支持 | 同步 HTTP 路由提供固定 `dir` / `A256GCM` 解密，使用启动期私有密钥文件，详见 [JWE 契约](jwe-dir.md) | 通用 JOSE、RSA-OAEP、多接收方和动态选钥仍缺失 | S2.4 |
| K039 | JWT 验签与重新签发 | 部分支持 | HS/RS256/ES256 验签、固定-profile HS256 签发及有界 scope 的 RS256 签发/重签（[#1427](https://github.com/hurricane1026/Rut/pull/1427)） | 缺任意动态 claims、ES256 签发和通用 HSM/Vault 密钥生命周期 | S2.4 |
| K040 | 获取访问上游所需 OAuth Token | 部分支持 | `examples/middleware/oauth_client.rut`、`examples/upstream-oauth.rut` 支持 client-credentials/token exchange 与 Bearer 头 | 缺 token cache/refresh、动态地址与完整故障降级 | S3.3 |
| K041 | 客户端证书认证（mTLS） | 部分支持 | `ReqTlsClientCertSha256` 已接入 codegen | 缺完整 SAN/Issuer 映射与客户端 CA 授权编排（`P5`） | S3.2 |
| K042 | 身份会话管理、凭证轮转及跨网关身份复用 | 部分支持 | 浏览器密码登录/会话续期/登出（[#1404](https://github.com/hurricane1026/Rut/pull/1404)）、JWT 撤销复制与跨设备登出（[#1408](https://github.com/hurricane1026/Rut/pull/1408)）、签名密钥轮换（[#1411](https://github.com/hurricane1026/Rut/pull/1411)）、可写 Redis 权威与只读副本 fail-closed（[#1419](https://github.com/hurricane1026/Rut/pull/1419)/[#1421](https://github.com/hurricane1026/Rut/pull/1421)） | 缺运行时通用密钥/配置热重载 API 与高并发本地精确缓存协同（`P4`/`P5`） | S3.1 / S4.2 |

## 4. 安全与输入校验（K043–K056）

K047 的 HTTP/1 chunked 请求可通过 CLI 选项显式启用有界完整缓冲与实际数据字节限额，默认仍返回 411。适用范围和限制见[语言卡](language-card.md)。

| 编号 | TODO 条目 | 当前状态 | 已有代码 / 文档证据 | 缺口与所需原语 | 目标 Batch |
|---|---|---|---|---|---|
| K043 | CORS、IP 白/黑名单 | 部分支持 | 统一 CORS 模块、`ipInCidr(ip, cidr)`、分片内 `Set<CIDR>` IPv4 前缀匹配与 `Set<IP>` 精确匹配（[Set 端到端测试](../tests/test_set_state.py)） | IPv6 与跨 shard 或跨实例的统一规则发布仍未覆盖 | S3.1 |
| K044 | URI、User-Agent、Referer 规则拦截 | 部分支持 | [固定 HTTPS 策略源的动态规则示例](dynamic-request-rules.md)，逐次获取并完整验证有界规则后转发 | 固定三种字节匹配与单一路由；缺通用规则语言、策略缓存和动态配置管理 | S1.2 |
| K045 | Consumer 访问限制与 ACL | 部分支持 | [分组白名单与在线变更测试](../tests/test_consumer_registry_proxy.py)验证 HTTP/1 与 HTTP/2 撤销写权限、禁用 Consumer、拒绝越权凭证快照并保留旧权限，401 与 403 均不访问源站 | 同 K034，仅按固定路由做正向授权。支持进程内热更新，缺跨节点统一发布 | S3.1 |
| K046 | CSRF | 部分支持 | 已提供无状态浏览器 Origin / Fetch Metadata 防护：[examples/middleware/browser_origin.rut](../examples/middleware/browser_origin.rut) 与 [examples/middleware/browser_fetch_metadata.rut](../examples/middleware/browser_fetch_metadata.rut)（在副作用前拒绝缺失、重复、opaque（`null`）、跨域或非 `same-origin` 浏览器请求头），由 [examples/browser-fetch-metadata-auth.rut](../examples/browser-fetch-metadata-auth.rut) 组合，并由 [tests/test_browser_fetch_metadata_auth.py](../tests/test_browser_fetch_metadata_auth.py) 在 [tests/CMakeLists.txt](../tests/CMakeLists.txt) 为 Linux `epoll`/`io_uring` 双后端（`opt0`/`opt2`）注册；另 `randomBytes(n)` 已合并（[#1383](https://github.com/hurricane1026/Rut/pull/1383)），`hmac` 与 `constantTimeEqual` 已支持 | 已有无状态 Origin / Fetch Metadata profile，无需依赖 `P4` 或重复实现中间件；剩余缺口仅为基于令牌的 CSRF profile（synchronizer token 流程需 `P4` 精确状态与 `.rut` 模块，signed/double-submit token 流程需 `.rut` cookie-token 辅助模块）；非浏览器客户端可伪造请求头，需配合认证授权 | S3.1 |
| K047 | 请求体大小限制 | 部分支持 | `@requestBodyLimit` 拒绝超额 Content-Length，并对 H2 实际 DATA 超额早拒绝 | H1 chunked 仍返回 411，H2 未声明长度的开放流仍返回 411；更广泛流式接收支持待实现（`P2`） | S2.3 |
| K048 | 请求字段与结构校验 | 部分支持 | `JsonOp`、`StrRegexMatch`、有界循环与可配置 JSON parser byte/node/depth limits | 缺完整 `.rut` schema/结构校验模块及 XML 边界（`P3`） | S2.3 |
| K049 | OpenAPI 请求校验 | 部分支持 | [离线 OpenAPI 3.0.3 有界子集生成器](openapi-subset.md)生成自包含请求校验路由 | 仅固定静态 POST 路径和闭合 JSON 子集；完整 OpenAPI、参数、安全和通用响应校验待实现 | S2.3 |
| K050 | OpenAPI 响应校验 | 部分支持 | [离线生成的有界请求和响应校验](openapi-response.md)通过固定 HTTPS `httpCall` 验证单一路径的 JSON 200 响应 | 仅固定端点与闭合 JSON 子集；缺通用透明代理响应、其他状态及流式校验 | S2.3 |
| K051 | JSON/XML 结构、深度与大小防护 | 部分支持 | JSON 解析有可配置的字节/节点/深度边界与失败语义 | XML 有界解析（`P3`）及各协议独立 envelope/body 边界 | S3.3 |
| K052 | 注入攻击与 Bot 防护 | 部分支持 | Vectorscan 正则、`StrRegexMatch`、`StrTransform` 与已合并有界循环 | 缺规则集/策略模块与生产容量审计（`P3`） | S3.1 |
| K053 | WAF/WAAP/API 安全集成 | 部分支持 | 固定 HTTPS 策略服务的有界订单正文决策示例 [waf-auth.md](waf-auth.md) | 缺内置 WAF 规则、厂商原生协议及通用路由和头部检查 | S2.3 |
| K054 | Webhook 签名规范验证 | 部分支持 | GitHub Webhook、`StandardWebhookValid`、`SignedRequestValid`、`webhook-durable-replay-auth.rut` 持久 claim profiles | 缺自动 failover、stale-replica fencing 等强一致保证 | S3.1 |
| K055 | TLS 证书、自动签发/轮换、OCSP、握手与证书元数据 | 部分支持 | 已有下游客户端证书指纹与上游主动探活 SNI/TLS | 缺下游 SNI 多证书、OCSP、ACME 与热重载（`P5`） | S3.2 / S4.2 |
| K056 | 敏感数据脱敏（请求/响应/日志/AI） | 部分支持 | `ReqSetBody`/`ReqSetOwnedHeader`、`StrRegexReplace` | 缺响应体改写（`P2`）与日志脱敏（`P5`） | S2.3 / S3.3 |

K048 的[有界 JSON 请求校验示例](request-schema.md)组合复用字段校验函数，完整检查固定订单结构后原样转发。它不是通用 JSON Schema 或 XML 校验器。

## 5. 限流、配额与服务保护（K057–K066）

| 编号 | TODO 条目 | 当前状态 | 已有代码 / 文档证据 | 缺口与所需原语 | 目标 Batch |
|---|---|---|---|---|---|
| K057 | 按 API、Consumer、IP 等维度限流 | 部分支持 | `@rateLimit`（最多 4 条）、[IP 限流](../examples/ratelimit.rut)、[认证后按 Consumer ID 限流](../examples/ratelimit-consumer.rut)。同一 Consumer 的多个密钥在单分片内共享每分钟两次额度，[双后端测试](../tests/test_ratelimit_consumer.py)覆盖静态注册表、在线换钥、拒绝不扣额和满表保护 | 额度未跨分片共享。旧 ID 不自动回收，表满后新 ID 返回 503 | S3.1 |
| K058 | 周期调用配额与多个限制窗口 | 部分支持 | 固定窗口与 GCRA（lossy `Cache` / 8192 槽内置表）、[等待前写入与恢复后查询](../examples/wait-cache.rut)。[单分片精确固定窗口](../examples/ratelimit-exact.rut)按客户端 IPv4 每分钟放行两次，[双窗口示例](../examples/ratelimit-exact-dual.rut)同时限制每小时三次，按单调时钟对齐，两项额度一次写回。超额 429，表满时新 IP 返回 503。[双后端测试](../tests/test_ratelimit_exact.py)覆盖窗口切换和满表隔离 | 跨窗只重置计数，不回收槽位，适用于有界键集合。缺跨分片共享额度与按日历周期对齐的配额 | S3.1 |
| K059 | 跨实例共享计数 | 部分支持 | `examples/clients/redis-client.rut` 已提供 bounded Redis `redisIncr`/`redisDecr`，含 signed-i64 结果与 Redis overflow/error 传播；配置的 shared Redis endpoint 可跨 gateway instance 使用 | 缺 middleware/gateway integration、明确的故障降级与 retry/fencing 保证；动态 `tcp` 不是该 Redis client 的前置条件 | S3.1 |
| K060 | 滑动窗口与高级分布式限流 | 部分支持 | [精确滑动窗口](../examples/ratelimit-sliding.rut)在每个分片记录每个客户端 IPv4 最近两次放行的微秒时间戳，任意连续 60 秒最多放行两次。[双后端测试](../tests/test_ratelimit_sliding.py)覆盖窗口边界、同微秒请求、时钟回退和满表拒绝 | 仅支持固定两次额度，过期不回收 IP 槽位，表满后新 IP 返回 503。缺跨分片和分布式共享额度 | S3.1 |
| K061 | 平滑突发与漏桶 | 部分支持 | GCRA 已内置及有 `.rut` 示例。[单槽延迟漏桶](../examples/ratelimit-leaky.rut)在每个分片为服务保留一个等待槽，放行前等待 250 ms，忙时返回 429。[双后端测试](../tests/test_ratelimit_leaky.py)覆盖断连恢复、到期复用和过期等待者保护 | 不支持多请求 FIFO 或跨分片排队。取消后若槽未释放，需等采样时钟推进到两秒租约到期，后续请求才能复用 | S3.1 |
| K062 | 并发限制（`limit-conn`） | 部分支持 | `UpstreamTarget::max_inflight`，以及按 slot 计数、请求结束或断连自动释放的分片内 `Gauge`（[Gauge 与 CIDR 访问控制组合测试](../tests/test_gauge_state.py)） | 跨 shard 或跨实例共享同一并发额度仍未覆盖 | S3.1 |
| K063 | 服务整体保护额度 | 部分支持 | 全局 `@rateLimit` 与 `max_inflight` | 缺 `P4` 精确全局额度与自定义降级 | S3.1 |
| K064 | 根据响应计量值扣减额度 | 部分支持 | [固定 HTTPS 只读报告示例](redis-report-meter.md)校验源站计量头后以 Redis 原子扣减服务余额 | 仅固定非敏感报告与服务余额，不支持通用 `forward` 响应计量、金融或个人账户及故障转移保证 | S3.1 |
| K065 | GraphQL 查询成本限额 | 部分支持 | [固定操作共享成本限额示例](graphql-cost-limit.md) | 两个固定操作和 Redis 共享固定窗，通用 GraphQL 成本分析待实现 | S4.1 |
| K066 | AI Token 限额 | 部分支持 | 固定共享输出上限，见 [AI token quota](ai-token-quota.md) | 流式计量、实际用量结算和多租户配额未提供 | S4.1 |

## 6. 转换、适配与接口编排（K067–K078）

| 编号 | TODO 条目 | 当前状态 | 已有代码 / 文档证据 | 缺口与所需原语 | 目标 Batch |
|---|---|---|---|---|---|
| K067 | 请求头、查询参数增删改；Host、URI、方法重写 | 部分支持 | `ReqSetOwnedHeader`/`ReqAddOwnedHeader`/`ReqRemoveHeader`/`ReqSetPath`/`ReqSetBody`；[有界原始 query 编辑示例](query-edit.md)组合 `.rut` helper 和 `set_path` | 仅支持示例中的有界字节规则；缺通用 query 编辑 API 与 `req.setMethod` | S1.2 |
| K068 | 响应头、状态码、响应体修改 | 部分支持 | `chain after` 与直连 `response()` 支持头改写。S2.1f 支持[等待后按选中分支改写响应头](../examples/wait-chain-after.rut)，S2.1g 支持[循环内提前返回及循环结束后改写响应头](../examples/loop-chain-after.rut)（待合并） | 缺 `forward(buffered: true)`、改状态码与改响应体（`P2`） | S2.3 |
| K069 | JSON/XML 等结构转换 | 部分支持 | JSON 读写与可配置边界已支持 | 缺 `P2`（响应体读写）+ XML（`P3`） | S2.3 |
| K070 | 复杂 JSON 处理（jq 类） | 部分支持 | `JsonOp` 基础操作与已合并有界循环 | 缺 `P2`（响应体绑定）+ `.rut` 变换函数与 schema 语义 | S2.3 |
| K071 | 自定义网关错误、维护页、固定响应 | 部分支持 | `response(status, body:)` 与严格本地响应策略 | 缺拦截上游 4xx/5xx 并替换为自定义体（`P2`） | S2.3 |
| K072 | URL 重定向与 HTTP 跳转 HTTPS | 部分支持 | H1 cleartext `return redirect({...})` serialization 支持 `authority: .requestHost`、`port: .actualListener`、`query: .preserveRaw`，并有 inline/forward sibling 覆盖 | 缺任意表达式目标、HTTPS upgrade policy 与 H2 redirect coverage（`P2`） | S2.3 |
| K073 | REST/GraphQL 适配 | 部分支持 | [固定 Product 操作双向适配示例](catalog-adapter.md)使用固定 HTTPS callout 和严格有界 JSON | 仅单操作和固定端点；缺通用 GraphQL 解析、动态查询和 schema 映射 | S4.1 |
| K074 | 批量 HTTP 请求及响应汇总 | 部分支持 | 有界多句柄 `submit httpCall(...)` + `wait(h1, ...)` 并行 fanout（1–4 句柄，共享 16 次预算、独立超时与取消回收）已接入 | 缺 Batch/Workflow 模块与更广泛编排 | S2.1 |
| K075 | 外部 API Callout、结果参与后续处理 | 部分支持 | 固定端点 `httpCall`、S2.1a 有界循环组合（[#1395](https://github.com/hurricane1026/Rut/pull/1395)）、S2.1b 两臂 `wait any` 竞态（[#1396](https://github.com/hurricane1026/Rut/pull/1396)）及有界 fanout 已合并。S2.1c 保留请求 ID、摘要与 HMAC，S2.1f 和 S2.1g 在竞态或循环选中响应路径后执行一次响应头操作（待合并） | 缺独立配额 `fire` 组合与更广泛 response 编排 | S2.1 |
| K076 | 条件工作流 | 部分支持 | handler 内 `if`/`match`/`guard`、局部 `var`/有界范围循环及已合并顺序 callout 组合 | 并行/回调工作流、通用 handles 与更广泛 response 编排不支持 | S2.1 / S2.3 |
| K077 | API Mock | 部分支持 | 可直接 `return response(200, body: ...)` | 结合 `P3`/`P4`（动态 JSON 生成） | S1.2 |
| K078 | 故障、延迟注入 | 部分支持 | 已有 `wait(ms)` 与 `return status` | 解除 `wait` 路由限制（`P1`）+ 百分比随机（`P3`） | S1.2 / S2.1 |

K059/K063 的[固定服务共享入场配额示例](redis-service-quota.md)使用单个 Redis 主节点和固定命名空间。两个路由共享原子计数与固定窗口，通用共享配额和故障转移保证仍待实现。

## 7. 缓存与传输优化（K079–K085）

K079 的新鲜缓存条目支持单个 `If-None-Match` 弱比较并可返回本地 304；尚不支持源站重验证。详见[语言卡的 HTTP 响应缓存说明](language-card.md#public-http-response-cache-implemented)。

| 编号 | TODO 条目 | 当前状态 | 已有代码 / 文档证据 | 缺口与所需原语 | 目标 Batch |
|---|---|---|---|---|---|
| K079 | HTTP 响应缓存 | 部分支持 | `@cache(ttl:)`（默认 64 条/shard，`--http-cache-entries-per-shard` 可设 4–1024 的 2 次幂；路由共享每 shard 缓存；≤16KB、仅匿名 GET；支持有限 Vary） | 缺完整 Vary、304 重验证、Stale、Purge 和私有隔离（`P4`） | S3.1 |
| K080 | Redis 等高级缓存 | 部分支持 | [examples/clients/redis-client.rut](../examples/clients/redis-client.rut) 已提供固定端点 Redis GET/SET、命令与会话 profiles | 缺 gateway-cache integration、LRU/Vary/TTL/Purge 等精确缓存语义；不以动态 TCP 作为已有 client 的前置条件 | S3.1 |
| K081 | GraphQL 查询缓存 | 部分支持 | 固定匿名商品可用性查询，见 [GraphQL cache](graphql-cache.md) | 通用 GraphQL、个性化缓存及失效协议未提供 | S4.1 |
| K082 | LLM 结果/语义缓存 | 部分支持 | 固定公共提示词精确结果缓存，见 [AI result cache](ai-result-cache.md) | 语义匹配、私有提示词及通用结果缓存未提供 | S4.1 |
| K083 | Gzip/Brotli 压缩 | 部分支持 | 流式 HTTP 响应压缩（`gzip`、`deflate`、`br`、`zstd`，基于 safecpp 加固的 zlib-ng/brotli/zstd，[#1467](https://github.com/hurricane1026/Rut/pull/1467)）与 `@compress` 编码枚举（[#1468](https://github.com/hurricane1026/Rut/pull/1468)）已合并 | 缺请求/响应解压与可编程体压缩原语（`P2`） | S2.3 |
| K084 | 请求/响应缓冲、背压与流式传输 | 部分支持 | 透明 `forward` 与 `response_buffering: .bounded` | 缺通用的 `buffered: true` 与流式分块背压钩子（`P2`） | S2.3 / S4.1 |
| K085 | 上游连接复用与 Keep-Alive | 已支持 | `UpstreamPool`（H1）与 H2 多路复用会话 | H1 上游 TLS 连接池（`P5`） | S3.2 |

K080 的[固定公开状态 Redis 示例](redis-availability-cache.md)仅缓存单一 `open`/`closed` 状态，缺失时访问固定 TLS 源并以 `NX EX 2` 写入，不适用于授权。通用 `@cache` Redis 后端仍待实现。

## 8. 可观测性与排障（K086–K095）

| 编号 | TODO 条目 | 当前状态 | 已有代码 / 文档证据 | 缺口与所需原语 | 目标 Batch |
|---|---|---|---|---|---|
| K086 | 请求量、延迟、错误率（Prometheus/Datadog/StatsD） | 部分支持 | 内置 `/metrics`（固定基数指标） | 缺预声明自定义 `metric.*`（`P5`）与 Datadog/StatsD 导出（`.rut`） | S3.3 |
| K087 | 分布式追踪（OTLP/Zipkin/SkyWalking） | 部分支持 | 固定 W3C v00 上下文与 Zipkin v2 导出，见 [Zipkin trace](zipkin-trace.md) | 通用采样、异步批量及其他追踪协议未提供 | S3.3 |
| K088 | 请求 ID 与上下游日志关联 | 部分支持 | `uuid()` + `req.set`/`req.add` 已可用。S2.1c/d 允许[两臂 HTTP 竞态](../examples/http-race-id.rut)与[普通事件等待](../examples/wait-request-id.rut)复用同一请求 ID（待合并） | 缺结构化日志关联（`P5`） | S3.3 |
| K089 | 文件、HTTP、TCP、UDP、Syslog 日志 | 部分支持 | 固定格式文件 `accessLog`；固定端点 [net-clients.md](net-clients.md) | `P5`（`log.emit`）+ `P1`（`fire`）+ `.rut` 格式化 | S2.2 / S3.3 |
| K090 | Kafka 日志 | 部分支持 | 固定去敏成功事件经 Kafka REST 发送，见 [Kafka audit](kafka-audit.md) | 通用访问日志、后台投递及持久队列未提供 | S4.2 |
| K091 | RocketMQ/ClickHouse/ES/Loki/Splunk/Loggly 等 | 部分支持 | 固定 Splunk HEC 同步事件示例，见 [Splunk audit](splunk-audit.md) | 异步投递、持久化确认与其他后端未提供 | S3.3 / S4.2 |
| K092 | 云日志（SLS/CLS/GCP Logging） | 部分支持 | 固定 Google Cloud Logging 同步写入，见 [Cloud Logging](cloud-logging.md) | 其他服务、自动令牌刷新及异步投递未提供 | S3.3 |
| K093 | 错误日志集中收集与轮转 | 部分支持 | 启动期日志与进程信号 | 缺运行时日志导出与轮转策略（`P5`） | S3.3 |
| K094 | 节点状态、运行时诊断与健康接口 | 部分支持 | `/metrics` 端点 | 缺可编程健康/诊断接口（`P5`） | S4.2 |
| K095 | 企业 APM（AppDynamics 等） | 部分支持 | 固定 Dynatrace metrics v2 上报，见 [Dynatrace metrics](dynatrace-metrics.md) | 通用 APM、其他供应商和异步导出未提供 | S3.3 |

## 9. 消息与 Serverless（K096–K102）

| 编号 | TODO 条目 | 当前状态 | 已有代码 / 文档证据 | 缺口与所需原语 | 目标 Batch |
|---|---|---|---|---|---|
| K096 | HTTP 触发 AWS Lambda、Azure Functions、OpenWhisk | 部分支持 | 固定 Azure Functions HTTP 触发器，见 [Azure Function](azure-function.md) | 其他平台和通用函数路由未提供 | S4.2 |
| K097 | OpenFunction | 部分支持 | 固定 HTTPS GET 函数调用，见 [OpenFunction](openfunction.md) | 动态函数路由和通用请求适配未提供 | S4.2 |
| K098 | 前置/后置自定义函数（Pre/Post Function） | 部分支持 | Rut 本身即编译为原生代码的网关语言；支持 `chain before/after`（头） | 补齐 `P1`–`P2` 后即原生完全覆盖 | S2.3 |
| K099 | 请求写入 Kafka | 部分支持 | 固定主题单记录 Kafka REST 生产，见 [Kafka REST produce](kafka-rest-produce.md) | 通用生产、事务和动态主题未提供 | S4.2 |
| K100 | HTTP 消费 Kafka | 部分支持 | 固定消费者有界整批轮询，见 [Kafka REST poll](kafka-rest-poll.md) | 通用消费者管理、提交及自动恢复未提供 | S4.2 |
| K101 | Confluent/Solace 生产、消费与日志 | 部分支持 | 固定 Solace 单向持久消息发布，见 [Solace publish](solace-publish.md) | 消费、通用主题和其他协议未提供 | S4.2 |
| K102 | Kafka 协议代理与 SASL 等参数 | 部分支持 | 单 broker 固定 TCP 透明代理，参见 [配置与验证](kafka-proxy.md) | 缺多 broker 路由、地址重写和 SASL 终止 | S4.2 |

## 10. AI、LLM、MCP 与 Agent（K103–K120）

| 编号 | TODO 条目 | 当前状态 | 已有代码 / 文档证据 | 缺口与所需原语 | 目标 Batch |
|---|---|---|---|---|---|
| K103 | 统一模型供应商入口（AI Proxy） | 部分支持 | 固定双服务商非流式代理，见 [AI proxy](ai-proxy.md) | 流式、通用供应商协议和密钥管理未提供 | S4.1 |
| K104 | 多模型负载均衡、重试、回退、健康检查 | 部分支持 | 固定双模型健康检查和加权选择，见 [AI model pool](ai-model-pool.md) | 通用模型池、重试和故障后回退未提供 | S4.1 |
| K105 | Token 计量与限流 | 部分支持 | 固定非流式输出预留及用量结算，见 [AI token metering](ai-token-meter.md) | 流式计量、可信供应商用量和多租户配额未提供 | S4.1 |
| K106 | 系统提示词注入、参数化模板、规则允许/拒绝 | 部分支持 | [固定翻译模板和词法规则示例](prompt-translation.md)用独立 system/user 消息和有界 JSON 体改写 | 仅固定模板和词法过滤；缺语义检测、通用策略与输出防护 | S4.1 |
| K107 | 语义话题限制、输出防护 | 部分支持 | 固定外部分类器与双向话题检查，见 [AI topic guard](ai-topic-guard.md) | 通用话题策略、内置分类模型及流式处理未提供 | S4.1 |
| K108 | 云内容安全与提示注入检测（AWS/Azure/GCP/Lakera） | 部分支持 | Azure Shield Prompt 固定单文档检查，见 [AI shield](ai-shield.md) | 其他供应商、通用策略和检测准确性保证未提供 | S4.1 |
| K109 | AI 个人敏感信息脱敏（PII） | 部分支持 | 固定非流式输入输出启发式替换，见 [AI redaction](ai-redaction.md) | 通用 PII 识别、流式处理和可配置策略未提供 | S4.1 |
| K110 | 提示词压缩 | 部分支持 | 固定外部压缩服务与有界非流式代理，见 [AI compression](ai-compression.md) | 内置压缩模型、通用策略和语义保真验证未提供 | S4.1 |
| K111 | 检索增强与上下文注入（RAG） | 部分支持 | 固定公开语料和外部检索服务，见 [AI RAG](ai-rag.md) | 通用语料、访问控制、索引管理与语义正确性验证未提供 | S4.1 |
| K112 | LLM 缓存（语义缓存） | 部分支持 | 固定公共标签和受信相似度服务，见 [AI semantic cache](ai-semantic-cache.md) | 通用嵌入、私有数据和供应商实现未提供 | S4.1 |
| K113 | LLM 改写请求 | 部分支持 | 固定翻译请求及独立业务 HTTPS 调用，见 [AI rewrite](ai-rewrite.md) | 通用改写、原请求修改及流式协议未提供 | S4.1 |
| K114 | LLM 改写响应 | 部分支持 | 固定公共文章摘要，见 [AI response rewrite](ai-response-rewrite.md) | 通用响应改写、流式协议和私有文章授权未提供 | S4.1 |
| K115 | 模型评估模型输出（LLM as Judge） | 部分支持 | 固定评审模型与同步发布门槛，见 [AI judge](ai-judge.md) | 通用评分策略、评审准确性保证和异步评估未提供 | S4.1 |
| K116 | API 转 MCP Tools | 部分支持 | 固定无会话产品工具，见 [MCP product](mcp-product.md) | 通用工具映射、会话和流式功能未提供 | S4.1 |
| K117 | MCP 代理、工具聚合与可观测性 | 部分支持 | 两个固定无会话工具上游，见 [MCP aggregation](mcp-aggregate.md) | 通用聚合、会话、流式代理和工具级指标未提供 | S4.1 |
| K118 | MCP OAuth2 | 部分支持 | 固定资源元数据与每次 token introspection，见 [MCP protected resource](mcp-protected.md) | 授权服务器、动态注册和通用资源策略未提供 | S4.1 |
| K119 | SSE 到 stdio MCP 桥接 | 部分支持 | 外置固定 stdio 适配器、单会话及本地 SDK 互通 [mcp-stdio-bridge.md](mcp-stdio-bridge.md) | 缺通用服务、多会话、OAuth、现代传输及生产隔离 | S4.2 |
| K120 | A2A Agent 流量治理 | 部分支持 | 固定单技能同步文本代理，见 [A2A agent](a2a-agent.md) | 通用 Agent 发现、任务、流式与动态策略未提供 | S4.1 |

## 11. API 平台、商业化与组织治理（K121–K128）

| 编号 | TODO 条目 | 当前状态 | 已有代码 / 文档证据 | 缺口与所需原语 | 目标 Batch |
|---|---|---|---|---|---|
| K121 | 调用者、凭证与分组管理 | 部分支持 | 静态编译期 Consumer/Group 辅助函数 | 动态注册表（`P4`）+ 控制面 CRUD（`P5`） | S3.1 / S4.2 |
| K122 | API 文档发布、开发者门户 | 部分支持 | 固定公开门户与 OpenAPI 快照，见 [developer portal](developer-portal.md) | 通用 OpenAPI 导入、账号和动态门户未提供 | S4.2 |
| K123 | 开发者应用注册、API 申请与审批 | 部分支持 | [固定申请审批示例](application-approval.md) | 固定身份与资源，Redis 原子状态转换，完整控制面及通用应用管理仍缺失 | S4.2 |
| K124 | 按客户订阅权益放行 | 部分支持 | 固定 HTTPS 权益查询及 Consumer 绑定与时效门控，见 [订阅门控](consumer-subscription.md) | 通用订阅管理与任意路由策略未提供 | S4.2 |
| K125 | API 调用量和 AI Token 用量计费 | 部分支持 | [固定用量计数示例](usage-metering.md) | 固定消费者、产品和账期的原子幂等计数，计费结算和 AI Token 用量仍缺失 | S4.2 |
| K126 | 管理员 RBAC、审计与多团队权限 | 部分支持 | [本地快照管理代理](local-admin.md) | 本地 UID 与团队授权、持久意图审计，远程管理及通用团队控制面仍缺失 | S4.2 |
| K127 | 配置隔离与多租户（Workspaces） | 部分支持 | [本地工作区隔离](workspaces.md) | 可信清单隔离存储、授权和审计，单进程 RCU 与系统级多租户隔离仍缺失 | S4.2 |
| K128 | 多集群、多环境与 API 目录 | 部分支持 | [本地多环境目录](local-catalog.md) | 受权目录和独立观测状态，远程发现与同步仍缺失 | S4.2 |

## 12. 部署、自动化与扩展（K129–K140）

| 编号 | TODO 条目 | 当前状态 | 已有代码 / 文档证据 | 缺口与所需原语 | 目标 Batch |
|---|---|---|---|---|---|
| K129 | 管理 API 动态更新路由、上游与插件 | 部分支持 | Linux/JIT 启动时预载两份受限纯路由配置，信号选择并以分片回执确认。见[批次与双版本选择](shard-config-batches.md#preloaded-two-version-selection) | 管理 API、在线编译及上游/插件更新仍缺失。需要鉴权、版本事务与回滚 API（`P5`） | S4.2 |
| K130 | 声明式配置与版本管理（DB-less/decK） | 部分支持 | [本地配置快照](config-snapshots.md) | 单文件可信快照、差异摘要与下次启动回滚，动态控制面及 decK 仍缺失 | S4.2 |
| K131 | 控制面/数据面分离（Hybrid） | 部分支持 | `rut` 支持预编译产物与热加载基础 | 控制面下发配置/产物到数据面推送协议（`P5`） | S4.2 |
| K132 | 容器与 Kubernetes 部署 | 部分支持 | 单二进制低内存，无运行时外置依赖 | 补齐标准容器镜像与健康/优雅退出规范 | S4.2 |
| K133 | Kubernetes Ingress、Gateway API | 部分支持 | [离线 Ingress 转换](ingress-translation.md) | 受限单文件转换，Kubernetes watch、Gateway API 和实时发布仍缺失 | S4.2 |
| K134 | GitOps/CI/CD | 部分支持 | [离线 GitOps 计划](gitops.md) | 可信单文件计划与下次启动部署，远程传送、签名和实时发布仍缺失 | S4.2 |
| K135 | 多云、混合云与托管数据面 | 部分支持 | [本地多站点发版](site-release.md) | 逐站点离线计划和下次启动选择，远程分发及托管数据面仍缺失 | S4.2 |
| K136 | 密钥外置、配置加密与证书轮换（Vault） | 部分支持 | `--tls-identity-file` 在启动时加载限权单文件服务端证书与私钥，原子替换后通过 SIGHUP 轮换新会话身份 | `P1`（Vault `.rut` 客户端）、配置加密及客户端信任热更新 | S4.2 |
| K137 | 自定义 Lua 插件 | 不纳入 | — | 由 Rut 模块与单一编译链直接替代（无需 Lua） | — |
| K138 | 外部语言插件（Plugin Runner） | 不纳入 | — | 由 Rut 模块直接替代（不建设多语言 Runner） | — |
| K139 | Wasm 扩展 | 不纳入 | — | 由 Rut 模块直接替代（不承诺 Wasm 二进制兼容） | — |
| K140 | 插件阶段、执行顺序与前后置扩展 | 部分支持 | `chain before` 与 `chain after`（仅响应头） | 补齐 `chain after` 完整 `Response`（`P2`）即完成统一模型 | S2.3 |
