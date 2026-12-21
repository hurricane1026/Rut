# Rut 支持 Kong 全场景开发计划与进度表（AI-First 收敛版）

基线：pinned `main` `0d7649160`（截至 `#1475`，含已合并的 S1.2/S1.3、
S2.1a `#1395`、S2.1b `#1396`、企业认证/会话子集 `#1404`–`#1427`、
统一范围整数/按需 `i64->i128` 宽度选择 `#1394`/`#1401`/`#1466`、
`safecpp` 独立安全库与 UAF/Borrow 门禁 `#1405`–`#1465`/`#1471`、
以及流式 HTTP 响应压缩 `#1467`/`#1468`）。后续状态以该提交及其后续
main 为准，不把已合并 PR 继续列为“已提交”。
关联文档：[TODO.md](../TODO.md)（140 项场景与 M0–M9 总目标）、[scenario-audit-index.md](scenario-audit-index.md)（K001–K140 固定编号）、[kong-mapping.md](kong-mapping.md)（140 项映射台账）、[auth-coverage.md](auth-coverage.md)、[core-capabilities.md](core-capabilities.md)、[design-goals.md](design-goals.md)、[state-types.md](state-types.md)、[language-card.md](language-card.md)、[net-clients.md](net-clients.md)。

## 1. 核心指导原则

1. **Rut 的用户是 AI，不是人**：允许调用写法啰嗦、显式、重复，不为了人类书写手感增加语法糖、快捷方式或第二套等价写法。
2. **同一个能力只保留一种规范形态（One Canonical Way）**：能通过组合已有原语写出的逻辑，不增加新关键字、新语法或新 C++ 专用插件实现。
3. **底座只补最小正交原语，策略全在 `.rut` 模块**：C++23 底座保持无 C++ 标准库、无异常/RTTI、热路径零堆分配、`rut_runtime` 不依赖 LLVM、不引入 Lua/Wasm/外语 Plugin Runner。
4. **以证据和准出门槛推进，不写虚假工期或拍脑袋百分比**：每批只交付一个原语或一组紧密关联场景，必须同时通过代码、双后端（`io_uring` / `epoll`）测试、负面用例与文档同步才计为完成。

## 2. 明确裁撤与冻结清单（不再投入研发的冗余形态）

| 裁撤 / 冻结项 | 唯一规范替代形态（给 AI 使用） | 裁撤原因 |
|---|---|---|
| 专用 HTTP 语法 `post http://... { ... }` | 统一函数式 `wait(httpCall(...))` / `submit` + `wait` | 零新关键字与专用文法，与既有 `wait` 状态机统一 |
| 嵌套 `route { host ... }`、表达式路由 DSL、扩展 `@decorator` | 保持扁平 `route METHOD "/path"`（必要时仅加可选 `host:` 字段）+ handler 内显式 `if` / `guard` / `match` | 消除路由组/装饰器/优先级二义性 |
| `defer` 语法糖 | 连接/请求级资源（TCP 句柄、并发租约 `Gauge`）绑定连接生命周期，由运行时在退出或断连取消时自动回收 | 消除异常/取消栈展开复杂度，同时杜绝 AI 漏写释放 |
| 新增动态集合语法糖 | 复用已有有界 `Array` / `HeaderAll` / `QueryAll` / `json.count`+`at` 与有界循环 | 保持热路径边界可控、零新文法 |
| 继续在 C++ 中新增竞品特定调度器 | 暴露通用 `forward(up, backend: idx)` + `upstream.count` + `upstream.healthy(idx)`，其余策略用 `.rut` 编写 | 避免 C++ 底座维护多套竞品调度算法 |
| 继续给 C++ `@rateLimit` / `@cache` 堆专用逻辑，或内置 Redis/OTLP/Kafka/LDAP C++ 驱动 | 底座只提供精确状态表 + `httpCall` / `fire` / `tcp` / `udp` + 加密/字节原语，协议与策略全部由 `.rut` 模块实现 | 防止 C++ 底座膨胀为竞品插件集合 |

### 已实现能力校正

逐项核对当前源码、语言卡和双后端测试后，以下能力不能再作为“从零实现”的里程碑前置条件；后续批次只追踪明确的边界缺口：

- 出站 HTTPS：`httpCall(policy, request, timeoutMs)` 已由 `src/jit/codegen.cc` 和 `src/runtime/http_call.cc` 实现，并在 `tests/test_http_call.py` 覆盖；S2.1 聚焦固定端点、顺序调用和响应消费限制。
- HTTP/1 上游 TLS：`include/rut/runtime/callbacks_h1_tls.h`、语言卡和 `tests/test_h1_tls_source.py` 已覆盖基本转发；S3.2 只追踪连接复用、动态 TLS 身份等缺口。
- Host 路由：`@host("...") route`、`RouteTable::lookup` 与 `tests/test_routing_properties.cc` 已实现精确/通配/全局回退；K013/S3.2 只追踪可选 `host:` 表面及兼容性。
- WebSocket 重写：`message.forward(text)`、`message.forward(bytes)`、`WsForward` 和 `tests/test_ws_upgrade_admission_e2e.py` 已支持有界消息级替换；S4.1 只追踪主动注帧和大消息增量处理。
- Redis 与鉴权组合：`examples/clients/redis-client.rut`、`examples/middleware/opa.rut`、`examples/middleware/introspection.rut` 及对应双后端测试已提供有界子集；S2.4/S3.1/S3.3 追踪缓存、动态注册和协议完整性，不重复安排初始实现。
- JWT/OAuth/Session：固定配置 HS256 签发、`examples/middleware/oauth_client.rut`、`examples/middleware/jwt_session.rut` 与 durable replay 示例均已存在；K029/K030/K039/K040/K042/K054 只保留刷新、动态声明、缓存、失效和故障边界。
- 查询替换：`forward(..., set_path: target)` 已替换完整 origin-form target（包括 query），由语言卡和 `tests/test_routing_capabilities.py` 覆盖；K067 只追踪结构化 query 编辑和 method mutation。

上述校正不扩大语言表面，也不改变“Swift-exact or absent”约束；每个剩余缺口仍需代码、双后端测试和负面用例证明。

## 3. 底座仍需补齐的最小正交原语（相对 pinned `main`）

`main` 已具备动态请求头/路径/体/Hash 改写（`ReqSetOwnedHeader`/`ReqAddOwnedHeader`/`ReqSetPath`/`ReqSetBody`/`ReqSetHash`）、多值头与 query 读取（`ReqHeaderAll`/`ReqQueryAll`/`ReqUniqueCookie`）、字符串操作与正则替换提取（`StrSplit`/`StrTransform`/`StrRegexReplace`/`StrRegexCapture`/`StrTrim*`）、有界 `Array`、固定配置端点的 `net-clients`（TCP/TLS/UDP，ASCII DNS A/CNAME 解析与可选 `poolIdleMs` TCP 复用）、主动健康检查（`epoll`/`io_uring`/`kqueue`）、静态权重/一致性哈希/DNS 刷新、`CacheNotify`、mTLS 客户端证书 SHA-256 指纹及 ES256/RS256 JWT。

S1.2 已在上述 main 中完成其四个合并子批次：#1380 `ipInCidr`、#1381
`time.nowUnix`、#1383 `randomBytes`、#1387 handler-local `var`/有界范围循环与
可配置 JSON/AST 限制。后续 S1.3 的 #1389 indexed header/query reads、#1391 timer-body
guards/loop control、#1392 FNV builtins 也已合并。它们不等于 M1 或全部 140
项完成，剩余边界仍按下表与 mapping 追踪。

剩余需补齐的正交底座原语分为 5 组：

1. **异步出站能力的剩余缺口**：顺序、固定端点的 `httpCall` 已接入 codegen/runtime，S2.1a（`#1395`）已合并有界循环内的顺序组合与每请求动态 HTTP budget，S2.1b（`#1396`）已合并两臂 `wait any` HTTP callout 竞态；S2.1c 处理两臂 HTTP 竞态中的 `uuid()` 与摘要。普通事件等待仍限制请求 ID 与摘要，另需支持 `Cache`/`chain after` 组合、通用多句柄 `submit`/fanout 和独立配额的非阻塞 `fire`。
2. **Stream-owned `Response` 与流式体处理**：流式 HTTP 响应压缩（`gzip`/`deflate`/`br`/`zstd` 与 `@compress`，`#1467`/`#1468`）、防炸弹有界 `decompress` 原语（S2.3a）、`@requestBodyLimit(max: ..., mode: .receivedBytes)` 按实际接收字节限流（H1 chunked / H2 DATA，S2.3b）、`forward(upstream, buffered: true[, timeoutMs: ...])` 有界缓冲上游响应及动态 `return response(statusLocal, body: ...)`（S2.3b）已落地；仍需 `chain after` 读取/改写响应体、SSE/LLM Token 流式分块钩子与 WS 帧改写。
3. **补齐标量/时间/密码/网络原语**：S1.2 已完成 `IpInCidr`、handler 局部 `var`/有界范围循环、墙钟 `time.nowUnix()` 与 `randomBytes(n)`；checked 范围整数（`Int<Lo...Hi>`）与按需 `i64->i128` 宽度选择（`#1394`/`#1401`/`#1466`）、有界 RS256 签发/重签（`#1427`）、动态地址 `tcp()`/`udp()`（S2.2）、`aesGcmEncrypt`/`aesGcmDecrypt`（S2.4a）与 `rsaOaepEncrypt`/`rsaOaepDecrypt`/`jweEncrypt`/`jweDecrypt`（S2.4b）均已落地。
4. **最小精确状态表**：严格不丢失的 `Hash<K, V>`（满即显式报错）、`LRU<K, V>`（TTL + 回源合并）、连接托管 `Gauge`（断连自动单次释放）、`Set<CIDR>`（LPM）。#1387 的可配置 JSON/AST 限制已合并；剩余的 callout header/body、wire、envelope 与 inbound snapshot/value-frame 边界是各协议的独立容量约束，不作为一个未实现的全局配置项追踪。
5. **传输、可观测与控制面底座**：在已有 HTTP/1 上游 TLS 基础上，S3.2 已落地 mTLS Subject/Issuer/SAN 与 SNI 身份提取（`req.tlsServerName` / `req.tlsClientSubject` / `req.tlsClientIssuer` / `req.tlsClientSan`）、下游 SNI 多证书（`--tls-sni-cert HOST=CERT:KEY`，精确与单级通配符）与可编程 `forward(up, backend: idx)`；S3.3a 已落地自定义指标 `metric.inc`/`set`/`observe`（Prometheus `/metrics` 聚合导出）与结构化 `log.emit`；仍需 L4 TCP/UDP Stream 入口、RCU 热发布与运行时密钥/证书重载 API。

## 4. 里程碑现状总览（对应 TODO.md M0–M9）

| 里程碑 | 对应 Kong 能力域 | 状态 | pinned `main` 已有真实代码证据 | 当前核心缺口 |
|---|---|---|---|---|
| **M0 基线与映射** | 140 项台账 | ✅ 已完成 | [kong-compatibility-baseline.md](kong-compatibility-baseline.md)、[scenario-audit-index.md](scenario-audit-index.md)、[kong-mapping.md](kong-mapping.md)、[auth-coverage.md](auth-coverage.md)；已纠偏 [DESIGN.md §3.10](../DESIGN.md#310-openrestykongapisix-feature-coverage) 与 [chains.md](chains.md) | 后续每批同步更新台账状态 |
| **M1 通用原语** | 全场景底座 | 🟡 接近完成 | 已落地：S1.2/S1.3、S2.1/S2.2、S2.3a/b（`decompress`/`receivedBytes`/`forward(buffered: true)`）、S2.4a/b（`aesGcm`/`rsaOaep`/`jwe`）、checked 范围整数与按需 `i64->i128` 宽度选择（`#1394`/`#1401`/`#1466`）、`safecpp` 独立安全库与 Borrow/UAF 门禁（`#1450`/`#1461`/`#1471`），以及既有请求/字符串/Array/net-client 原语 | 精确状态表（`Hash`/`LRU`/`Gauge`/`Set<CIDR>`）、`chain after` 响应体改写；不把 M1 标为整体完成 |
| **M2 基础入口与流量策略** | 路由/转换/CORS/访问控制 | 🟡 进行中 | 已落地：动态请求头/路径/体改写、统一 CORS、已合并 `ipInCidr`、显式重定向/严格响应、`ReqRoutingString`、`uuid()` 透传、WS 分片检查、流式 HTTP 响应压缩（`gzip`/`deflate`/`br`/`zstd`，`#1467`/`#1468`） | `Set<CIDR>` 高基数规则、按实际接收字节限流、缓冲响应改写（Response/Exit Transformer）、Traffic Mirror（`fire`）、Mock/故障注入/OAS 校验 |
| **M3 状态、限流与高可用** | LB/限流/熔断/缓存 | 🟡 进展显著 | 已落地：静态权重、一致性哈希、双后端主动健康检查、DNS 刷新、`CacheNotify`、公开 `@cache`，以及 bounded Redis client/replay profiles | 精确单机与分布式 Redis 限流、gateway-cache integration（并发/响应计量/滑动窗口）、`forward(backend: idx)`、安全重试预算、Proxy Cache Advanced（Vary/304/Stale/Purge） |
| **M4 身份与安全** | Auth/ACL/TLS/校验 | 🟡 进展最快 | 已落地：API Key/Basic/Multi-Auth/Anonymous/静态分组、Forward Auth/OPA/OAuth/JWT HS256 与 RS256 签发/重签（`#1427`）、Remote-JWKS policy/store refresh、浏览器密码登录/会话续期/登出与 JWT 撤销复制（`#1404`/`#1408`/`#1419`/`#1421`）、OIDC 浏览器登录/Consumer 重载/签名密钥轮换（`#1411`）、固定目录 LDAPS（`#1416`）、Casbin/Wolf 适配器（`#1417`）、固定 mTLS CAS ticket 校验（`#1420`）、下游客户端证书 SHA-256 指纹 | 动态 Consumer/ACL 精确表、动态 OIDC discovery、LDAP 目录搜索、SAML、JWE、mTLS SAN/Issuer 映射/SNI/ACME、通用运行时密钥/配置热重载 API |
| **M5 转换、编排与可观测性** | Transformer/Datakit/O11y | ⚪ 待异步原语 | 已落地：固定端点 `httpCall` 的 status/headers/body 绑定、固定格式 `accessLog`、固定基数 `/metrics` | 通用异步 response handles/fanout、`forward(buffered: true)` 体改写/脱敏、Batch/Workflow、`log.emit` + 自定义 `metric.*`、OTLP/Zipkin/Syslog 批量导出 |
| **M6 gRPC/GraphQL/WS 治理** | 协议深度治理 | 🟡 部分启动 | 已落地：原生 gRPC 透传（h2c/TLS/mTLS + deadline + 指标/日志）、WS 帧转发/关闭/分片检查与消息级 text/bytes forwarding | 主动 WS 帧注入、大消息增量校验、Protobuf/gRPC-Gateway/gRPC-Web、GraphQL 成本限流/缓存/DeGraphQL |
| **M7 L4/自定义协议/发现/Serverless** | Stream/消息/发现 | 🟡 起步中 | 已落地：固定端点 TCP/TLS/UDP 客户端（[net-clients.md](net-clients.md)）、单地址 DNS 刷新 | L4 TCP/UDP Stream 入口、任意运行时地址 `tcp`/`udp`、Consul/Nacos/K8s 发现、MQTT/Kafka/Dubbo `.rut` 模块、Serverless 客户端、HTTP/3 专项评估 |
| **M8 AI/RAG/MCP/Agent** | AI Gateway | ⚪ 待 M3–M6 | 无 | SSE Token 流式计量与中断结算、AI Proxy/Multi-Model、Prompt Guard/PII、RAG/Semantic Cache、MCP Proxy & A2A |
| **M9 控制面、门户与商业化** | Admin/Hybrid/Portal | ⚪ 待 M3–M5 | 仅有底层 RCU 配置交换机制 | RCU 动态发布/回滚 Admin API、Vault/密钥热轮换、Hybrid 推送、Workspaces、K8s 控制器、SSR Portal、计费事件 |

## 5. 分阶段开发计划与进度表（收敛 Batch 追踪）

状态约定：`✅ 已完成` ｜ `🟡 已有地基` ｜ `🔜 下一批` ｜ `📋 待排期`

| Batch | 状态 | 交付内容 | 依赖 | 准出门槛 |
|---|---|---|---|---|
| **S0.1** | ✅ 已完成 | 建立 [kong-mapping.md](kong-mapping.md)（K001–K140 台账，衔接 [scenario-audit-index.md](scenario-audit-index.md)）；纠偏 [DESIGN.md §3.10](../DESIGN.md#310-openrestykongapisix-feature-coverage)、[chains.md](chains.md) 与 [core-capabilities.md](core-capabilities.md) | 无 | 140 项全部落位；文档与 pinned `main` 真实 codegen/runtime 零矛盾 |
| **S1.1** | ✅ 已在 `main` 落地 | 动态请求头/路径/体改写（`ReqSetOwnedHeader`/`ReqAddOwnedHeader`/`ReqSetPath`/`ReqSetBody`）、多值头与 query 读取（`ReqHeaderAll`/`ReqQueryAll`） | — | 已合入 `main` |
| **S1.2a** | ✅ 已合并（[#1380](https://github.com/hurricane1026/Rut/pull/1380)） | **IPv4 CIDR 匹配**：`ipInCidr(ip, cidr) -> bool` 端到端接入 | S0.1 | 合并前 `test_rir` / `test_frontend` / `test_jit` + `clang-format` 通过 |
| **S1.2b** | ✅ 已合并（[#1381](https://github.com/hurricane1026/Rut/pull/1381)） | **墙钟时间**：`time.nowUnix() -> i64?`，与单调时钟分离 | S0.1 | 合并前 focused compiler/JIT tests 与格式检查通过 |
| **S1.2c** | ✅ 已合并（[#1383](https://github.com/hurricane1026/Rut/pull/1383)） | **密码学随机数**：`randomBytes(n) -> str?`，有界 OS CSPRNG 与拥有语义 | S0.1 | 合并前 focused compiler/JIT tests 与格式检查通过 |
| **S1.2d** | ✅ 已合并（[#1387](https://github.com/hurricane1026/Rut/pull/1387)） | handler-local `var`、验证器证明的有界范围循环、可配置 JSON/AST 容量 | S0.1 | 合并前 compiler/JIT/runtime 回归与策略检查通过 |
| **S1.3** | ✅ 已合并（[#1389](https://github.com/hurricane1026/Rut/pull/1389)、[#1391](https://github.com/hurricane1026/Rut/pull/1391)、[#1392](https://github.com/hurricane1026/Rut/pull/1392)） | indexed header/query reads、timer-body guards/loop control、纯 `fnv32`/`fnv64` builtins | S1.2d | 各 PR 的 focused frontend/JIT/RIR/runtime 测试与策略检查通过；不扩大为通用动态集合或并行异步 |
| **S2.1a** | ✅ 已合并（[#1395](https://github.com/hurricane1026/Rut/pull/1395)） | **顺序 HTTP Callout 的有界循环组合**：每次迭代可使用不同有界请求输入，保留不可变 `frame->request` 快照，完成 response 消费与强组合证明；实现不扩大为 fanout/并行 handles/新语法 | S1.3 | 每请求动态 HTTP budget 为 16 次语义调用（含立即 invalid/capacity/transport；pending repoll 不计费），独立于既有静态 combined HTTP/net≤16 与 loop 上限；第 17 次返回 bounded-capacity JSON（仅 allocation failure 为 nil）。`epoll`/`io_uring` success/timeout/refusal/reset/cancel、响应生命周期和双后端测试已由 #1395 覆盖 |
| **S2.1b** | ✅ 已合并（[#1396](https://github.com/hurricane1026/Rut/pull/1396)） | **两臂 HTTP Callout 竞态（`wait any`）**：支持有界两臂出站 HTTP callout 在 `wait any` 中竞速与取消清理 | S2.1a | 双后端竞态、取消、超时与资源回收测试通过 |
| **S2.1c** | 🟡 待合并 | **两臂 HTTP 竞态中的请求 ID 与摘要**。在挂起前生成 `uuid()`、摘要或 HMAC，恢复时复用请求帧中的原值。见 [http-race-id.rut](../examples/http-race-id.rut) | S2.1b | 双后端 TLS 验证两副本收到相同内容，HTTP 与定时器获胜路径均可复用原值。受检算术不触发重复求值，普通事件等待仍拒绝这些操作 |
| **S2.1** | ✅ 已完成 | **通用异步 HTTP Callout**：支持多句柄 `submit httpCall(...)` + `wait(h1, ...)` 并行 fanout（1–4 句柄，共享 16 次动态预算、独立超时与取消回收） | S2.1b | 语法、verifier、双后端（`epoll`/`io_uring`）并行/超时/取消/组合与负面测试通过 |
| **S2.2** | ✅ 已完成 | **非阻塞旁路 `fire` + 动态地址 `tcp`/`udp`**：独立 `HttpFireWorker`（32 槽、独立超时与丢弃计数）支持 `fire httpCall(...)` 语句与 `bool` 绑定；`tcp`/`udp` 支持运行时动态 `str` endpoint policy（运行时严格校验，`netError() == -4` fail-closed） | S2.1 | 慢/黑洞对端不阻塞主请求、队列满显式丢弃、无 fd 泄漏；双后端（`epoll`/`io_uring`）Traffic Mirror 与动态 TCP/UDP 测试通过 |
| **S2.3** | ✅ 核心完成（流式压缩 `#1467`/`#1468` + `decompress` S2.3a + `receivedBytes` 限流 & `forward(buffered: true)` S2.3b） | **缓冲响应转换 + 实际体限长 + 解压**：流式响应压缩（`gzip`/`deflate`/`br`/`zstd` + `@compress`）、防炸弹有界 `decompress(encoding, data[, maxBytes]) -> Bytes?`、`@requestBodyLimit(max: ..., mode: .receivedBytes)`（H1 chunked 与 H2 DATA 按实际接收字节限流，保留默认 `mode: .contentLength` 的 411 契约）、`forward(upstream, buffered: true[, timeoutMs: ...])`（返回 `{status, headers, body}` JSON，失败 fail-closed 为 `nil`）与动态 `return response(statusLocal, body: ...)` 已落地 | S2.1 | 双后端（`epoll`/`io_uring`）H1 chunked/H2 DATA 限流、缓冲响应改写/脱敏/Exit Transformer 与超时/宕机 fail-closed 测试通过 |
| **S2.4** | 🟡 密码原语已完成（RS256/`aesGcm`/`rsaOaep`/`jwe`），剩余动态 OIDC discovery / 任意 claims | **密码补齐 + 外部鉴权 `.rut` 模块**：RS256 签发/重签、OIDC 浏览器登录/Consumer 重载/密钥轮换、浏览器会话与撤销复制、LDAPS、Casbin/Wolf、CAS ticket、AES-128/256-GCM AEAD（S2.4a）及 RSA-OAEP-256 / JWE Compact `A256GCM`（S2.4b）均已落地；剩余动态 OIDC discovery 与任意 claims `jwtEncode` | S2.1, S1.2 | 满足 [auth-coverage.md](auth-coverage.md#implementation-order-and-gates) Gate 2–3（RFC 测试向量、防伪造/算法混淆防护、IdP 宕机 fail-closed、双后端取消） |
| **S3.1** | 🟡 已有 bounded Redis/replay profiles 与 `CacheNotify` | **精确状态表 + Redis-backed middleware/gateway cache integration**：在已有 Redis client、session、durable replay 子集上补严格 `Hash<K, V>`、`LRU<K, V>`、`Gauge`、`Set<CIDR>` | S2.2, S1.2 | 容量满显式失败、跨 shard 竞争、断连单次释放、Redis 断连 fail-closed；补精确限流、动态 Consumer/ACL、Proxy Cache Advanced、重放一致性保证 |
| **S3.2** | 🟡 已落地 `forward(up, backend: idx)`、mTLS 身份提取与下游 SNI 多证书 | **传输/TLS/上游可编程缺口补齐**：在已有 HTTP/1 上游 TLS、Host 路由、权重/一致性哈希、主动探活与 DNS 刷新上，已落地可编程 `forward(up, backend: idx)`（越界/不可用 fail-closed 503）、握手期零堆分配提取 `req.tlsServerName`/`tlsClientSubject`/`tlsClientIssuer`/`tlsClientSan` 及下游 SNI 多证书（`--tls-sni-cert HOST=CERT:KEY`，精确+单级通配符+默认回退，继承 ALPN/mTLS）；剩余 IPv6 DNS 与重试预算 | S2.1, S3.1 | 双后端（`epoll`/`io_uring`）动态 backend 索引路由、mTLS 身份提取与 SNI 多证书端到端测试通过 |
| **S3.3** | 🟡 已落地可观测性底座 `metric.*` 与 `log.emit`（S3.3a） | **企业登录/目录协议 + 可观测性**：已落地每 shard 零堆分配自定义指标 `metric.inc`/`metric.set`/`metric.observe`（自动聚合至 `/metrics` Prometheus `rut_custom_*`）与结构化 JSON `log.emit(level, msg[, fields])`（含 emitted/dropped 计数）；剩余 OIDC discovery/refresh、SAML/CAS、直连 LDAP 与异步批量导出 | S3.1, S3.2 | 双后端（`epoll`/`io_uring`）自定义 counter/gauge/histogram 与结构化日志测试通过；剩余协议 fixture + XXE/重放负面用例待补 |
| **S4.1** | 🟡 已有原生 gRPC + WS 分片检查/消息级转发 | **流式分块钩子 + 协议/AI `.rut` 模块**：SSE/大 Body 分块回调 + WS 主动注帧与大消息增量校验；纯 `.rut` 交付 Protobuf/gRPC-Gateway/gRPC-Web、GraphQL 成本限流/缓存/DeGraphQL、AI Proxy/Token 流式结算/Prompt Guard/RAG/MCP Proxy/A2A | S2.3, S3.1 | 真实客户端/服务端互通、流式取消结算、畸形帧模糊测试通过 |
| **S4.2** | 📋 待排期 | **L4 Stream + 消息/发现/Serverless + 纯 Rut 控制面**：TCP/UDP Stream 入口（含 SNI 透传）；纯 `.rut` 交付 MQTT/Kafka/Dubbo/Consul/Nacos/K8s/Serverless；底座暴露 RCU 热发布与运行时密钥/证书重载，纯 `.rut` 实现 Admin API、Hybrid 推送、Vault 同步、K8s 控制器与 SSR Portal（HTTP/3 单列独立评估） | S3.2, S3.3 | 协议互通 + 模糊测试、热更新回滚/断连重连/权限审计测试通过 |

## 6. 统一合入门槛（Release Gate）

每个 Batch 合并前必须全部满足：
1. `./dev.sh all` 通过；普通 `rut` 构建保持无 C++ stdlib 链接、无异常/RTTI、热路径零堆分配、`rut_runtime` 不依赖 LLVM。
2. 涉及网络/取消/超时/探活的改动同时覆盖 `io_uring` 与 `epoll` 的正常、拒绝、失败、超时、客户端取消、关闭与资源回收路径。
3. 覆盖跨功能组合：HEAD、HTTP/1.0、分帧/chunked、HTTP/2、连接复用、鉴权后限流/透传、缓存隔离与热重载。
4. 安全原语附独立 RFC/官方测试向量与负面用例；二进制/XML/协议解析附畸形输入与边界测试。
5. 语言与运行时语义变更同步更新 [language-card.md](language-card.md)、[DESIGN.md](../DESIGN.md)、[TODO.md](../TODO.md)、[kong-mapping.md](kong-mapping.md)、本进度表与可编译运行示例。
