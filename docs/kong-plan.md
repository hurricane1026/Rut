# Rut 支持 Kong 全场景开发计划与进度表（AI-First 收敛版）

基线：`origin/main`（`02b9d1ef4`，含 `#1376`）。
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

## 3. 底座仍需补齐的最小正交原语（相对 `main` `#1376`）

`main` 已具备动态请求头/路径/体/Hash 改写（`ReqSetOwnedHeader`/`ReqAddOwnedHeader`/`ReqSetPath`/`ReqSetBody`/`ReqSetHash`）、多值头与 query 读取（`ReqHeaderAll`/`ReqQueryAll`/`ReqUniqueCookie`）、字符串操作与正则替换提取（`StrSplit`/`StrTransform`/`StrRegexReplace`/`StrRegexCapture`/`StrTrim*`）、有界 `Array`、固定端点的 `net-clients`（TCP/TLS/UDP）、主动健康检查（`epoll`/`io_uring`/`kqueue`）、静态权重/一致性哈希/DNS 刷新、`CacheNotify`、mTLS 客户端证书 SHA-256 指纹及 ES256/RS256 JWT。

剩余需补齐的正交底座原语分为 5 组：

1. **可消费响应的异步出站 `httpCall` + 非阻塞 `fire`**：`YieldHttpGet`/`YieldHttpPost`/`YieldForward` 目前仅在 RIR 定义中，尚未接入 `codegen.cc`；需落地有界 `(status, headers, body)` 出站调用、独立配额的 `fire`、以及解除 `wait` 路由对 `Cache`/`uuid()`/`hash`/`chain after` 的互斥。
2. **Stream-owned `Response` 与流式体处理**：`forward(..., buffered: true)` 返回与 `response()` 统一的可读写响应对象；`chain after` 支持读取/改写状态码与有界响应体（含 `wait`/`for` 路由）；按**实际接收字节**限制请求体（chunked/H2 DATA）；有界 `gzip`/`brotli`；SSE/LLM Token 流式分块钩子与 WS 帧改写。
3. **补齐标量/时间/密码/网络原语**：`IpInCidr` 接入 codegen、handler 局部 `var` 与运行时有界范围循环、墙钟 `time.nowUnix()`、`randomBytes(n)`、`aesGcm`、`jwtSign`、RSA-OAEP、通用运行时动态地址 `tcp()`/`udp()`（突破 [net-clients.md](net-clients.md) 固定端点限制）。
4. **最小精确状态表**：严格不丢失的 `Hash<K, V>`（满即显式报错）、`LRU<K, V>`（TTL + 回源合并）、连接托管 `Gauge`（断连自动单次释放）、`Set<CIDR>`（LPM）、以及可配置的编译器/JSON 容量上限（解除 `8192B` JSON 等原型上限）。
5. **传输、可观测与控制面底座**：HTTP/1 上游 TLS、下游 SNI 多证书 + 完整 mTLS SAN/Issuer 身份映射、通用 `forward(up, backend: idx)` + `upstream.setHealthy`、L4 TCP/UDP Stream 入口、`log.emit` + 预声明 `metric.*`、RCU 热发布与运行时密钥/证书重载 API。

## 4. 里程碑现状总览（对应 TODO.md M0–M9）

| 里程碑 | 对应 Kong 能力域 | 状态 | `main`（`#1376`）已有真实代码证据 | 当前核心缺口 |
|---|---|---|---|---|
| **M0 基线与映射** | 140 项台账 | ✅ 已完成 | [kong-compatibility-baseline.md](kong-compatibility-baseline.md)、[scenario-audit-index.md](scenario-audit-index.md)、[kong-mapping.md](kong-mapping.md)、[auth-coverage.md](auth-coverage.md)；已纠偏 [DESIGN.md §3.10](../DESIGN.md#L5372-L5422) 与 [chains.md](chains.md) | 后续每批同步更新台账状态 |
| **M1 通用原语** | 全场景底座 | 🟡 过半完成 | 已落地：`ReqSetOwnedHeader`/`ReqAddOwnedHeader`/`ReqSetPath`/`ReqSetBody`、`ReqHeaderAll`/`ReqQueryAll`、`Array*`、`StrSplit`/`StrTransform`/`StrRegex*`、`IpParse`、`CacheNotify`、`net-clients`（固定端点）、HIR/MIR 增长池 | `IpInCidr` codegen、`var` 与有界循环、异步 `httpCall`/`fire`、Stream-owned `Response`、精确状态表（`Hash`/`LRU`/`Gauge`/`Set<CIDR>`）、`randomBytes`/`aesGcm`/`jwtSign`/墙钟、解除 JSON/AST 容量上限 |
| **M2 基础入口与流量策略** | 路由/转换/CORS/访问控制 | 🟡 进行中 | 已落地：动态请求头/路径/体改写、统一 CORS、显式重定向/严格响应、`ReqRoutingString`、`uuid()` 透传、WS 分片检查 | `IpInCidr`/CIDR 规则、按实际接收字节限流、缓冲响应改写（Response/Exit Transformer）、Traffic Mirror（`fire`）、Mock/故障注入/OAS 校验 |
| **M3 状态、限流与高可用** | LB/限流/熔断/缓存 | 🟡 进展显著 | 已落地：静态权重（[kong-upstream-weights.md](kong-upstream-weights.md)）、`.consistentHash`（[consistent-hash-design.md](consistent-hash-design.md)）、双后端主动健康检查（[kong-active-health.md](kong-active-health.md)）、被动失败阈值、DNS 启动快照与单地址运行时刷新（`#1376`）、`CacheNotify`、公开 `@cache` | 精确单机与分布式 Redis 限流（并发/响应计量/滑动窗口）、`forward(backend: idx)`、HTTP/1 上游 TLS、安全重试预算、Proxy Cache Advanced（Vary/304/Stale/Purge） |
| **M4 身份与安全** | Auth/ACL/TLS/校验 | 🟡 进展最快 | 已落地：API Key/Basic/Multi-Auth/Anonymous/静态分组、MD5/SHA/HMAC/SignedRequest/Standard Webhooks、HS256–512 & RS256/ES256 JWT + `jwtHasGroup`、下游客端证书 SHA-256 指纹（`ReqTlsClientCertSha256`） | 动态 Consumer/ACL、Forward Auth/OPA/OAuth2 内省、Remote JWKS、JWT 签发/JWE、OIDC/Session/重放持久化、mTLS SAN/Issuer 映射/SNI/ACME、直连 LDAP、SAML/CAS |
| **M5 转换、编排与可观测性** | Transformer/Datakit/O11y | ⚪ 待异步原语 | 已落地：固定格式 `accessLog`、固定基数 `/metrics` | `forward(buffered: true)` 体改写/脱敏、Batch/Callout/Workflow、`log.emit` + 自定义 `metric.*`、OTLP/Zipkin/Syslog 批量导出 |
| **M6 gRPC/GraphQL/WS 治理** | 协议深度治理 | 🟡 部分启动 | 已落地：原生 gRPC 透传（h2c/TLS/mTLS + deadline + 指标/日志）、WS 帧转发/关闭/分片检查 | WS 帧改写与大消息流式限制、Protobuf/gRPC-Gateway/gRPC-Web、GraphQL 成本限流/缓存/DeGraphQL |
| **M7 L4/自定义协议/发现/Serverless** | Stream/消息/发现 | 🟡 起步中 | 已落地：固定端点 TCP/TLS/UDP 客户端（[net-clients.md](net-clients.md)）、单地址 DNS 刷新 | L4 TCP/UDP Stream 入口、任意运行时地址 `tcp`/`udp`、Consul/Nacos/K8s 发现、MQTT/Kafka/Dubbo `.rut` 模块、Serverless 客户端、HTTP/3 专项评估 |
| **M8 AI/RAG/MCP/Agent** | AI Gateway | ⚪ 待 M3–M6 | 无 | SSE Token 流式计量与中断结算、AI Proxy/Multi-Model、Prompt Guard/PII、RAG/Semantic Cache、MCP Proxy & A2A |
| **M9 控制面、门户与商业化** | Admin/Hybrid/Portal | ⚪ 待 M3–M5 | 仅有底层 RCU 配置交换机制 | RCU 动态发布/回滚 Admin API、Vault/密钥热轮换、Hybrid 推送、Workspaces、K8s 控制器、SSR Portal、计费事件 |

## 5. 分阶段开发计划与进度表（收敛 Batch 追踪）

状态约定：`✅ 已完成` ｜ `🟡 已有地基` ｜ `🔜 下一批` ｜ `📋 待排期`

| Batch | 状态 | 交付内容 | 依赖 | 准出门槛 |
|---|---|---|---|---|
| **S0.1** | ✅ 已完成 | 建立 [kong-mapping.md](kong-mapping.md)（K001–K140 台账，衔接 [scenario-audit-index.md](scenario-audit-index.md)）；纠偏 [DESIGN.md §3.10](../DESIGN.md#L5372-L5422)、[chains.md](chains.md) 与 [core-capabilities.md](core-capabilities.md) | 无 | 140 项全部落位；文档与 `main`（`#1376`）真实 codegen/runtime 零矛盾 |
| **S1.1** | ✅ 已在 `main` 落地 | 动态请求头/路径/体改写（`ReqSetOwnedHeader`/`ReqAddOwnedHeader`/`ReqSetPath`/`ReqSetBody`）、多值头与 query 读取（`ReqHeaderAll`/`ReqQueryAll`） | — | 已合入 `main` |
| **S1.2a** | 🟡 PR 已提交（[#1380](https://github.com/hurricane1026/Rut/pull/1380)） | **IPv4 CIDR 匹配**：`ipInCidr(ip, cidr) -> bool` 端到端接入（`parse_ipv4_cidr`、`rut_helper_ip_in_cidr`、`codegen.cc`、语言卡与测试） | S0.1 | `test_rir` / `test_frontend` / `test_jit` + `clang-format` 通过（已验证） |
| **S1.2b** | 🟡 PR 已提交（[#1381](https://github.com/hurricane1026/Rut/pull/1381)） | **墙钟时间**：`time.nowUnix() -> i64?` 端到端接入（`CLOCK_REALTIME`、与单调 `time.nowMicros()` 分离、测试 hook、语言卡与测试） | S0.1 | `test_rir` / `test_frontend` / `test_jit` + `clang-format` 通过（已验证） |
| **S1.2c** | 🟡 PR 已提交（[#1383](https://github.com/hurricane1026/Rut/pull/1383)） | **密码学随机数**：`randomBytes(n) -> str?` 端到端接入（OS CSPRNG、1..4096B 上限、`SliceArena` 拥有、栈缓冲区清零、语言卡与测试） | S0.1 | `test_rir` / `test_frontend` / `test_jit` + `clang-format` 通过（已验证） |
| **S1.2d** | 🔜 下一批 | **剩余同步原语与循环**：handler 局部 `var` + 运行时有界范围循环、可配置的 JSON/AST 容量上限（解除 `8192B` 等原型硬上限） | S0.1 | 无热路径堆分配；verifier 证明循环有界；纯 `.rut` 交付动态长度规则校验 |
| **S2.1** | 🟡 已有 `wait(upstream)` 骨架 | **统一异步 HTTP Callout**：将 `YieldHttpGet`/`YieldHttpPost`/`YieldForward` 接入 codegen，支持 `submit`/`wait`/`wait any` 消费有界 `(status, headers, body)`；解除 `wait` 路由对状态/`uuid()`/`hash`/`chain after` 的互斥 | S1.2 | `epoll` + `io_uring` 双后端覆盖超时、拒绝、reset、客户端断连取消与缓冲生命周期 |
| **S2.2** | 🟡 已有 [net-clients.md](net-clients.md) | **非阻塞旁路 `fire` + 动态地址 `tcp`/`udp`**：`fire` 带独立队列上限/超时/丢弃计数；放开连接托管的运行时地址 `tcp`/`udp` | S2.1 | 慢/黑洞对端不阻塞主请求、无 fd 泄漏；纯 `.rut` 交付 Traffic Mirror 与异步日志发送 |
| **S2.3** | 🟡 已有 `chain after` 头改写 | **统一 Stream-owned `Response` + 实际体限长 + `gzip`**：`forward(..., buffered: true)` 产出可读写 `Response`；按实际接收字节限流（chunked/H2 DATA）；有界 `gzip` 压缩/解压 | S2.1 | 覆盖 H1.0/HEAD/204/304/H2 流控取消；纯 `.rut` 交付 Response/Exit Transformer、OAS 校验、脱敏 |
| **S2.4** | 🟡 已有 RS256/ES256/Webhook | **密码补齐 + 外部鉴权 `.rut` 模块**：`aesGcm`、`jwtSign`、RSA-OAEP；纯 `.rut` 交付 Forward Auth、OPA、OAuth2 内省、Remote JWKS（`timer`+RCU）、JWT Signer、JWE | S2.1, S1.2 | 满足 [auth-coverage.md](auth-coverage.md#L173-L194) Gate 2–3（RFC 测试向量、防伪造、IdP 宕机 fail-closed、双后端取消） |
| **S3.1** | 🟡 已有 `CacheNotify` | **最小精确状态表 + Redis `.rut` 客户端**：严格 `Hash<K, V>`、`LRU<K, V>`（TTL+合并回源）、连接托管 `Gauge`、`Set<CIDR>`；基于 S2.2 `tcp` 写纯 `.rut` Redis 客户端 | S2.2, S1.2 | 容量满显式失败、跨 shard 竞争、断连单次释放、Redis 断连 fail-closed；纯 `.rut` 交付精确/分布式限流、动态 Consumer/ACL、Proxy Cache Advanced、重放防护 |
| **S3.2** | 🟡 已有权重/一致性哈希/主动探活/DNS刷新 | **传输/TLS/上游可编程缺口补齐**：HTTP/1 上游 TLS、下游 SNI 多证书 + mTLS SAN/Issuer 身份映射、通用 `forward(up, backend: idx)` + `upstream.setHealthy`、IPv6 DNS、`route` 可选 `host:` 索引、可配置重试预算 | S2.1, S3.1 | 双后端熔断/重试风暴测试、mTLS 过期/吊销/SAN 授权端到端测试；纯 `.rut` 交付灰度/ACME 轮换 |
| **S3.3** | 📋 待排期 | **企业登录/目录协议 + 可观测性**：纯 `.rut` 交付 OIDC/Session、Gateway OAuth2、Upstream OAuth、SAML/CAS、直连 LDAP；底座补 `log.emit` + 预声明 `metric.*`，纯 `.rut` 交付 OTLP/Zipkin/Datadog/Syslog 异步批量导出 | S3.1, S3.2 | 完整协议 fixture + XXE/重放负面用例；慢收集端不耗尽内存且丢弃计数准确 |
| **S4.1** | 🟡 已有原生 gRPC + WS 分片检查 | **流式分块钩子 + 协议/AI `.rut` 模块**：SSE/大 Body 分块回调 + WS 帧改写；纯 `.rut` 交付 Protobuf/gRPC-Gateway/gRPC-Web、GraphQL 成本限流/缓存/DeGraphQL、AI Proxy/Token 流式结算/Prompt Guard/RAG/MCP Proxy/A2A | S2.3, S3.1 | 真实客户端/服务端互通、流式取消结算、畸形帧模糊测试通过 |
| **S4.2** | 📋 待排期 | **L4 Stream + 消息/发现/Serverless + 纯 Rut 控制面**：TCP/UDP Stream 入口（含 SNI 透传）；纯 `.rut` 交付 MQTT/Kafka/Dubbo/Consul/Nacos/K8s/Serverless；底座暴露 RCU 热发布与运行时密钥/证书重载，纯 `.rut` 实现 Admin API、Hybrid 推送、Vault 同步、K8s 控制器与 SSR Portal（HTTP/3 单列独立评估） | S3.2, S3.3 | 协议互通 + 模糊测试、热更新回滚/断连重连/权限审计测试通过 |

## 6. 统一合入门槛（Release Gate）

每个 Batch 合并前必须全部满足：
1. `./dev.sh all` 通过；普通 `rut` 构建保持无 C++ stdlib 链接、无异常/RTTI、热路径零堆分配、`rut_runtime` 不依赖 LLVM。
2. 涉及网络/取消/超时/探活的改动同时覆盖 `io_uring` 与 `epoll` 的正常、拒绝、失败、超时、客户端取消、关闭与资源回收路径。
3. 覆盖跨功能组合：HEAD、HTTP/1.0、分帧/chunked、HTTP/2、连接复用、鉴权后限流/透传、缓存隔离与热重载。
4. 安全原语附独立 RFC/官方测试向量与负面用例；二进制/XML/协议解析附畸形输入与边界测试。
5. 语言与运行时语义变更同步更新 [language-card.md](language-card.md)、[DESIGN.md](../DESIGN.md)、[TODO.md](../TODO.md)、[kong-mapping.md](kong-mapping.md)、本进度表与可编译运行示例。
