# 从 NGINX 安全公告选取 Rut 网关回归测试

[NGINX 官方安全公告](https://nginx.org/en/security_advisories.html)中，同一类风险会在不同模块和年份出现。对 Rut 最有用的问题是，异步操作结束前谁持有数据，解析结果什么时候能交给下一层，以及复用连接时哪些状态仍然有效。

下表把历史风险对应到 Rut 已有的行为断言。CVE 编号仅指 NGINX，测试范围以 [必跑用例清单](../scripts/check_gateway_regressions.py) 为准。

| 历史风险 | Rut 要保持的行为 | 对应测试组 |
| --- | --- | --- |
| 异步文件 I/O 的 UAF（CVE-2026-97205） | 定时器目标与取消操作分别持有状态。先完成任一方都要保留另一方的所有权，旧代回调不能清除新状态。 | [state_invariant](../tests/test_network.cc) |
| 丢弃请求体时的 UAF（CVE-2026-137663） | 放弃读取后，迟到的明文或密文应当被丢弃，不能进入后续请求。 | [request_body_overflow](../tests/test_network.cc)、[tls_iouring](../tests/test_integration.cc) |
| HTTP/2 生命周期与流控（CVE-2026-123633、CVE-2026-123007） | 窗口暂停期间，待发正文必须在原 arena 释放后仍有效。窗口恢复后检查正文，窗口溢出时区分流级与连接级错误。 | [http2](../tests/test_network.cc)、[http2_conn](../tests/test_http2_conn.cc) |
| [HTTP/2 资源消耗](https://mailman.nginx.org/pipermail/nginx-announce/2019/000249.html)（CVE-2019-9511、CVE-2019-9516） | 检查分段头块恰好达到容量与超出容量时的处理。 | [http2_conn](../tests/test_http2_conn.cc) |
| 代理请求注入（CVE-2026-42926） | 转发前拒绝歧义主机和不支持的请求分帧，响应头改写不能接管消息分帧。 | [h2_proxy_forwardable](../tests/test_http2_conn.cc)、[request_admission、response_headers](../tests/test_network.cc) |
| 长度计算溢出（CVE-2017-7529） | 解析响应长度时允许最大合法值，溢出失败时保持原游标和输出值。 | [response_header_ranges](../tests/test_network.cc) |
| [DNS 别名链限制](https://mailman.nginx.org/pipermail/nginx-announce/2016/000169.html)与解析边界（CVE-2016-0747、CVE-2021-23017） | 绑定响应与查询，限制压缩指针深度和别名跟随次数，失败时释放查询描述符。 | [dns](../tests/test_dns.cc) |
| TLS 会话复用（CVE-2014-3616、CVE-2025-23419） | 同一条 mTLS 长连接上的每次请求都必须服从当前路由的证书身份要求。 | [shard](../tests/test_integration.cc) |

## 覆盖边界

- 定时器和模拟回调检查特定的完成顺序。真实内核 I/O 的取消、关闭和槽位复用仍依赖相应后端测试。此处没有复现 NGINX 的文件 I/O 路径。
- HTTP/2 容量与窗口断言只覆盖单次处理的边界。持续负载下的 CPU、内存和调度公平性需要单独的资源预算与测量。
- mTLS 用例在同一连接上切换路由。跨连接的 TLS 会话恢复、不同虚拟主机之间的身份隔离需要独立验证。
- 这些测试验证指定场景，无法证明所有执行路径都没有 UAF，也无法判断一次改动是否削弱了仍然存在的断言。

## 执行与维护

在已配置的 Linux 构建目录中启用 JIT，使用项目生成的 TLS 测试证书。构建测试目标会准备证书。

```bash
cmake --build build --target test_network test_http2_conn test_dns test_integration
python3 scripts/check_gateway_regressions.py --build-dir build
```

[主 CI](../.github/workflows/ci.yml) 选择原生构建时，在 Clang Debug 的第 2 个分片中额外运行一次清单。常规 CTest 分片保持原有选择。

[Rut 测试框架](../testing/test.h) 按子串筛选，并把未选中的测试计入汇总中的 skipped。脚本对每个完整名称单独执行，要求只有该用例运行、通过且至少执行一条断言。选中后跳过、漏选、多选、超时和进程异常均会阻止检查通过。

重命名测试时同步修改清单。新增条目应指向稳定、可在标准 Linux CI 上运行的测试，并说明断言覆盖的行为和边界。
