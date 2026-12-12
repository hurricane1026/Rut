# 剩余成员 ++ / -- 分类

快照：`950be9269b4be5ab9fff20a90a868075813ff83d`。
当前剩余 **499 个成员更新源位置：401 个 ++、98 个 --**。
这些是 gate 尚未证明的候选，不是确认的溢出漏洞。

输入沿用 [member-range-fields.txt](member-range-fields.txt) 及其带哈希的
archive 中 `member-sites.json`，逐项核对当前 integer inventory、源行和运算符。
没有重新提取全仓 AST；历史 AST 的成员归属、函数和类型元数据保持原样，位置由
上次迁移通过 diff hunk 映射到当前快照。分类按字段/所属函数的主要用途互斥归组，
用于排查排序，不构成新的安全证明。

| 主用途 | ++ | -- | 总数 | 代表字段 |
| --- | ---: | ---: | ---: | --- |
| 解析游标和语法嵌套 | 66 | 3 | 69 | Parser.pos 60；JSON Document.p 6；嵌套深度 2；nginx pos_ 1 |
| 编译 guard 回滚 | 0 | 24 | 24 | route->guards.len 的 24 个回滚减一 |
| 异步 I/O、引用和在途生命周期 | 86 | 39 | 125 | pending_ops/pending 79；取消/重试队列；refs；active_scans |
| 资源池、缓存和就绪堆 | 27 | 12 | 39 | free_top 14；bulk_free_top 5；SlicePool 缓存；NodePool；正则缓存 |
| 指标、执行统计和运行预算 | 65 | 7 | 72 | connections_active、requests_active、summary.total、study_*、idle_trim_* |
| 代次、令牌和状态序号 | 21 | 0 | 21 | handler_gen、yield_timer_gen、epoch、generation、call_state |
| 健康检查阈值计数 | 5 | 0 | 5 | h->fails、passive_successes、active_successes、active_failures |
| 验证器和测试模型计数 | 27 | 0 | 27 | model.action_count、branch_edge_count、work_count、trace_count |
| 编译器容器与模块元数据 | 34 | 5 | 39 | operand_count、value_count、inst_count、arms.len、模块表项 |
| 协议头、JSON 和压缩表 | 13 | 1 | 14 | header_count、content_length_count、JSON Writer.len、HPACK nent |
| 路由结构、认证与策略表 | 37 | 5 | 42 | route_count、n.child_count、策略/配置计数、吊销表 |
| 其他固定表、输出长度与顺序索引 | 20 | 2 | 22 | FixedVec.len、DebugBufferWriter.len、JIT 缓存/上下文表、DNS 索引 |
| **合计** | **401** | **98** | **499** | |

## 主要集中点

- `src/compiler/parser.cc` 有 68 处，其中 `Parser.pos` 占 60 处（58 ++ / 2 --）。
  `LexedTokens::kMaxTokens` 是 6144，适合继续把位置、前进/回退、peek 和终止状态
  一起携带范围。不要只替换字段后让索引提前退回普通整数。
- `c.pending_ops` 43 处、`conn.pending_ops` 14 处、后端 `pending` 22 处，共 79 处。
  需要统一提交、完成、取消与失败回收的生命周期计数，不能仅以单个回调的次数为界。
- `route->guards.len` 的 24 处全是 `--`，多数是退回已保存的 guard 起点。
  应核对起点的非负/容量范围及回退语义，避免下溢，并保留容器规定宽度。
- `free_top` 14 处、`bulk_free_top` 5 处，随后是缓存数量和借用数。
  上限通常来自池容量；仍需核对批量借还、失败路径和紧凑存储。
- `src/runtime/route_table.cc` 有 19 处登记/回退计数，主要受各配置表容量约束。
- 健康检查的 5 处有阈值检查，例如 `passive_successes < policy.successes`。
  仍在 inventory 中表示 gate/类型尚未表达完整证明，不表示已有判断必然无效。

## 不同用途的约束

容量和解析游标优先把实际范围留在成员及中间值中；引用/在途计数应涵盖整个对象
生命周期。指标组同时含累计统计、活动 gauge 和会重置的运行预算，三者不能共用
未经核对的溢出处理。代次/epoch/令牌需分别保留回绕、跳过零或拒绝重复等既有语义；
生成的状态编号则应由其表/控制图上限约束。协议、ABI 和紧凑热记录不应直接统一
扩大存储宽度，可在更新前用 `range_int` 检查并受检写回。

[完整 499 行 CSV](remaining-member-categories.csv) 包含主类别、运算符、当前文件行列、
字段表达式、所属函数以及历史 AST 的类型/位宽。脚本和哈希见
[manifest](remaining-member-categories-manifest.json)。

本次仅新增分类资料，未修改生产代码、gate、注释豁免或 baseline；检查了 499 个
位置唯一性、inventory 覆盖、源运算符和全部分类计数，未重跑运行时测试。
