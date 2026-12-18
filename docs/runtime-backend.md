# 选择运行时 I/O 后端

Linux 上通过 `rut` 的 `--backend` 参数选择后端：

```bash
rut program.rut --backend epoll --shards 1
rut program.rut --backend io_uring --shards 1
rut program.rut --backend auto --shards 1
```

默认是 `auto`：探测 io_uring，不可用时选择 epoll；TLS 的 io_uring 初始化失败时保留原有 epoll 回退。
显式 `epoll` 跳过 io_uring 探测。显式 `io_uring` 在不可用或初始化失败时退出，不静默切换后端。
启动日志输出实际使用的后端。macOS 仅接受 `auto`，继续使用 kqueue。

后端选择属于运行时启动配置，不改变 DSL 或编译产物；内部 `rut-compile` 辅助程序不需要此参数。
性能比较应使用同一二进制、相同程序和负载，并检查响应、错误和实际后端日志。

## 错误表示

初始化和内部系统调用包装使用 `Expected<T, Error>`：成功由 `has_value()` 判断，
`Error.code` 保存正数错误码，日志和后端致命错误状态也保持正码。

完成事件统一采用 `IoEvent.result >= 0` 表示操作结果、`result < 0` 表示负 errno。
这与 io_uring CQE 的表示一致，epoll/kqueue 适配到同一约定。只有接收类事件的零结果
表示 EOF，其他事件的零值可以是正常成功；DSL `wait` 的 `ok` 仍为 `result >= 0`。

负结果直接与 `-EAGAIN` 等常量比较。确需转换时，在接口边界使用
`Error::negative_result()` 或 `Error::from_negative_result()`，不直接对动态错误值取负。
已有同步 epoll 适配接口保留兼容约定，不把这种约定推广到普通 `Error`。
完整设计见 [I/O 后端抽象](../DESIGN.md#46-io-backend-abstraction)。
