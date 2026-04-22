# 项目构建问题与修复记录

> 更新时间：2026-04-22  
> 目标：记录项目推进过程中的真实问题、根因与修复结论，便于后续复盘。

| 编号 | 问题现象 | 根因 | 修复措施 | 状态 |
|---|---|---|---|---|
| 1 | `file not found: ./demo.bin`（回归脚本 e2e 阶段） | 测试脚本里测试文件路径写死，和 `DEMO_DIR` 不一致 | `e2e_demo.sh/malicious_peer_test.sh/no_seed_timeout_test.sh` 改为按 `DEMO_DIR` 动态生成测试文件 | 已修复 |
| 2 | 回归卡在 `e2e demo finished` 不退出 | 清理阶段 `wait` 可能无限等待子进程 | 清理逻辑改为 `SIGTERM -> 超时 -> SIGKILL`，避免悬挂 | 已修复 |
| 3 | `seed/download` 偶发 `Aborted` | 异常路径下服务线程/心跳线程清理不完整，触发 `std::terminate` 风险 | `run_seed/run_download` 增加异常安全 `shutdown`，并统一资源回收 | 已修复 |
| 4 | 启动初期偶发无法注册 Tracker | Tracker 尚未就绪导致竞态失败 | 增加 `register_tracker_with_retry` 重试注册 | 已修复 |
| 5 | 下载在无种子场景可能长时间等待 | 缺少“无进展超时退出”机制 | 新增 `--idle-timeout`，并输出 `download stalled` 明确错误 | 已修复 |
| 6 | 系统级竞态：连接线程 `detach`，服务对象销毁后仍可能访问成员（Node/Tracker） | 未跟踪活动连接线程生命周期 | 为连接 socket 增加超时；`stop()` 等待活动连接清空后再释放资源；析构自动 `stop()` | 已修复 |
| 7 | STUN 端点可被伪造更新 | Tracker UDP 处理对 `node_id` 缺少强认证 | Tracker 为每个节点下发 `stun_token`，`STUN_REQUEST` 必须携带并匹配 token 才更新映射 | 已修复 |
| 8 | Nonce 缓存可能被海量随机请求撑大 | `NonceCache` 只有 TTL，没有容量上限 | 增加 nonce 长度限制与缓存条目上限（超限淘汰） | 已修复 |
| 9 | 默认安全策略偏宽松（`auth-key` 可空、TLS 默认不校验对端） | 参数默认值偏“演示友好”而非“安全优先” | `seed/download` 强制非空 `--auth-key`；`--tls-verify-peer` 默认改为 `true` | 已修复 |
| 10 | 回归脚本固定端口，端口占用时会假失败 | `BASE_PORT` 固定，未探测端口可用性 | `regression_suite.sh` 改为自动选取空闲端口基准（支持手动覆盖 `BASE_PORT`） | 已修复 |
| 11 | 部分环境（沙箱）本地端口绑定失败导致集成脚本假失败 | 运行环境限制，非业务逻辑错误 | 在 Debian 本机验证；回归脚本在真实环境已通过 | 已确认（环境限制） |

## 当前回归结论

本机执行：

```bash
./scripts/regression_suite.sh
```

结果：

```text
[suite] all checks passed
```

说明当前版本已覆盖核心功能、恶意节点场景、无种子超时场景，并通过构建与测试验收。
