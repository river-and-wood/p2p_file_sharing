# P2P File Sharing - 答辩版说明

## 1. 项目目标

在两周课程周期内，实现一个可运行、可验证、可恢复下载的简化 P2P 文件共享系统，覆盖：

- 节点发现（Tracker）
- 文件分块与完整性校验
- 并发下载与稀缺优先调度
- 断点续传
- 基础安全防护（认证、防重放、黑名单）
- 基础 NAT 辅助（UDP 打洞 + STUN-like 发现）

## 2. 系统结构

- `bootstrap_server`：中心化发现节点，负责 `REGISTER/GET_PEERS/PING`，并提供 UDP `STUN_REQUEST/STUN_RESPONSE`。
- `p2p_node`：既可做种也可下载，提供块服务、块请求、断点续传、状态输出。
- `ChunkStore`：块文件写入、状态持久化、最终合并与整文件校验。

## 3. 核心特性（已实现）

- 分块 SHA-256 校验 + 整文件 SHA-256 校验
- 稀缺优先 + 多线程并发下载
- 断点续传（重启后继续）
- 恶意节点防护（坏块丢弃、失败计数、临时黑名单）
- `timestamp + nonce + HMAC` 请求认证与防重放
- 可选 TLS（Tracker 与 Peer）
- DoS 基础防护（最大连接数）
- NAT 辅助：UDP `PUNCH/PUNCH_ACK` + Tracker STUN-like 公网 UDP 端点发现
- 无种子保护：下载端 `--idle-timeout` 超时失败，避免无限等待

## 4. 快速验收命令

```bash
./scripts/regression_suite.sh
```

期望末尾输出：

```text
[suite] all checks passed
```

## 5. 演示建议（3~5 分钟）

1. 展示一键回归通过。  
2. 单独运行 `e2e_demo.sh` 展示下载成功和 hash 一致。  
3. 单独运行 `malicious_peer_test.sh` 展示坏节点存在时仍可完成。  
4. 单独运行 `no_seed_timeout_test.sh` 展示无种子场景会超时失败。  

## 6. 已知边界

- Tracker 为中心化方案（未做 DHT）。
- NAT 穿透为简化版（未做 TURN/ICE）。
- 协议为文本 + hex 块传输，性能不如二进制协议。

