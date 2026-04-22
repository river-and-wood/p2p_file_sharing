# P2P File Sharing (C++17)

一个可在两周课程项目内完成的简化 P2P 文件共享系统。

交付辅助文档：

- `README_DEFENSE.md`：答辩版精简说明
- `COMMIT_PLAN.md`：建议的提交切分与命令
- `BUILD_ISSUES.md`：构建问题与修复记录

## 已实现模块

1. 节点发现：`bootstrap_server` 负责节点注册、心跳和 Peer 列表查询。
2. 分块与元数据：`p2p_node create-meta` 生成文件分块哈希和元数据。
3. 传输层：TCP 文本协议，支持 `HANDSHAKE/GET_BITFIELD/REQUEST_CHUNK/PING`。
4. 块交换策略：下载端采用稀缺优先（Rarest-First）+ 多线程并发。
5. 断点续传：本地保存块文件和状态，重启后自动恢复。
6. 完整性校验：每块 SHA-256 校验，合并后做整文件 SHA-256 校验。
7. 基础防御：块污染校验、错误节点失败计数和临时黑名单、文件名路径清洗。
8. 请求认证与防重放：`timestamp + nonce + HMAC`（共享 `--auth-key`）。
9. 元数据签名：可选 `--meta-secret` 生成和校验 `HMAC-SHA256` 签名。
10. 节点监控：内置 HTTP `GET /stats`（`--stats-port`）。
11. DoS 基础防护：节点最大并发连接限制（`--max-connections`）。
12. 恶意节点模拟：种子端 `--corrupt-rate` 可按比例发送坏块，便于鲁棒性测试。
13. 可选 TLS 加密通道：Tracker 与 Peer 通道均支持 `--tls true`。
14. NAT 辅助打洞（增强版）：节点 UDP 服务 + Tracker STUN-like 公网 UDP 端点发现 + 下载前主动 `PUNCH`。

## 依赖

- Debian
- g++ (C++17)
- CMake
- Ninja
- OpenSSL (`libssl-dev`)

安装示例：

```bash
sudo apt update
sudo apt install -y build-essential cmake ninja-build libssl-dev
```

## 构建

```bash
cmake -S . -B build -G Ninja
cmake --build build
```

生成可执行文件：

- `build/bootstrap_server`
- `build/p2p_node`
- `build/test_common`

运行测试：

```bash
ctest --test-dir build --output-on-failure
```

一键端到端演示脚本：

```bash
./scripts/e2e_demo.sh
```

启用 TLS 的一键演示：

```bash
TLS_ENABLED=1 ./scripts/e2e_demo.sh
```

恶意节点鲁棒性测试脚本：

```bash
./scripts/malicious_peer_test.sh
```

启用 TLS 的恶意节点测试：

```bash
TLS_ENABLED=1 ./scripts/malicious_peer_test.sh
```

无可用种子超时测试（期望下载失败并给出 `download stalled`）：

```bash
./scripts/no_seed_timeout_test.sh
```

一键回归套件（构建 + 单测 + e2e + 恶意节点 + 无种子）：

```bash
./scripts/regression_suite.sh
```

可选指定端口基准，避免与本机服务冲突：

```bash
BASE_PORT=30000 ./scripts/regression_suite.sh
```

## 快速演示（3~5 分钟）

1. 启动 Tracker

```bash
./build/bootstrap_server --host 0.0.0.0 --port 6881 --udp-port 6881 --max-connections 512 \
  --auth-key demo_auth_key
```

2. 创建元数据（在种子节点执行）

```bash
./build/p2p_node create-meta \
  --file ./demo.bin \
  --chunk-size 262144 \
  --meta-secret demo_meta_secret
```

3. 启动种子节点

```bash
./build/p2p_node seed \
  --file ./demo.bin \
  --meta ./demo.bin.p2pmeta \
  --tracker 127.0.0.1:6881 \
  --tracker-udp-port 6881 \
  --advertise-ip 127.0.0.1 \
  --port 6882 \
  --udp-port 6882 \
  --auth-key demo_auth_key \
  --meta-secret demo_meta_secret \
  --stats-port 8080 \
  --max-connections 256 \
  --corrupt-rate 0.0
```

4. 启动下载节点

```bash
./build/p2p_node download \
  --meta ./demo.bin.p2pmeta \
  --tracker 127.0.0.1:6881 \
  --tracker-udp-port 6881 \
  --advertise-ip 127.0.0.1 \
  --port 6883 \
  --udp-port 6883 \
  --workers 4 \
  --idle-timeout 45 \
  --auth-key demo_auth_key \
  --meta-secret demo_meta_secret \
  --stats-port 8081 \
  --max-connections 256
```

5. 查看续传状态

```bash
./build/p2p_node status --meta ./demo.bin.p2pmeta
```

6. 查看实时统计

```bash
curl http://127.0.0.1:8081/stats
```

7. 启用 TLS（可选）

```bash
./scripts/gen_tls_certs.sh ./certs
```

然后给 `bootstrap_server/seed/download` 都加上：

```bash
--tls true --tls-verify-peer true \
--cert-file ./certs/node-cert.pem \
--key-file ./certs/node-key.pem \
--ca-file ./certs/ca-cert.pem
```

## 协议摘要

Tracker 协议（文本行）：

- `REGISTER <id> <ip> <port> <meta_id1,meta_id2,...> <udp_port> <ts> <nonce> <token>`
- `GET_PEERS <exclude_id> <meta_id> <limit> <ts> <nonce> <token>`
- `PING <id> <ts> <nonce> <token>`
- `GET_PEERS` 返回项：`id,ip,tcp_port,udp_ip,udp_port`（兼容旧 3/4 字段格式）

Peer 协议（文本行）：

- `HANDSHAKE <node_id> <meta_id> <ts> <nonce> <token>` -> `BITFIELD <count> <bits> <node_id>`
- `REQUEST_CHUNK <node_id> <meta_id> <index> <ts> <nonce> <token>` -> `CHUNK_DATA <index> <sha256> <hexdata>`
- `PING` -> `PONG`

UDP 打洞消息（节点间）：

- `PUNCH <node_id>`
- `PUNCH_ACK <node_id>`

Tracker UDP STUN-like（节点与 Tracker）：

- `STUN_REQUEST <node_id> <stun_token>`
- `STUN_RESPONSE <public_ip> <public_port>`

Peer token：`HMAC_SHA256(auth_key, meta_id|node_id|ts|nonce)`。  
Tracker token：`HMAC_SHA256(auth_key, action|node_id|ts|nonce|payload)`。  
启用 `--tls true` 后，消息在 TLS 信道上传输。
当 `--tls-verify-peer true` 时，客户端会校验证书链并校验目标主机名/IP（防止证书错配与中间人伪装）。

下载节点支持 `--idle-timeout`（秒），当长时间无进展会报错退出，避免在“无可用种子”场景下无限等待。
`seed/download` 必须传入非空 `--auth-key`。  
`--tls-verify-peer` 默认值为 `true`。

## 当前限制

- Tracker 为中心化发现（未实现 DHT）。
- STUN 为简化实现，仅覆盖 UDP 端点发现；未实现 TURN 中继与完整 ICE 流程。
- 采用十六进制编码传输块数据，效率低于二进制协议。
- 节点身份仍是共享密钥模式，不是证书体系。

## 项目结构

```text
.
├── CMakeLists.txt
├── include/common.hpp
├── scripts/e2e_demo.sh
├── scripts/gen_tls_certs.sh
├── scripts/malicious_peer_test.sh
├── scripts/no_seed_timeout_test.sh
├── scripts/regression_suite.sh
├── src/common.cpp
├── src/tracker_server.cpp
├── src/p2p_node.cpp
├── tests/test_common.cpp
└── file.md
```
