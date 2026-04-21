# 建议提交切分（可直接执行）

以下按“从底层到交付”切分，便于评审快速理解改动。

## 1) 核心功能（分块、下载、续传、安全）

```bash
git add CMakeLists.txt include/common.hpp src/common.cpp src/p2p_node.cpp src/tracker_server.cpp tests/test_common.cpp
git commit -m "feat(core): implement tracker/node protocol, chunk integrity, resume, and auth defenses"
```

## 2) NAT 与 Tracker UDP 扩展

```bash
git add src/tracker_server.cpp src/p2p_node.cpp README.md
git commit -m "feat(nat): add UDP punch and STUN-like endpoint discovery with tracker UDP metadata"
```

## 3) 测试与演示脚本

```bash
git add scripts/e2e_demo.sh scripts/malicious_peer_test.sh scripts/no_seed_timeout_test.sh scripts/regression_suite.sh scripts/gen_tls_certs.sh
git commit -m "test(scripts): add e2e, malicious-peer, no-seed timeout tests and one-shot regression suite"
```

## 4) 文档与交付材料

```bash
git add README.md README_DEFENSE.md COMMIT_PLAN.md file.md 执行摘要.pdf
git commit -m "docs: finalize usage, protocol summary, defense guide and delivery notes"
```

## 5) 发送前检查

```bash
cmake --build build -j
ctest --test-dir build --output-on-failure
./scripts/regression_suite.sh
```

