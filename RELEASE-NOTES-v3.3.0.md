# Des-CTF-Knowledge v3.3.0

## 本次更新

- 对原理发布层做了一轮保守质量清洗：2605 → 2435 个节点。
- 合并 170 个真正重复或近重复节点，保留不同内存、密码、解析器和协议机制的独立细节。
- 将宽泛 `general.boundary` 从 438 个收敛到 139 个，补充跨领域机制分类。
- 成立条件从统一模板改为按机制族生成，覆盖输入、状态、权限、解析和生命周期前提。
- 证据与推导改为验证契约，要求记录可观察差异、独立校验和失效条件。
- 清理 WP、Payload、旗标、脚本、题目标签和来源噪声；正文继续只保留五段式原理节点。
- 重新生成 `CORE-NODES.jsonl`、`RETRIEVAL-INDEX.json`、`PRINCIPLE-GRAPH.json`，并通过 `selfcheck.py`。

## 使用方式

```bash
python3 tools/quality_pass.py
python3 tools/build_core_index.py
python3 tools/build_core_index.py --check
python3 tools/selfcheck.py
```

本版本仍以机制迁移为目标：先检索成立条件，再读取原理、证据与推导，最后按适用范围在目标环境重新验证。
