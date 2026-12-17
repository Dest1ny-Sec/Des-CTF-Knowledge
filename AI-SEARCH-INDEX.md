# AI 检索入口

本仓库现在只保留 CTF 原理数据库，默认入口是 2511 个机制节点。当前发布层已经完成语言重构：标题和正文围绕边界、状态和可观察关系书写，不再把案例名、工具名或固定输入拼进原理。检索目标不是寻找固定 Payload，而是先判断成立条件，再沿机制关系推导可迁移方案。2025—2026 增量覆盖中文 CTF 实战、AI 出题、AI Agent 评测、任务污染、提示注入边界、反 AI 题设计，以及解析差异、状态生命周期和供应链缓存。

## 推荐流程

```text
问题描述
  → 提取信号、边界、状态和权限条件
  → search(query, family?)（标题、别名、信号、不变量、失效条件加权）
  → read_principle(node_id)
  → related_principles(node_id, relation_type?)
  → 用 not_applicable_when 排除错误迁移
  → 用适用范围重新验证目标环境
```

## 文件层次

| 层 | 文件 | 用途 |
|---|---|---|
| 人类正文 | [principles/CORE-NODES.md](principles/CORE-NODES.md) | 浏览全部原理 |
| 机器全集 | [principles/CORE-NODES.json](principles/CORE-NODES.json) | 完整结构化数据 |
| 流式读取 | [principles/CORE-NODES.jsonl](principles/CORE-NODES.jsonl) | 一行一个节点 |
| 倒排索引 | [principles/RETRIEVAL-INDEX.json](principles/RETRIEVAL-INDEX.json) | 关键词快速检索 |
| 关联图 | [principles/PRINCIPLE-GRAPH.json](principles/PRINCIPLE-GRAPH.json) | 同族、前置、因果、变体和专门化扩展 |
| 结构契约 | [principles/SCHEMA.md](principles/SCHEMA.md) | 机器字段和关系语义 |
| MCP | [mcp/server.py](mcp/server.py) | 给 Agent 调用 |
| 研究台账 | [principles/2026-RESEARCH-LEDGER.md](principles/2026-RESEARCH-LEDGER.md) | 仅供审计，不作为正文检索层 |

## MCP 工具

| 工具 | 输入 | 输出 |
|---|---|---|
| `search` | 机制、现象或条件关键词 | 排名后的原理摘要 |
| `read_principle` | `principle-XXXX` | 完整五段节点 |
| `related_principles` | 节点 ID，可选 `relation_type` | 同族邻居及前置、因果、变体、专门化关系 |
| `list_families` | 无 | 原理族统计 |
| `health` | 无 | 数据库状态 |

## 设计约束

- 不存储原始 WP、Payload、脚本、题目结果或来源路径。
- 节点标题必须唯一；重复机制合并为一个节点。
- 先读成立条件，再读原理和证据；不要把技术名称直接当作成立证明。
- 优先读取 `observables`、`invariants` 和 `failure_modes`，再决定是否沿关系图扩展。
- 具体地址、密钥、版本差异和过滤细节必须在目标环境重新验证。
