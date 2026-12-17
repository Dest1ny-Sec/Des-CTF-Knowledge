# CTF 原理数据库

这是仓库唯一的 CTF 知识正文层：2511 个去重原理节点，归入 76 个具体原理族。节点只描述可迁移的机制、成立条件、证据推导和适用范围，不保存 WP、Payload、脚本、题目结果或来源文件。2025—2026 年的公开赛事、AI 题目研究和用户提供的材料已压缩为机制节点；出处与边界单独记录在 [2025 中文 WP 台账](2025-CN-WP-LEDGER.md) 和 [2026 研究导入台账](2026-RESEARCH-LEDGER.md)。

## 读取顺序

1. `RETRIEVAL-INDEX.json`：倒排索引，按关键词快速定位节点。
2. `CORE-NODES.jsonl`：机器读取格式，一行一个节点。
3. `CORE-NODES.json`：完整结构化导出。
4. `CORE-NODES.md`：人类阅读格式。
5. `PRINCIPLE-GRAPH.json`：同族相邻节点，以及前置条件、因果、变体和专门化关系。
6. `SCHEMA.md`：原理节点、关系图、检索层和材料层的完整契约。

离线证据层：`EVIDENCE-MAP.jsonl` 和 `EVIDENCE-REVIEW.jsonl` 保存可选的来源追溯与清洗审计；它们不要求每个原理一一对应某篇 WP，也不参与默认 MCP 检索。原始 WP 位于 [materials/wp-archive](../materials/wp-archive)。

质量指标与清洗记录见 [QUALITY-REPORT.md](../QUALITY-REPORT.md)。发布层由 `quality_pass.py` 和 `refine_publication.py` 分两阶段生成；当前 `general.boundary` 为 0，2511 个节点均为 `curated` 整理状态。2026 中文增量草稿位于 [materials/2026-wp-intake](../materials/2026-wp-intake)，只作为导入材料。

## 节点结构

每个节点固定五段：

- 案例范围：机制所属的原理族与边界。
- 成立条件：输入、状态、权限、版本和解析前提。
- 原理：从表象抽出的底层关系。
- 证据与推导：如何从可观察现象验证并迁移机制。
- 适用范围：哪些条件可以迁移，哪些必须重新判断。

机器读取时还可使用 `observables`（优先寻找的信号）、`invariants`（跨变体保持的不变量）、`failure_modes`（失效条件）和 `retrieval_summary`（检索摘要）。这些字段不改变五段正文，只把原理边界拆成可检索的结构。

## 检索方式

优先使用 MCP：`search` → `read_principle` → `related_principles`。`search` 使用标题、别名、摘要、观察信号、不变量和失效条件的字段感知检索；没有 MCP 时，先查倒排索引，再按 JSONL 行号读取节点。

```bash
python3 mcp/server.py
python3 tools/publication_audit.py
python3 tools/selfcheck.py
```
