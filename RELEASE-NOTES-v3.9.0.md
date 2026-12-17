# Des-CTF-Knowledge v3.9.0

## 本次更新

- 重做 README 和配套视觉素材，明确项目仍是 CTF 知识库，并展示 1669 份 WP 原料、6991 条离线追溯关系、2511 个原理节点和真实数据处理架构。
- 固定“原理节点 + 机器语义层 + 稀疏关系图 + 材料追溯层”的发布结构，保留五段式 Markdown 阅读体验。
- 为 2511 个节点增加 `ontology`、`observables`、`invariants`、`failure_modes`、`not_applicable_when` 和 `retrieval_summary`，让 Agent 可以先识别信号、不变量和排除条件，再读取完整原理。
- 新增 [principles/SCHEMA.md](principles/SCHEMA.md)，明确人类正文、机器字段、关系语义和材料层的边界。
- 将倒排索引升级为 schema v4：记录标题、别名、摘要、成立条件、观察信号、不变量、失效条件和适用范围的字段级检索词。
- MCP `search` 改为字段感知加权检索，返回 `matched_fields` 与 `retrieval_mode`；`related_principles` 支持 `relation_type` 筛选。
- 将关系图升级为 schema v3，新增 `specializes` 关系，用于从通用机制扩展到增加边界限定的专门化节点；当前共 13161 条边。
- 增加机器字段完整性、索引 schema 和检索模式自检，避免正文、JSONL、索引和关系图各自漂移。

## 当前质量快照

| 指标 | 数值 |
|---|---:|
| 原理节点 | 2511 |
| 原理族 | 76 |
| 检索词 | 17998 |
| 字段感知索引 | schema v4 |
| 关系图 | schema v3 / 13161 条边 |
| 关系类型 | `prerequisite` / `causal` / `variant` / `specializes` |
| 标题重复 | 0 |
| `general.boundary` | 0 |
| 机器语义字段完整 | 2511 / 2511 |
| 节点整理状态 | 2511 `curated` |

## 验证

```bash
python3 tools/refine_publication.py
python3 tools/build_core_index.py
python3 tools/build_core_index.py --check
python3 tools/publication_audit.py
python3 tools/selfcheck.py
```

本版本仍不把 WP、Payload、脚本或来源文件放入默认检索层；材料只作为离线导入和追溯层保留。
