# Des-CTF-Knowledge

## 原理优先的 CTF 知识库

Des-CTF-Knowledge 面向 CTF 学习、出题研究和 AI Agent 检索。项目把 WP、实战记录、协议行为和题目设计材料拆成可迁移的机制节点，再用成立条件、证据、推导和适用边界组织起来。

它不是 WP 文件夹，也不是 Payload 字典。WP 是离线材料；公开知识层只保留读者可以在新目标上重新验证的原理。

<p>
  <a href="principles/CORE-NODES.md">原理正文</a> ·
  <a href="principles/CORE-INDEX.md">原理索引</a> ·
  <a href="principles/SCHEMA.md">结构契约</a> ·
  <a href="mcp/README.md">MCP 接入</a> ·
  <a href="AI-SEARCH-INDEX.md">AI 检索入口</a>
</p>

<p>
  <img src="https://img.shields.io/badge/CTF-principle--first-0f172a?style=flat-square" alt="principle first CTF knowledge base">
  <img src="https://img.shields.io/badge/nodes-2511-0ea5e9?style=flat-square" alt="2511 principle nodes">
  <img src="https://img.shields.io/badge/families-76-7c3aed?style=flat-square" alt="76 mechanism families">
  <img src="https://img.shields.io/badge/graph-13161%20edges-f59e0b?style=flat-square" alt="13161 relation edges">
  <img src="https://img.shields.io/badge/retrieval-field--aware-10b981?style=flat-square" alt="field aware retrieval">
</p>

## 这次重构解决了什么

| 旧问题 | 当前发布方式 |
|---|---|
| 题名、工具名和固定值混进正文 | 公开标题改写为机制和边界，具体题名只留在离线材料层 |
| 成立条件、证据和推导重复套模板 | 每个节点围绕自己的观察信号、边界关系和失效条件生成 |
| 读者只能照抄一个 WP | 先判断条件，再用原理推导目标环境中的验证路径 |
| 图片只做装饰，看不出项目差异 | README 只保留带文字、带数据和带读取路径的 SVG 图 |
| 目录与 Agent 读取方式分离 | 同一节点同时提供 Markdown、JSON、JSONL、索引、关系图和 MCP |

## 当前数据快照

| 指标 | 数量或状态 |
|---|---:|
| 原理节点 | **2511** |
| 原理族 | **76** |
| 字段检索词 | **3375** |
| 有向关系边 | **13165** |
| 离线 WP 与研究材料 | **1669 份** |
| WP → 原理追溯关系 | **6991 条** |
| 2026 研究增量草稿 | **51 条** |
| 机器语义字段 | **2511 / 2511** |
| `general.boundary` | **0** |

离线材料用于抽象、审计和追溯，不会被默认 MCP 当作原理正文返回。

## 真实数据架构

<p align="center">
  <img src="assets/readme/architecture-text.svg" width="100%" alt="带文字的 Des-CTF-Knowledge 真实数据架构图">
</p>

图中的五层对应仓库中的真实文件：

1. **离线材料层**：保存 WP、题解和研究材料，只提供机制线索。
2. **原理抽象层**：清洗、去重、归族、剥离题名与固定值，生成五段式节点。
3. **核心原理层**：发布 2511 个节点，每个节点包含人类正文和机器语义字段。
4. **索引与关系层**：生成字段感知检索索引，以及前置、因果、变体、专门化关系。
5. **接入层**：通过 MCP、JSON、JSONL 和 Markdown 服务人和 Agent。

## 一个节点如何表达

每个公开节点只有五段正文：

1. **案例范围**：说明原理族、边界和适用的状态空间。
2. **成立条件**：说明输入、状态、权限、版本或解析前提。
3. **原理**：解释输入如何改变状态，以及为什么会产生结果。
4. **证据与推导**：列出观察信号、最小对照和推导顺序。
5. **适用范围**：说明可以迁移的条件，以及明确的不适用情况。

机器读取层还提供 `observables`、`invariants`、`failure_modes`、`derivation_steps` 和 `retrieval_summary`，方便 Agent 先筛选、再完整读取、最后重新验证。

## 从观察到验证

<p align="center">
  <img src="assets/readme/retrieval-flow-text.svg" width="100%" alt="从观察到原理验证的带文字读取路径图">
</p>

```text
观察输入、状态或边界变化
        ↓
search(query, family?)
        ↓
read_principle(node_id)
        ↓
related_principles(node_id, relation_type?)
        ↓
按成立条件、不变量和不适用范围重新验证
```

## MCP 接入

```bash
python3 mcp/server.py
```

| 工具 | 用途 |
|---|---|
| `search` | 按标题、机制、成立条件、观察信号和失效条件检索 |
| `read_principle` | 读取一个完整原理节点 |
| `related_principles` | 沿前置、因果、变体和专门化关系扩展 |
| `list_families` | 查看原理族和节点数量 |
| `health` | 检查核心数据、索引和关系图 |

当前检索是可复现的 `field-aware-lexical`。标题和别名用于定位，成立条件、观察信号、不变量和失效条件用于排序；后续接入向量或重排服务时，不需要改变节点契约。

## 文件入口

| 文件 | 用途 |
|---|---|
| [principles/CORE-NODES.md](principles/CORE-NODES.md) | 人类阅读的五段式原理正文 |
| [principles/CORE-NODES.json](principles/CORE-NODES.json) | 完整结构化节点 |
| [principles/CORE-NODES.jsonl](principles/CORE-NODES.jsonl) | 一行一个节点，适合流式读取 |
| [principles/RETRIEVAL-INDEX.json](principles/RETRIEVAL-INDEX.json) | 字段感知倒排索引 |
| [principles/PRINCIPLE-GRAPH.json](principles/PRINCIPLE-GRAPH.json) | 有向机制关系图 |
| [principles/SCHEMA.md](principles/SCHEMA.md) | 节点、关系和检索契约 |
| [mcp/server.py](mcp/server.py) | Agent 接入网关 |
| [principles/2026-RESEARCH-LEDGER.md](principles/2026-RESEARCH-LEDGER.md) | 研究增量和导入边界 |

## 设计边界

- 默认检索不返回 WP 原文、固定 Payload、脚本、旗标、密钥或题目结果。
- 一个原理可以由多篇材料共同抽象，也不要求一篇 WP 对应一个节点。
- 节点描述机制，不承诺固定地址、版本、过滤细节或字符串可以直接复用。
- 迁移到新目标时，必须重新确认成立条件、观察信号和失效边界。

## 本地校验

```bash
python3 tools/rewrite_principles_v4.py
python3 tools/build_core_index.py
python3 tools/build_core_index.py --check
python3 tools/publication_audit.py
python3 tools/selfcheck.py
```

## 许可证

项目汇编、组织及维护者原创内容采用 [MIT License](LICENSE)。
