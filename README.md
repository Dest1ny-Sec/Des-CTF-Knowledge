<div align="center">
  <img src="assets/readme/hero-knowledge-graph.png" width="100%" alt="Des-CTF-Knowledge CTF principle knowledge base visual">
</div>

<h1 align="center">Des-CTF-Knowledge</h1>

<p align="center">
  <strong>面向人类与 AI Agent 的原理优先 CTF 知识库</strong><br>
  将 CTF WP、实战语料和协议特性蒸馏为可迁移的机制节点，让 Agent 先识别成立条件，再推导验证路径。
</p>

<p align="center">
  <a href="principles/CORE-NODES.md">原理正文</a> ·
  <a href="principles/SCHEMA.md">结构契约</a> ·
  <a href="AI-SEARCH-INDEX.md">AI 检索入口</a> ·
  <a href="mcp/README.md">MCP 接入</a> ·
  <a href="SKILL.md">Agent Skill</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/focus-CTF%20principles-0f172a?style=flat-square" alt="CTF principle knowledge base">
  <img src="https://img.shields.io/badge/nodes-2511-55e7ff?style=flat-square" alt="2511 principle nodes">
  <img src="https://img.shields.io/badge/families-76-9b7cff?style=flat-square" alt="76 principle families">
  <img src="https://img.shields.io/badge/relations-13161-ffd076?style=flat-square" alt="13161 graph relations">
  <img src="https://img.shields.io/badge/retrieval-field--aware-34d399?style=flat-square" alt="field aware retrieval">
</p>

<div align="center">
  <img src="assets/readme/principle-pulse.svg" width="100%" alt="观察、检索、原理、验证的动态流程">
</div>

<div align="center">
  <img src="assets/readme/hero-particles.gif" width="100%" alt="动态 CTF 原理图谱背景">
</div>

## 项目定位

Des-CTF-Knowledge 的主题始终是 **CTF 知识库**，但发布层已经从“题解归档”升级为“原理化研究系统”。它不是 Payload 字典，也不是 WP 的简单归档：

- 把题解、实战语料和协议特性压缩成可复用的底层原理；
- 把每个原理拆成成立条件、观察信号、关键不变量、失效条件和适用范围；
- 用关系图表达前置条件、因果影响、变体和专门化路径；
- 让人和 Agent 都能从现象出发，找到原理，再重新构造适配目标环境的验证方案。

## 当前蒸馏成果

| 指标 | 当前值 |
|---|---:|
| 蒸馏后的原理节点 | **2511** |
| 原理族 | **76** |
| 检索词 | **17998** |
| 关系边 | **13161** |
| 恢复并整理的 WP 原料 | **1669 份** |
| WP—原理离线追溯关系 | **6991 条** |
| 2026 增量机制草稿 | **51 条** |
| 关系类型 | `prerequisite` · `causal` · `variant` · `specializes` |
| 机器语义字段完整率 | **2511 / 2511** |
| `general.boundary` | **0** |

## 真实数据架构

<div align="center">
  <img src="assets/readme/architecture.svg" width="100%" alt="Des-CTF-Knowledge 真实 CTF 数据架构图">
</div>

这张图展示的是仓库当前真实的数据流，而不是装饰性概念图：

1. **WP 原料层**：1669 份恢复材料与 51 条 2026 增量机制草稿，保留在离线材料层。
2. **蒸馏编译层**：导入、清洗、去重、标题归一化、原理族归类和五段正文生成。
3. **核心原理层**：2511 个节点、76 个原理族；每个节点同时生成机器语义字段。
4. **检索与关系层**：生成 v4 字段感知索引和 v3 有向关系图。
5. **使用层**：通过 MCP、Markdown、JSON 和 JSONL 服务 CTF 研究与 Agent 推理。

WP 原料、证据映射和质量审计不会混入默认原理正文；它们用于蒸馏、追溯和质量控制。

## 为什么它不只是 WP 集合

- **从案例变成机制**：WP 只提供材料，发布层保留的是输入、状态、边界和结果之间可迁移的关系。
- **从 Payload 变成推理入口**：节点优先描述观察信号、不变量、失效条件和适用范围，不把固定字符串当成答案。
- **从平面目录变成关系图**：原理之间存在前置、因果、变体和专门化路径，可以继续向组合机制扩展。
- **从人工阅读变成 Agent 可用接口**：同一份核心数据同时提供 Markdown、JSON、JSONL、字段索引、关系图和 MCP。
- **从“数量多”变成可审计**：1669 份 WP 原料、6991 条离线追溯关系、2511 个 curated 节点和完整自检均可单独核查。

## 一个原理节点包含什么

人类阅读层保持五段式：

| 段落 | 关注点 |
|---|---|
| 案例范围 | 这个原理属于什么机制族，边界在哪里 |
| 成立条件 | 输入、状态、权限、版本和解析前提 |
| 原理 | 现象背后的底层关系 |
| 证据与推导 | 如何从观察信号验证并迁移 |
| 适用范围 | 可以迁移到哪里，哪些情况必须排除 |

机器读取层额外提供：

- `observables`：优先寻找的信号和状态差异；
- `invariants`：跨实例、跨变体必须保持的关系；
- `failure_modes`：哪些反例会让原理失效；
- `not_applicable_when`：明确排除错误迁移；
- `retrieval_summary`：让 Agent 先筛选，再读取完整节点。

## CTF 原理图谱

<div align="center">
  <img src="assets/readme/graph-network.png" width="100%" alt="原理节点关系图视觉">
</div>

关系图不是漏洞证明，而是 CTF 研究时从一个机制继续寻找前置条件、变体和组合路径的导航：

- `prerequisite`：建议先确认的输入、状态、身份或边界；
- `causal`：可能的状态原因到结果或跨层影响；
- `variant`：同一机制族内的边界和实现变体；
- `specializes`：从通用机制扩展到增加具体限定的专门化节点。

<div align="center">
  <img src="assets/readme/agent-principle-flow.png" width="86%" alt="Agent 读取原理节点的视觉流程">
</div>

## Agent 使用路径

```text
观察到信号、边界或状态变化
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

提供以下工具：

| 工具 | 用途 |
|---|---|
| `search` | 按机制、条件、观察信号、不变量和失效条件检索 |
| `read_principle` | 读取完整原理节点 |
| `related_principles` | 查询同族节点和有向关系，可按类型筛选 |
| `list_families` | 查看原理族统计 |
| `health` | 检查核心库、索引和关系图状态 |

当前检索模式是可复现的 `field-aware-lexical`：标题与别名用于定位，摘要、观察信号、不变量、成立条件和失效条件用于排序。后续可以在不改变节点契约的情况下接入 embedding 或 reranker。

## 文件入口

| 层 | 文件 | 作用 |
|---|---|---|
| 人类正文 | [principles/CORE-NODES.md](principles/CORE-NODES.md) | 五段式原理正文 |
| 机器全集 | [principles/CORE-NODES.json](principles/CORE-NODES.json) | 完整节点结构 |
| 流式读取 | [principles/CORE-NODES.jsonl](principles/CORE-NODES.jsonl) | 一行一个节点 |
| 检索索引 | [principles/RETRIEVAL-INDEX.json](principles/RETRIEVAL-INDEX.json) | 字段感知倒排索引 |
| 关系图 | [principles/PRINCIPLE-GRAPH.json](principles/PRINCIPLE-GRAPH.json) | 前置、因果、变体和专门化关系 |
| 结构契约 | [principles/SCHEMA.md](principles/SCHEMA.md) | 节点字段、图语义和读取顺序 |
| MCP 网关 | [mcp/server.py](mcp/server.py) | 给 Agent 调用 |
| 研究台账 | [principles/2026-RESEARCH-LEDGER.md](principles/2026-RESEARCH-LEDGER.md) | 公开出处和导入边界 |

## 设计边界

- 默认检索层不包含 WP 原文、Payload、脚本、旗标、密钥或题目结果。
- 材料层可以辅助抽象和追溯，但不要求一个原理必须对应一篇 WP。
- 原理节点描述机制，不承诺固定地址、版本或过滤细节可以直接复用。
- 所有迁移都必须重新确认目标环境中的成立条件和失效条件。

## 本地校验

```bash
python3 tools/refine_publication.py
python3 tools/build_core_index.py
python3 tools/build_core_index.py --check
python3 tools/publication_audit.py
python3 tools/selfcheck.py
```

完整结构说明见 [principles/SCHEMA.md](principles/SCHEMA.md)，质量快照见 [QUALITY-REPORT.md](QUALITY-REPORT.md)，版本记录见 [CHANGELOG.md](CHANGELOG.md)。

## 许可证

项目汇编、组织及维护者原创内容采用 [MIT License](LICENSE)。
