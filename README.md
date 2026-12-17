<p align="center">
  <img src="assets/readme/hero.gif" alt="Des-CTF-Knowledge：从案例中提炼原理，让思路能够迁移" width="100%">
</p>

<h1 align="center">Des-CTF-Knowledge</h1>

### 原理优先的 CTF 知识库

面向 CTF 学习、出题研究和 AI Agent 检索。项目把 WP、题解和实战材料中的可迁移机制抽出来，整理成“成立条件 → 原理 → 证据与推导 → 适用范围”的结构，让使用者面对新题时先理解边界，再推导验证路径。

<p align="center">
  <img src="https://img.shields.io/badge/CTF-principle--first-0f172a?style=flat-square" alt="principle-first CTF knowledge base">
  <img src="https://img.shields.io/badge/nodes-2511-0891b2?style=flat-square" alt="2511 principle nodes">
  <img src="https://img.shields.io/badge/families-76-7c3aed?style=flat-square" alt="76 mechanism families">
  <img src="https://img.shields.io/badge/relations-13165-f59e0b?style=flat-square" alt="13165 directed relations">
  <img src="https://img.shields.io/badge/retrieval-field--aware-059669?style=flat-square" alt="field-aware retrieval">
</p>

<p align="center">
  <a href="#怎么使用">怎么使用</a> ·
  <a href="#核心思路">核心思路</a> ·
  <a href="#文件地图">文件地图</a> ·
  <a href="#真实架构">真实架构</a>
</p>

> 公开层不是 WP 文件夹，也不是 Payload 字典。原始材料只负责提供案例线索，发布层只保留可以迁移、检索和重新验证的原理。

## 这是什么

知识库的最小单位是一个机制节点。每个节点回答五个问题：

1. **案例范围**：这个机制覆盖什么边界，和哪些相邻机制不同。
2. **成立条件**：输入、状态、权限、版本或解析前提是什么。
3. **原理**：输入如何改变状态，为什么会产生结果。
4. **证据与推导**：观察哪些信号，按什么顺序排除错误解释。
5. **适用范围**：哪些环境可以迁移，哪些条件缺失时不成立。

机器读取层还为每个节点提供 `ontology`、`observables`、`invariants`、`failure_modes`、`derivation_steps` 和 `retrieval_summary`。

## 怎么使用

### 1. 直接阅读

从 [原理索引](principles/CORE-INDEX.md) 选择原理族，或在 [CORE-NODES.md](principles/CORE-NODES.md) 中按标题搜索。推荐阅读顺序是：

```text
题面/现象
  → 输入形态、解析阶段、状态变化、权限边界
  → 成立条件
  → 原理与观察信号
  → 证据与推导
  → 适用范围与不适用条件
```

### 2. 给 Agent 接入 MCP

仓库提供一个只读的 MCP stdio 服务，启动方式：

```bash
cd Des-CTF-Knowledge
python3 mcp/server.py
```

将 `mcp/server.py` 配置为 MCP 客户端的 stdio server 后，使用以下工具：

| 工具 | 用途 |
|---|---|
| `search` | 按机制、现象、成立条件、观察信号或技术关键词检索 |
| `read_principle` | 读取一个完整的五段式原理节点 |
| `related_principles` | 沿前置、因果、变体和专门化关系扩展 |
| `list_families` | 查看原理族和节点数量 |
| `health` | 检查核心数据、索引和关系图是否一致 |

推荐调用顺序：

```text
search(query, family?)
  → read_principle(node_id)
  → related_principles(node_id, relation_type?)
  → 按 conditions / invariants / not_applicable_when 重新验证
```

### 3. 给程序读取

- 需要完整结构时读 `principles/CORE-NODES.json`。
- 需要流式处理时读 `principles/CORE-NODES.jsonl`，一行一个节点。
- 需要快速召回时读 `principles/RETRIEVAL-INDEX.json`。
- 需要关系扩展时读 `principles/PRINCIPLE-GRAPH.json`。

## 核心思路

### 从“案例”转成“机制”

原始 WP 可能描述一个具体题目、版本和脚本，但真正可复用的是其中的边界关系：

```text
输入
  → 解析/转换
  → 状态或信任边界变化
  → 可观察结果
  → 重新验证适用范围
```

因此，知识库不把固定地址、密钥、Payload、题目名称或一次性脚本当作节点正文，而是把它们背后的解析差异、状态机、权限绑定、类型混淆和跨层边界转换抽出来。

### 从“关键词命中”转成“条件推理”

索引按字段加权：标题和别名用于定位，摘要、观察信号、不变量、成立条件和失效条件用于排序。关系图再把节点连接成前置、因果、变体和专门化路径。

### 从“照抄答案”转成“迁移验证”

Agent 先判断条件是否满足，再读取原理和推导，最后用 `not_applicable_when` 排除错误迁移。这样面对新版本、新框架或新题型时，输出的是验证思路，而不是复述某篇 WP。

## 希望达到的效果

| 使用者 | 直接收益 |
|---|---|
| CTF 学习者 | 看到现象后能定位机制，不必从几千篇题解中反复翻找 |
| 出题人 | 可以按边界、状态和反 AI 设计组织题目，而不是堆叠固定 Payload |
| AI Agent | 先检索条件和信号，再沿关系图推导，减少案例词和脚本噪声 |
| 研究者 | 用统一字段比较同一机制在 Web、Binary、Crypto、Reverse 和协议中的变体 |

## 当前数据

| 指标 | 当前值 |
|---|---:|
| 原理节点 | **2511** |
| 原理族 | **76** |
| 字段检索词 | **3375** |
| 有向关系边 | **13165** |
| 机器语义字段完整度 | **2511 / 2511** |
| `general.boundary` | **0** |
| 原始 WP / Payload 进入公开树 | **否** |

## 真实架构

架构图中的数字和文件路径都来自当前发布层。原始 WP、脚本和附件不在公开树中，只在仓库外的导入流程中参与抽象。

```mermaid
flowchart LR
  A["A · 仓库外材料<br/>WP / 题解"] --> B["B · 原理整理<br/>条件 · 机制 · 推导 · 范围"]
  B --> C["C · 原理节点<br/>Markdown / JSONL"]
  C --> D["D · 检索索引<br/>字段加权"]
  C --> E["E · 关系图<br/>前置 / 因果 / 变体"]
  D --> F["F · MCP / 阅读者"]
  E --> F
  classDef source fill:#f4f6f8,stroke:#687985,color:#202d35
  classDef process fill:#e6f3f1,stroke:#43877c,color:#183a35
  classDef data fill:#eaf0f8,stroke:#557aa0,color:#1b3652
  classDef output fill:#fbf1e6,stroke:#b28555,color:#50391f
  class A source
  class B process
  class C,D,E data
  class F output
```

图中表示整理与读取流程；关系边是检索导航建议，不能单独证明因果关系。

<p align="center">
  <img src="assets/readme/architecture-text.svg" width="100%" alt="Des-CTF-Knowledge 原理优先真实数据架构图">
</p>

## 人和 Agent 的读取路径

<p align="center">
  <img src="assets/readme/retrieval-flow-text.svg" width="100%" alt="从观察到原理验证的人和 Agent 读取路径图">
</p>

## 文件地图

### 公开知识层

| 路径 | 作用 |
|---|---|
| `principles/CORE-NODES.md` | 面向人的五段式原理正文 |
| `principles/CORE-NODES.json` | 完整结构化节点，适合一次性加载 |
| `principles/CORE-NODES.jsonl` | 一行一个节点，适合流式读取 |
| `principles/CORE-INDEX.md` | 原理族、字段和阅读入口索引 |
| `principles/RETRIEVAL-INDEX.json` | 字段感知倒排索引 |
| `principles/PRINCIPLE-GRAPH.json` | 前置、因果、变体、专门化关系图 |
| `principles/SCHEMA.md` | 节点字段、关系类型和检索契约 |
| `principles/EPN.md` | 跨节点的共性边界和复用提醒 |

### Agent 与维护层

| 路径 | 作用 |
|---|---|
| `mcp/server.py` | MCP stdio 检索网关 |
| `mcp/README.md` | MCP 启动和工具说明 |
| `AI-SEARCH-INDEX.md` | Agent 检索顺序和字段说明 |
| `SKILL.md` | 原理优先的 Agent 使用约束 |
| `materials/README.md` | 原始材料不进入公开树的边界说明 |

### 质量与构建层

| 路径 | 作用 |
|---|---|
| `tools/rewrite_principles_v4.py` | 将导入节点重写为机制化正文和机器字段 |
| `tools/refine_publication.py` | 发布层归类、清洗和字段补全入口 |
| `tools/build_core_index.py` | 构建检索索引与关系图 |
| `tools/publication_audit.py` | 检查重复、噪声、边界族和关系图 |
| `tools/selfcheck.py` | 检查 JSON、JSONL、索引、图和 MCP 一致性 |
| `QUALITY-REPORT.md` | 当前数据质量快照和校验结果 |
| `.github/workflows/knowledge-ci.yml` | 提交后的自动校验 |

### 视觉与许可

| 路径 | 作用 |
|---|---|
| `assets/readme/architecture-text.svg` | 带文字的真实数据架构图 |
| `assets/readme/architecture-text@2x.png` | 架构图 PNG 备用格式 |
| `assets/readme/retrieval-flow-text.svg` | 带文字的读取流程图 |
| `assets/readme/retrieval-flow-text@2x.png` | 读取流程图 PNG 备用格式 |
| `LICENSE` | 项目许可证 |
| `LICENSE.notice` | 汇编与来源说明 |

## 公开边界

- 不提交 WP 原文、Payload、脚本、附件、旗标、密钥或题目结果。
- 不要求一个原理节点与一篇 WP 一一对应；多篇材料可以共同抽象出一个节点。
- 节点只描述机制和边界，不承诺固定地址、版本、过滤细节或字符串可以直接复用。
- 所有目标环境都必须重新确认成立条件、观察信号、不变量和失效模式。

## 本地校验

```bash
python3 tools/publication_audit.py
python3 tools/selfcheck.py
```

## 许可证

项目汇编、组织及维护者原创内容采用 [MIT License](LICENSE)。
