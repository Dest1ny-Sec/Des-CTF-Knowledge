# 原理知识库结构

本库采用“原理节点 + 机制关系图 + 可选材料追溯”的分层结构。正文面向人阅读，机器字段面向检索和推理；两者描述的是同一原理，不保存固定 Payload。

## 1. 原理节点

`CORE-NODES.jsonl` 中每行是一个独立的机制节点。节点保留五段稳定正文：

| 字段 | 用途 |
|---|---|
| `scope` | 原理的案例边界和机制族 |
| `conditions` | 输入、状态、权限、版本等成立前提 |
| `explanation` | 可迁移的底层关系 |
| `evidence` / `derivation` | 观察信号、验证顺序和推导方式 |
| `applicability` | 可迁移范围和重新验证要求 |

同时提供机器语义层：

| 字段 | 用途 |
|---|---|
| `ontology` | `domain`、`family`、`level` 和检索别名 |
| `preconditions` | `conditions` 的机器读取别名 |
| `observables` | 应优先寻找的信号、状态和边界差异 |
| `invariants` | 变体之间必须保持的关键不变量 |
| `mechanism` | `explanation` 的机器读取别名 |
| `derivation_steps` | 从观察到验证的最小推导序列 |
| `failure_modes` | 哪些反例会使原理失效 |
| `applicable_when` / `not_applicable_when` | 迁移和排除条件 |
| `retrieval_summary` | 一行检索摘要，便于 Agent 先筛选再读全文 |

人类 Markdown 仍只展示五段正文，避免阅读层被机器元数据和原始材料淹没。

## 2. 关系图

`PRINCIPLE-GRAPH.json` 是导航图，不是漏洞证明。节点自身的成立条件优先于图上的推荐边。

- `prerequisite`：先观察或确认的输入、状态、身份或边界。
- `causal`：可能的状态原因到结果或跨层影响。
- `variant`：同一机制族内的边界或实现变体。
- `specializes`：较短的通用机制到增加具体限定的专门化节点。

图采用稀疏、有方向的边，并保留 `weight` 与 `reason`，方便 Agent 解释为什么扩展到下一个节点。

## 3. 检索顺序

默认 MCP 使用字段感知的词法检索：标题和别名优先，其次是摘要、观察信号、不变量、成立条件和失效条件。命中后按以下顺序读取：

```text
search(query, family?)
  → read_principle(node_id)
  → related_principles(node_id, relation_type?)
  → 按 not_applicable_when 排除错误迁移
  → 按 conditions / invariants 重新验证目标环境
```

当前索引是可复现的字段感知词法层，没有把“存在向量模型”伪装成实现。后续如接入向量或重排服务，只需替换检索后端，不改变节点和关系图契约。

## 4. 导入边界

公开发布树不承载 WP、题解、附件、Payload、脚本或逐条来源映射。原始材料只在仓库外临时参与导入、抽象和复核；发布层只保留结构化原理、字段索引和关系图，也不要求一个原理节点与一篇 WP 一一对应。
