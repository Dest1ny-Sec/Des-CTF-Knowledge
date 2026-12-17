# CTF 原理数据库

这里是仓库的公开知识正文层：2511 个机制节点，归入 76 个原理族。每个节点都按“案例范围、成立条件、原理、证据与推导、适用范围”表达，避免把 WP、Payload、脚本或题目结果直接当成知识。

## 读取顺序

1. `RETRIEVAL-INDEX.json`：按标题、别名、成立条件、观察信号和失效条件定位候选节点。
2. `CORE-NODES.jsonl`：机器流式读取，一行一个完整节点。
3. `CORE-NODES.json`：完整结构化导出。
4. `CORE-NODES.md`：人类阅读的五段式正文。
5. `PRINCIPLE-GRAPH.json`：沿前置、因果、变体和专门化关系扩展。
6. `SCHEMA.md`：节点、关系图和检索层的契约。

## 节点契约

公开正文只回答五个问题：

- **案例范围**：这个机制在哪个边界内讨论。
- **成立条件**：哪些输入、状态、权限或解析前提必须同时存在。
- **原理**：状态为何会沿该路径变化。
- **证据与推导**：观察什么、怎样做最小对照、如何排除替代解释。
- **适用范围**：可以迁移到哪里，哪些条件下必须停止迁移。

机器字段把同一关系拆成 `observables`、`invariants`、`failure_modes`、`derivation_steps`、`applicable_when` 和 `not_applicable_when`，用于检索和 Agent 推理，不是另一份 WP。

## 材料与正文的边界

公开仓库不提交 WP 原文、附件、Payload、脚本或逐条来源映射。原始材料只在仓库外临时用于抽象、去重和审计；默认 MCP 只加载核心节点、字段索引和关系图。一个原理可以由多篇材料共同形成，也不要求一个节点与一篇 WP 一一对应。

## 生成与校验

```bash
python3 tools/rewrite_principles_v4.py
python3 tools/build_core_index.py
python3 tools/build_core_index.py --check
python3 tools/publication_audit.py
python3 tools/selfcheck.py
```

`rewrite_principles_v4.py` 负责把材料线索重写为机制语言；`build_core_index.py` 负责生成字段感知索引和关系图；审计与自检只检查发布层结构，不把来源映射当成节点准入条件。
