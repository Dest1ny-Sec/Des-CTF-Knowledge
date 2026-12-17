# Release v3.0.0

## 原理数据库重构

本版本将仓库从“原始材料集合”改为“原理数据库”。历史 WP、Payload、脚本和旧案例不再进入发布层，知识统一沉淀为 2509 个可迁移原理节点。

每个节点固定为：

1. 案例范围
2. 成立条件
3. 原理
4. 证据与推导
5. 适用范围

## 检索层

- `CORE-NODES.jsonl`：流式节点读取
- `RETRIEVAL-INDEX.json`：倒排索引
- `PRINCIPLE-GRAPH.json`：同族关联图
- MCP：`search`、`read_principle`、`related_principles`、`list_families`、`health`

## 验证

2509 个节点、2509 个 JSONL 记录、倒排索引、关联图和 MCP 健康检查全部通过。
