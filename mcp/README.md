# MCP Server：原理检索网关

这是一个只面向原理层的 MCP 服务。它不读取 WP、Payload、脚本或来源文件，只加载：

- `principles/CORE-NODES.jsonl`：逐节点正文
- `principles/RETRIEVAL-INDEX.json`：字段感知倒排索引（标题、别名、观察信号、不变量、失效条件）
- `principles/PRINCIPLE-GRAPH.json`：同族、前置、因果、变体和专门化关系图

## 启动

```bash
python3 mcp/server.py
```

如需桌面客户端接入，将 `mcp/server.py` 作为 MCP stdio server 配置即可。

## 工具

| 工具 | 用途 |
|---|---|
| `search` | 按机制、成立条件、观察信号、不变量或技术关键词检索原理 |
| `read_principle` | 读取一个完整节点 |
| `related_principles` | 返回同族邻居，并附带带方向的关系；可用 `relation_type` 筛选 |
| `list_families` | 查看原理族及节点数量 |
| `health` | 检查核心库和检索层状态 |

推荐调用顺序：`search` → `read_principle` → `related_principles`。

`search` 当前返回 `retrieval_mode=field-aware-lexical` 和 `matched_fields`，表示命中了哪些语义字段。它是可复现的字段加权检索，不伪装成已部署的向量模型；后续可以在不改变节点契约的情况下接入向量或重排后端。
