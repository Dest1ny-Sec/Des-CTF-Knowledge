# EPN：原理关联网络

EPN 不再记录案例来源，而是记录原理节点之间的可迁移关系。机器关系存放在 [PRINCIPLE-GRAPH.json](PRINCIPLE-GRAPH.json)，人工阅读时从节点 ID 进入相邻机制。当前图包含同族检索兼容层和带方向的关系边，关系边是从正文契约推断出的导航建议，不替代节点自身判断。

## 关系含义

- `prerequisite`：`from` 是建议先读的输入、状态或边界观察，`to` 是依赖它的下游机制。
- `causal`：`from` 是可能的状态原因，`to` 是正文中描述的结果或跨层影响。
- `variant`：同一原理族内共享机制词，但实现、边界或适用条件不同。
- `related`：旧版同族相邻检索字段，保留用于兼容已有客户端。

## 使用方式

```text
search("现象或条件")
  → read_principle("principle-XXXX")
  → related_principles("principle-XXXX")
```

关联图只用于扩展候选，不替代节点自身的成立条件和适用范围判断。图中的 `reason` 和 `weight` 用于解释为何推荐该边，不是独立证据等级。
