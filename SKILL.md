# Des-CTF-Knowledge Agent Skill

## 定位

这是一个原理优先的安全研究知识库。Agent 应从可观察信号、成立条件、状态变化和信任边界出发，再推导目标环境中的验证路径。

## 默认入口

第一层：`principles/RETRIEVAL-INDEX.json`，定位关键词与原理族（2511 个节点）。

第二层：`principles/CORE-NODES.jsonl` 或 MCP `read_principle`，读取完整节点。

第三层：`principles/PRINCIPLE-GRAPH.json` 或 MCP `related_principles`，扩展同族、前置、因果和变体机制。

## Agent 工作流

1. 把题面转成四类信号：输入形态、处理/解析阶段、状态变化、权限边界。
2. 用信号组合检索，不要只用漏洞名称检索。
3. 先检查节点的成立条件；任一关键条件缺失时，降低该节点的优先级。
4. 阅读原理和证据推导，提炼可验证的中间状态。
5. 沿关联节点寻找等价机制，而不是复制某个固定构造。
6. 用适用范围重新判断版本、配置、架构和权限差异。

## MCP 调用

```text
search(query, family?)
read_principle(node_id)
related_principles(node_id)
list_families()
health()
```

## 输出要求

回答时优先给出：成立条件、机制解释、证据如何验证、适用边界和下一步观测。不要把固定字符串、地址、密钥或题目结果当作通用知识。
