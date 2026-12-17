# CTF 原理检索 Skill

## 定位

这是一个原理优先的 CTF 知识库。Agent 必须从可观察信号、成立条件、状态变化和信任边界出发，再推导目标环境中的验证路径。公开仓库不提供 WP 原文、Payload 字典或脚本速查入口。

## 默认读取顺序

1. 使用 `principles/RETRIEVAL-INDEX.json` 或 MCP `search` 定位机制节点。
2. 使用 `principles/CORE-NODES.jsonl` 或 MCP `read_principle` 读取完整五段式原理。
3. 使用 `principles/PRINCIPLE-GRAPH.json` 或 MCP `related_principles` 扩展前置、因果、变体和专门化关系。
4. 依据 `conditions`、`invariants` 和 `not_applicable_when` 重新判断目标环境是否成立。

## 推理流程

1. 将题面转换为输入形态、解析阶段、状态变化和权限边界四类信号。
2. 先检索机制和现象，再检索具体技术名；不要把案例标题当作原理。
3. 先读成立条件，再读原理、证据与推导，最后检查适用范围和失败模式。
4. 需要扩展时沿关系类型读取相邻节点，并说明扩展原因。
5. 输出可迁移的验证思路，不复述固定 Payload、旗标、密钥或脚本。

## 约束

- 不引用已移除的根目录旧专题文件、WP 目录或 Payload 速查表。
- 不把某个题目、工具、字符串或一次性地址作为原理成立证明。
- 所有目标环境的版本、解析器、权限和过滤差异都必须重新确认。
