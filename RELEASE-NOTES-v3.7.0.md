# Des-CTF-Knowledge v3.7.0

## 本次更新

- 完成发布层二次精修：2460 个节点归入 76 个具体原理族，`general.boundary` 从 139 个继续收敛到 0 个。
- 保留全部节点 ID，证据映射、关联图和 MCP 检索关系不被重编号破坏。
- 通过机制锚点重写成立条件、证据、推导和适用范围，解释字段 2460 个全部唯一；不再用同一段模板覆盖不同机制。
- 清除发布层中的 WP、Payload、来源、题目、工具调用和脚本噪声；原料与逐条证据仍保留在离线层供追溯。
- 将节点整理状态统一为 `curated`：2460 个节点均来自项目方筛选过的材料并完成原理化整理；不再要求独立来源、运行时复现或 WP 与原理一一对应。
- 保留 6991 条离线关系作为可选追溯和清洗审计，不把关系判定当作原理准入门槛。
- 新增 `tools/publication_audit.py`，可检查节点数量、原理族、边界族、字段重复、噪声、整理状态和离线关系决定。
- 重新生成 `CORE-NODES.json`、`CORE-NODES.md`、`CORE-INDEX.md`、`CORE-NODES.jsonl`、`RETRIEVAL-INDEX.json` 和 `PRINCIPLE-GRAPH.json`，并通过完整自检。

## 当前质量快照

| 指标 | 数值 |
|---|---:|
| 原理节点 | 2460 |
| 原理族 | 76 |
| 检索词 | 16812 |
| 标题重复 | 0 |
| `general.boundary` | 0 |
| 发布层工具/来源/Payload 噪声 | 0 |
| 离线追溯关系 | 6991 |

## 验证

```bash
python3 tools/quality_pass.py
python3 tools/refine_publication.py
python3 tools/build_core_index.py
python3 tools/build_core_index.py --check
python3 tools/publication_audit.py
python3 tools/selfcheck.py
```

本次更新的目标是把筛选过的材料整理成可迁移原理，不把独立来源或运行时复现设置为逐节点准入条件。适配目标环境时，仍应依据节点中的成立条件和适用范围重新判断。
