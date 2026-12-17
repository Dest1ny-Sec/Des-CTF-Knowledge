# 知识库质量报告

更新时间：2026-12-17

## 当前发布层

本报告的当前发布层以 3.10.0 语言重构为准：节点 ID 和数量保持不变，正文从模板化契约改为机制化表达；旧版本记录仍保留在下方历史条目中。

| 指标 | 数值 |
|---|---:|
| 独立原理节点 | 2511 |
| 原理族 | 76 |
| 检索词 | 3375 |
| 字段感知检索索引版本 | 4 |
| 成立条件字段唯一值 | 2511 |
| 证据字段唯一值 | 2511 |
| 推导字段唯一值 | 2511 |
| 适用范围字段唯一值 | 2511 |
| `ontology` 完整节点 | 2511 |
| `observables` 完整节点 | 2511 |
| `invariants` 完整节点 | 2511 |
| `failure_modes` 完整节点 | 2511 |
| `not_applicable_when` 完整节点 | 2511 |
| `retrieval_summary` 完整节点 | 2511 |
| 原理解释重复 | 0 |
| 标题重复 | 0 |
| `general.boundary` 节点 | 0 |
| 核心正文层中的原始 WP / Payload / 脚本 | 0 |
| 节点整理状态 | 2511 `curated` |
| 恢复的离线 WP 原料文件 | 1669 |
| 离线 WP—原理追溯关系 | 6991 |
| `confirmed` 关系 | 3325 |
| `confirmed-with-boundary` 关系 | 1787 |
| `code-assisted` 关系 | 1206 |
| `metadata-assisted` 关系 | 70 |
| `insufficient-context` 关系 | 73 |
| `rejected` 关系 | 523 |
| 已查看但不支持的图片关系 | 7 |
| 关联图关系边 | 13165 |
| 关联图关系类型 | 4（`prerequisite` / `causal` / `variant` / `specializes`） |

## 3.10.0 语言重构

- 2511 个节点全部重新生成五段式正文，标题优先描述机制和边界，不再保留题名、工具名、固定参数或 Payload 片段。
- 成立条件、证据、推导和适用范围都包含节点自身的观察信号或机制标题，避免用同一段泛化契约覆盖不同节点。
- README 只保留两张带文字的 SVG：一张解释真实数据架构，一张解释人和 Agent 的读取路径；旧 PNG、GIF 和无文字装饰图已移除。
- `general.boundary`、节点 ID、机器字段和离线追溯关系保持稳定，便于已有 MCP 客户端继续读取；重建后的索引包含 3375 个词和 13165 条关系边。

## 本轮处理

- 从 2605 个导入节点中合并 170 个真正重复或近重复节点。
- 第一阶段将宽泛 `general.boundary` 从 438 个收敛到 139 个；本轮发布层精修再按可观察机制细分，最终收敛到 0 个。
- 新增 27 个 2025 中文 CTF WP 机制候选，质量清洗后保留 25 个独立节点。
- 从旧版 `Des-CTF-Knowledge-1.0.0` 只恢复 `WP汇总` 与 `CTF大赛WP集合` 两个原料目录，共 1669 个文件；未恢复旧索引、脚本、README 或工具目录。
- 对 6991 条候选关系完成批量结构检查：3325 条 `confirmed`、1787 条 `confirmed-with-boundary`、1206 条 `code-assisted`、70 条 `metadata-assisted`、73 条 `insufficient-context`、523 条 `rejected`、7 条已查看但不支持的图片关系；这些决定只用于离线追溯，不决定原理是否进入发布层。
- 修复 Markdown 单反引号导致的跨段误删，并增加结构化元数据与代码辅助证据的第二轮判定；代码辅助关系保持低强度，不等同于原理正文证明。
- 为 1669 个恢复文件生成扫描覆盖记录，未建立候选映射的文件也单独标记为 `scanned-no-candidate-map`，不伪造支持关系。
- 保留不同内存布局、密码关系、解析阶段和协议状态的独立描述，不用宽泛模板强行合并。
- 将成立条件按 Web、Binary、Crypto、Reverse、协议、AI、链上、供应链、取证和编码等机制族重新生成。
- 将证据与推导统一为可验证契约：要求记录输入、状态、边界、对照样本和失效条件；这描述的是如何使用原理，不要求用户再次复现 WP。
- 清除 WP、Payload、旗标、脚本调用、题目标签和来源噪声；研究出处仅保留在导入台账，不进入默认检索层。
- 新增发布层精修：按可观察机制重新细分剩余边界节点，最终将 `general.boundary` 收敛到 0 个；保留节点 ID，避免证据映射失效。
- 为每个节点生成机制锚点，降低成立条件、证据、推导和适用范围的重复；最终正文 2511 个解释全部唯一。
- 将节点状态改为 `curated`：2511 个节点均来自项目方筛选过的材料，并已完成机制化整理。WP 映射仅是可选的来源追溯层，不再把“未绑定某条关系”误判为不可信。
- 增加 `tools/publication_audit.py`，可重复检查节点数量、边界族、重复、噪声、整理状态和离线关系决定。
- 继续收集 2026 中文赛事、公众号转载和官方题解：LitCTF、御网杯、强网杯、HGAME、钓鱼城杯、山城杯、PolarCTF、破阵·巅峰、CPCTF、山东省职业技能赛等；将新增材料整理为 51 条机制候选，最终新增 20 个去重节点。
- 新增 `materials/2026-wp-intake/` 增量层，只保存原创原理草稿和导入说明；公开链接留在研究台账，原文、脚本、Payload 和旗标不进入正文。
- 将关联图从同族相邻检索扩展为带方向的 `prerequisite`、`causal`、`variant` 关系，并保留旧 `related` 字段兼容已有客户端。
- 通过机制锚点和语义区分锚点进一步差异化成立条件、证据、推导和适用范围；四类契约字段与解释字段均达到 2511/2511 唯一。
- 按“原理节点 + 机器语义层 + 稀疏关系图 + 材料追溯层”重新固定结构：每个节点增加 `ontology`、`observables`、`invariants`、`failure_modes`、`not_applicable_when` 和 `retrieval_summary`，人类 Markdown 仍只保留五段正文。
- 将倒排索引升级为 schema v4 的字段感知检索：标题与别名优先，其次是摘要、观察信号、不变量、成立条件、失效条件和适用范围；MCP 明确返回命中的字段与检索模式。
- 将关系图升级为 schema v3，增加从通用机制到具体边界的 `specializes` 关系；关系图当前 13161 条边，仍保留旧 `related` 兼容层。
- 最后一轮检索优化：机器别名不再重复收录完整案例标题；对实现标识、函数名和平台名生成语义锚点，并将标题、摘要、观察信号、不变量和失效条件的权重固化到索引，降低案例词对检索排序的干扰。

## 整理状态说明

- `curated`：来自项目方筛选过的 WP、Payload 和研究材料，已被压缩为原理、成立条件、边界和适配提醒。
- `EVIDENCE-MAP.jsonl` 与 `EVIDENCE-REVIEW.jsonl`：只提供离线来源追溯和清洗审计，不是逐节点准入条件，也不要求每个原理一一对应某篇 WP。

## 发布前校验

```bash
python3 tools/quality_pass.py
python3 tools/refine_publication.py
python3 tools/build_core_index.py
python3 tools/build_core_index.py --check
python3 tools/publication_audit.py
python3 tools/selfcheck.py
```

`quality_pass.py` 负责第一轮清洗；`refine_publication.py` 负责发布层的机制归类、机器语义字段和整理状态；`build_core_index.py` 生成字段感知检索与关系图；后续命令只消费精修后的核心层。
