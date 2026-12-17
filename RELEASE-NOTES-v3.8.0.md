# Des-CTF-Knowledge v3.8.0

## 本次更新

- 从 2026 年公开中文赛事题解、公众号转载和官方开源题解继续抽象机制，覆盖 LitCTF、御网杯、强网杯、HGAME、钓鱼城杯、山城杯、PolarCTF、破阵·巅峰、CPCTF 和山东省职业技能赛等材料。
- 新增 51 条 2026 机制草稿，去重后新增 20 个核心原理节点；核心库由 2491 个扩展到 2511 个，仍归入 76 个原理族。
- 新增环上求逆、鲁棒代数拟合、有理函数错误定位、低位长度检查错位、两阶段状态迁移、生命周期 UAF、初始化自解密、VM 符号执行、重复密钥周期、字体语义、模数复用和业务不变量等可迁移原理。
- 将关联图升级为 schema v2：保留 `related` 兼容层，同时新增 `prerequisite`、`causal`、`variant` 三类带方向关系，共 13113 条关系边。
- 继续差异化成立条件、证据、推导和适用范围：五类发布字段均达到 2511/2511 唯一，并用语义区分锚点避免重复模板。
- 修正 2026 增量重复导入的 ID 压缩问题，并让导入脚本按规范化标题去重，避免再次生成分支重复节点。

## 当前质量快照

| 指标 | 数值 |
|---|---:|
| 原理节点 | 2511 |
| 原理族 | 76 |
| 检索词 | 17466 |
| 标题重复 | 0 |
| `general.boundary` | 0 |
| 发布层工具/来源/Payload 噪声 | 0 |
| 关系边 | 13113 |
| 关系类型 | `prerequisite` / `causal` / `variant` |
| 节点整理状态 | 2511 `curated` |

## 验证

```bash
python3 tools/import_2026_wp_principles.py
python3 tools/refine_publication.py
python3 tools/build_core_index.py
python3 tools/build_core_index.py --check
python3 tools/publication_audit.py
python3 tools/selfcheck.py
```

本版本继续坚持原理优先：公开题解只作为筛选和抽象材料，正文不复制题面、Payload、脚本、旗标或凭据；来源链接和导入边界只保留在研究台账。
