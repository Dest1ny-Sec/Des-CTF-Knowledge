# 2026 中文赛事增量

这里保存从 2026 年公开中文赛事题解、公众号转载和官方开源仓库中抽出的机制草稿。当前有 51 条原理候选，统一字段为：

- 案例范围
- 成立条件
- 原理
- 证据与推导
- 适用范围

该目录不是正文，也不保存题解原文、Payload、脚本、旗标或附件。导入时由 `tools/import_2026_wp_principles.py` 合并到核心库，再由 `tools/refine_publication.py` 统一术语、标题和契约表达。公开出处与检索边界记录在 [2026-RESEARCH-LEDGER.md](../../principles/2026-RESEARCH-LEDGER.md)。

## 导入流程

```bash
PYTHONDONTWRITEBYTECODE=1 python3 tools/import_2026_wp_principles.py
PYTHONDONTWRITEBYTECODE=1 python3 tools/refine_publication.py
PYTHONDONTWRITEBYTECODE=1 python3 tools/build_core_index.py
```

原理与单篇 WP 不一一绑定；WP 只作为筛选和抽象材料，核心层只保留可迁移机制。
