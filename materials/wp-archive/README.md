# WP 原料层

这里恢复的是旧版本中的两个 WP 原料目录：

- `legacy-1.0.0/WP汇总/`
- `legacy-1.0.0/CTF大赛WP集合/`

恢复基线：旧版本 Git 提交 `03525c6104c6f9c9a8061f05c2d045ecc31428b2`（`v1.0.0-original`）。

本目录只作为离线研究和证据追溯层，不被 MCP 默认读取，也不作为 AI 默认上下文。核心知识仍在 `principles/CORE-NODES.*` 中。

## 处理方式

```bash
python3 tools/index_wp_sources.py
python3 tools/review_wp_evidence.py
```

该命令生成：

- `SOURCE-MANIFEST.jsonl`：文件清单、哈希、格式和来源 ID；
- `principles/EVIDENCE-MAP.jsonl`：原理节点与 WP 的关系索引，并写入逐条复核决定；
- `principles/EVIDENCE-REVIEW.jsonl`：每一条关系的复核明细、依据和上下文摘要指纹；
- `SOURCE-REVIEW.jsonl`：1669 个恢复文件的扫描覆盖记录。

复核采用批量规则记录来源关系：正文共同语境可标为 `supports` 或 `variant`；结构化元数据可标为 `metadata-assisted`；只有代码或反汇编命中的关系标为 `code-assisted`；只命中文件名、图片或通用词的关系会标为 `not-supported`、`candidate-support` 或 `rejected-image-reviewed`。这些标签只服务于离线追溯和清洗，不决定核心原理是否进入发布层。

原始 WP 中的 Payload、脚本、旗标和凭据不会复制到核心原理正文。

如需重建证据关系，先运行 `index_wp_sources.py`，再运行 `review_wp_evidence.py`；后者会对每条候选关系重新判定并生成完整复核明细。
