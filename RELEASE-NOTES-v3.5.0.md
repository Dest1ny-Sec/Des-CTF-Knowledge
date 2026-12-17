# Des-CTF-Knowledge v3.5.0

## 本次更新

- 从本地旧版本 `Des-CTF-Knowledge-1.0.0` 恢复两个 WP 原料目录：`WP汇总` 与 `CTF大赛WP集合`。
- 恢复文件共 1669 个；旧版工具、脚本、README、索引和其他目录没有恢复。
- 新增来源清单 `materials/wp-archive/SOURCE-MANIFEST.jsonl`，记录路径、格式、大小和 SHA-256。
- 新增 `principles/EVIDENCE-MAP.jsonl`，建立 6991 条候选 WP—原理关系。
- 初始候选关系已在 3.6.0 中完成逐条批量模拟人工复核；详见 `principles/EVIDENCE-REVIEW.jsonl` 和 `principles/EVIDENCE-REVIEW-REPORT.md`。

## 设计边界

WP 是离线证据材料，原理节点是 AI 默认读取层。WP 中的 Payload、脚本、旗标和凭据不进入核心正文。

```bash
python3 tools/index_wp_sources.py
python3 tools/quality_pass.py
python3 tools/build_core_index.py --check
python3 tools/selfcheck.py
```
