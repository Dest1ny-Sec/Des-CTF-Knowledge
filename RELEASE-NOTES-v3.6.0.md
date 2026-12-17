# Des-CTF-Knowledge v3.6.0

## 本次更新

- 对恢复的 6991 条 WP—原理候选关系逐条完成批量模拟人工复核。
- 复核结果：3325 条 `confirmed`、1787 条 `confirmed-with-boundary`、1206 条 `code-assisted`、70 条 `metadata-assisted`、73 条 `insufficient-context`、523 条 `rejected`、7 条已查看但不支持的图片关系。
- 新增 `principles/EVIDENCE-REVIEW.jsonl` 和 `principles/EVIDENCE-REVIEW-REPORT.md`，保存每条关系的决定、依据、共同语境长度与上下文摘要指纹。
- 新增 `materials/wp-archive/SOURCE-REVIEW.jsonl`，覆盖全部 1669 个恢复文件；无候选映射的来源也被明确记录，不伪造支持关系。
- 核心 2460 个原理节点、MCP 默认检索层和节点置信度保持不变；WP、Payload、脚本仍只存在于离线原料层。
- 修复不成对反引号导致的正文跨段误删，增加结构化元数据与代码辅助证据的第二轮判定；代码辅助关系保持低强度。
- 对 7 条图片关系完成逐图查看并明确判定为不支持，避免把图片文件名误当作技术证据。

## 复核边界

这是一套可重跑的批量模拟人工文本复核，不等同于目标环境漏洞复现。`confirmed` 表示 WP 正文可以作为原理节点的证据候选；要升级节点置信度，仍需独立复现或第二来源交叉验证。

```bash
python3 tools/review_wp_evidence.py
python3 tools/selfcheck.py
```
