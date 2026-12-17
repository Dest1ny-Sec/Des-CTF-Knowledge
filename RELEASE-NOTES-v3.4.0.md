# Des-CTF-Knowledge v3.4.0

## 本次更新

- 检索公开中文 2025 CTF WP，并将其转化为 27 个机制候选节点。
- 经过标题清洗、重复合并和证据契约重写后，保留 25 个独立原理节点。
- 新增 AI 数据投毒与评测器替身、路径规范化、动态函数分派、JWT 算法绑定、ECDSA nonce 复用、Java 反序列化、文件多态、二维码几何恢复、USB URB 解析和跨模块 CTF 设计等机制。
- 新增 [2025 中文 WP 台账](principles/2025-CN-WP-LEDGER.md)，不保存 WP 原文、Payload、脚本、旗标或凭据。
- 当前核心库：2460 个节点，78 个原理族，17926 个检索词。

## 校验

```bash
python3 tools/import_2025_cn_wp.py
python3 tools/quality_pass.py
python3 tools/build_core_index.py
python3 tools/build_core_index.py --check
python3 tools/selfcheck.py
```
