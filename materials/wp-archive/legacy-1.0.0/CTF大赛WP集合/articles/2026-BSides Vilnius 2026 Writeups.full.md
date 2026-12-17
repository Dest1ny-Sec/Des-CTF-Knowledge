---
title: "BSides Vilnius 2026 Writeups"
contest: "2026"
year: "2026"
difficulty: "medium"
vuln_type: "crypto_rsa"
attack_chain: "|"
key_payload: "|"
one_liner: "BSides Vilnius 2026 Writeups"
lesson: "|"
quality: "medium"
full_path: "2026-BSides Vilnius 2026 Writeups.full.md"
meta_path: "2026-BSides Vilnius 2026 Writeups.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "BSides Vilnius 2026 Writeups"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/ZebaLive/ctf-writeups/blob/main/docs/2026/bsides-vilnius/README.md"
wp_author: "ZebaLive"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（ZebaLive-ctf-writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: ZebaLive-ctf-writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# BSides Vilnius 2026 Writeups

---
title: "BSides Vilnius 2026 CTF Writeups - Selected Solutions"
description: "Selected writeups from BSides Vilnius 2026 CTF: scriptless CSS font exfiltration into an AWS cloud chain, a Dahua PTZ camera QR recovery, a buffer-overflow container escape, a hostname-gated PE reverse, and a shared-prime RSA TLS decrypt."
---

# BSides Vilnius 2026 Writeups

A selection of my writeups from the **BSides Vilnius 2026** CTF, spanning web, pwn, reverse, and crypto.

## Challenges

### Web Exploitation

- **[BSides Nail Salon](web/nail-salon/writeup.md)** (Hard) — Scriptless CSS `@font-face`/`unicode-range` token exfiltration chained into an AWS confused-deputy → Secrets Manager → EKS → Kyverno apiCall leak → IRSA → CloudFront OAC cross-account S3 read.
- **[Operation (DroneOps PTZ Camera)](web/operation/writeup.md)** (Medium) — Crack a Dahua camera password from an MD5 value, remove a privacy mask via the config API, and beat IR night-grain by frame-averaging to decode a hidden QR.

### Binary Exploitation (Pwn)

- **[BOF2root](pwn/bof2root/writeup.md)** (Medium) — Source-port-53 ACL bypass, a `jmp rsp` stack overflow into an executable stack, then a Docker-socket container escape to read the host.

### Reverse Engineering

- **[Ticket4Free](reverse/ticket4free/writeup.md)** (Medium) — Invert a hostname-gated Windows PE's byte transform to recover the accepted computer name and decode the flag, verified under Wine.

### Cryptography

- **[S3cur3](crypto/s3cur3/writeup.md)** (Medium) — A shared-prime RSA `gcd` factor recovers the server key, which decrypts a captured TLS 1.2 RSA session to reveal the flag.
