---
title: "HTB ICMTC 26"
contest: "Unknown CTF"
year: "2025"
difficulty: "medium"
vuln_type: "pwn_stack"
attack_chain: "|"
key_payload: "|"
one_liner: "HTB ICMTC 26"
lesson: "|"
quality: "medium"
full_path: "Unknown CTF-HTB ICMTC 26.full.md"
meta_path: "Unknown CTF-HTB ICMTC 26.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "HTB ICMTC 26"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/N4P1x/Writeups/blob/main/HTB-ICMTC26/README.md"
wp_author: "N4P1x"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（N4P1x-Writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: N4P1x-Writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# HTB ICMTC 26

# HTB ICMTC 26

**Author:** N4P1 | **Format:** `HTB{...}`

## Challenges

### Web

| Challenge | Vulnerability | Flag |
|-----------|--------------|------|
| [Dash Rush](web/Dash%20Rush.md) | CVE-2025-29744: SQLi via pg-promise negative int formatting | `d0ubl3_d4sh_d0ubl3_th3_pr0f1t_f25b5c89cc1bb4c0c6ed4bb425702369` |

### Forensics

| Challenge | Vulnerability | Flag |
|-----------|--------------|------|
| [Roasted](forensics/Roasted.md) | Kerberos AS-REP roasting (no pre-auth) | `4uth_s3rver_r3sp0nce_r04st1ng!!_ab4562583ac4c8b9a5c2416f0127b2e7` |

### Pwn

| Challenge | Vulnerability | Flag |
|-----------|--------------|------|
| [Shell Shop](pwn/Shell%20Shop.md) | Stack buffer overflow (no canary, NX disabled) | `n0w_u_c4n_buy_4nyth1ng_u_w4nt` |

## Quick Stats

- **Total challenges:** 3
- **Categories:** Web (1), Forensics (1), Pwn (1)
