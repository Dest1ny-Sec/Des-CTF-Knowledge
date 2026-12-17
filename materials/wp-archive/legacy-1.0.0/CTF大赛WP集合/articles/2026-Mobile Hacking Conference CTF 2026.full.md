---
title: "Mobile Hacking Conference CTF 2026"
contest: "2026"
year: "2026"
difficulty: "medium"
vuln_type: "pwn_rop"
tags:
  - "Coverage"
  - "Android"
attack_chain: "|"
key_payload: "|"
one_liner: "Mobile Hacking Conference CTF 2026"
lesson: "|"
quality: "medium"
full_path: "2026-Mobile Hacking Conference CTF 2026.full.md"
meta_path: "2026-Mobile Hacking Conference CTF 2026.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Mobile Hacking Conference CTF 2026"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/deriv-security/ctf-writeups/blob/main/2026/Mobile-Hacking-Conference-CTF/README.md"
wp_author: "Deriv Security Team"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（deriv-security-ctf-writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: deriv-security-ctf-writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Mobile Hacking Conference CTF 2026

# Mobile Hacking Conference CTF 2026

<img src="banner.png" alt="Mobile Hacking Conference CTF" width="600">

## Competition Overview

The Mobile Hacking Conference CTF is a live mobile security CTF organized by **Mobile Hacking Lab**, held during the Mobile Hacking Conference. Participants required access to Hacking Labs with integrated Android and iOS devices to interact with challenges.

**Website:** https://mhl.ctfd.io/

## Competition Details

- **Organizer:** Mobile Hacking Lab
- **Dates:** March 3–4, 2026
- **Format:** Live CTF during the Mobile Hacking Conference
- **Platform:** mhl.ctfd.io (challenges) + mobilehackinglab.com (lab device access)
- **Focus:** Mobile Security (Android & iOS)

## Prizes

| Place | Prize | Value |
|-------|-------|-------|
| 1st | Android Userland + Kernel Fuzzing and Exploitation Bundle | €4,574 |
| 2nd | Advanced Android Hacking Course | €750 |
| 3rd | CAPT + CIPT AppSec Bundle | €460 |

## Our Performance

<img src="scoreboard.png" alt="dark_warlord14 scoreboard" width="600">

| Field | Details |
|-------|---------|
| **Username** | dark_warlord14 |
| **Final Rank** | 28th place |
| **Score** | 40 points |
| **Solve Rate** | 75% solves, 25% fails |
| **Category Coverage** | Android (100%) |

## Writeups

### Android

| Challenge | Points | Vulnerability | Flag |
|-----------|--------|---------------|------|
| [DreamForge AI](android/DreamForge-AI/README.md) | 10 | Client-side prompt guard bypass + prompt injection | `MHC{v01c3_byp4ss_pr0mpt_1nj3ct}` |
| [NoSQolarly](android/NoSQolarly/README.md) | 10 | N1QL injection + AI prompt injection | `MHC{4ll_dbs_bl33d_th3_s4m3}` |
| [KYC Me If You Can](android/KYC-Me-If-You-Can/README.md) | 20 | Hardcoded JWT secret + FaceNet model extraction + OSINT photo crop bypass | `MHC{d33pf4k3_kyc_pwn3d_mhl}` |
