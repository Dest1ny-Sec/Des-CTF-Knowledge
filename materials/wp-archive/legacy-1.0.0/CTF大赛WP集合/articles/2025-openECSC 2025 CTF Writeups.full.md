---
title: "openECSC 2025 CTF Writeups"
contest: "2025"
year: "2025"
difficulty: "medium"
vuln_type: "pwn_rop"
attack_chain: "|"
key_payload: "|"
one_liner: "openECSC 2025 CTF Writeups"
lesson: "|"
quality: "medium"
full_path: "2025-openECSC 2025 CTF Writeups.full.md"
meta_path: "2025-openECSC 2025 CTF Writeups.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "openECSC 2025 CTF Writeups"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/ZebaLive/ctf-writeups/blob/main/docs/2025/openecsc/README.md"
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

# openECSC 2025 CTF Writeups

---
title: "openECSC 2025 CTF Writeups - 14th Place Individual Solutions"
description: "Comprehensive writeups from openECSC 2025 CTF competition. 21 challenges solved including web exploitation, cryptography, pwn, steganography, and misc challenges. Learn XSS, CSP bypass, buffer overflow, and more."
---

# openECSC 2025 CTF Writeups

This repository contains my writeups for challenges from the **openECSC 2025** Capture The Flag competition.

## About 

openECSC is a cybersecurity competition open to everyone that invites enthusiasts to participate without any kind of limitations. Launched in 2022 as an extension of the European Cybersecurity Challenge, it aims to broaden participation beyond traditional age and nationality restrictions, featuring a series of jeopardy-style CTF competition rounds.

**Event Details:**

- **Duration:** September 29th 18:00:00 CEST - October 5th, 2025 23:59:59 CEST
- **Format:** Individual jeopardy-style CTF with 91 challenges across 7 categories
- **Website:** [https://openec.sc/](https://openec.sc/)

## Challenges Solved

### World Wide Web

- **[kittychat](web/kittychat/writeup.md)** (Medium) - Authentication bypass through undefined comparison enables XSS in username rendering.
- **[eventhub](web/eventhub/writeup.md)** (Medium) - Exploiting insecure direct object references and lack of rate limiting in the event registration process.
- **[kv-messenger](web/kv-messenger/writeup.md)** (Medium) - Exploiting a vulnerable deserialization process in the message queue service to execute arbitrary code.
- **[polish-bar](web/polish-bar/writeup.md)** (Medium) - Prototype pollution vulnerability in Python Flask app allowing access to admin configuration via class variable manipulation.

### Cryptography

- **[polite-email](crypto/polite-email/writeup.md)** (Medium) - CRC collision attack using linear algebra over GF(2)

### Binary Exploitation

- **[cfp](pwn/cfp/writeup.md)** (Easy) - Buffer overflow with function pointer hijacking and ROP chain construction to bypass PIE and NX.

### Steganography

- **[calamansi](stego/calamansi/writeup.md)** (Medium) - APNG with hidden characters in transparent animation frames revealed through PNG chunk analysis and alpha channel bypass.

### Miscellaneous

- **[oci](misc/oci/writeup.md)** (Medium) - Docker Registry API exploitation with flag hidden in custom HTTP headers
- **[ruby-matcher](misc/ruby-matcher/writeup.md)** (Medium) - Regex oracle via single character code modification in Ruby
- **[organization](misc/organization/writeup.md)** (Medium) - Linux privilege escalation by bypassing wrapper scripts and monitoring xdotool automation.

## Competition Stats

- **Event**: openECSC 2025
- **Challenges Solved**: 21
- **Points**: 3923
- **Rank**: 14th place
