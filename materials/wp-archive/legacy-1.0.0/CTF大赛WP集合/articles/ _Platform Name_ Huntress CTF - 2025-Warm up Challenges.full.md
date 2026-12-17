---
title: "Warm up Challenges"
contest: " _Platform Name_ Huntress CTF - 2025"
year: "2025"
difficulty: "medium"
vuln_type: "crypto_hash"
tags:
  - "DFIR"
  - "Forensics"
  - "Malware"
attack_chain: "|"
key_payload: "flag{'

> [!flag]
> `flag{bf61aced6e7f9335385a70f33b20d188}"
one_liner: "Warm up Challenges"
lesson: "|"
quality: "medium"
full_path: " _Platform Name_ Huntress CTF - 2025-Warm up Challenges.full.md"
meta_path: " _Platform Name_ Huntress CTF - 2025-Warm up Challenges.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Warm up Challenges"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/JoeLipinski/CTF-Writeups/blob/main/markdown/Huntress '25/Day 1/Warm up Challenges.md"
wp_author: "JoeLipinski"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（JoeLipinski-CTF）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: JoeLipinski-CTF"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Warm up Challenges

> **Platform Name**: Huntress CTF - 2025
> **Category**: #DFIR, #Forensics , #Malware
> **Date**: 10-03-2025
> **Author**: Joe Lipinski
## Read the Rules
In the source code, `ctrl+f` and search for 'flag{'

> [!flag]
> `flag{bf61aced6e7f9335385a70f33b20d188}`

## Technical Support
Access the `#ctf-open-ticket` channel on Discord and look for the flag

> [!flag]
> `flag{68cc5f95b59112d7d6b041cd16f9f19d}`

## Spam Test
Google `Generic Test for Unsolicited Bulk Email (GTUBE)` and obtain the string from https://spamassassin.apache.org/gtube/; use CyberChef to encode to MD5

> [!flag]
> `flag{6a684e1cdca03e6a436d182dd4069183}`

## Cover Your Bases
Use Cyberchef with the operations below
Challenge 1: `8-bit Binary` (8 character sets of 1's and 0's)
Challenge 2: `Octal` (3 character sets of numbers)
Challenge 3: `Decimal` (3 character sets of numbers)
Challenge 4: `Charcode` (2 character sets of letters and/or numbers)
Challenge 5: `Base32`
Challenge 6: `Base45`
Challenge 7: `Base64`
Challenge 8: `Base85`
Challenge 9: Remove whitespaces then `Base92`
Challenge 10: `Base65536`

## Just a little bit
Use Cyberchef with a Binary operator with a 7-bit byte length

> [!flag]
> `flag{2c33c169aebdf2ee31e3895d5966d93f}`

## QRception
Use [ Zxing](https://zxing.org/w/decode.jspx) to view QR code data and scan QR code data with an iPhone QR code reader. Profit!

> [!flag]
> `flag{e1487f138f885bfef64f07cdeac96908}`

## RFC 9309
Access the VM website. Check the robots.txt file. Obtain the flag from the source code.

> [!flag]
> `flag{aec1142c199aa5d8ad0f3ae3fa82e13c}`

