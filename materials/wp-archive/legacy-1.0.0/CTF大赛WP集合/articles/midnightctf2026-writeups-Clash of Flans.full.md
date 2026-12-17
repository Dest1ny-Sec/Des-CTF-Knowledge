---
title: "Clash of Flans"
contest: "midnightctf2026-writeups"
year: "2026"
difficulty: "medium"
vuln_type: "pwn_rop"
tags:
  - "Web"
  - "Difficulty"
  - "Medium"
  - "Flag"
  - "MCTF"
  - "ch4rs_pr0bl3m"
attack_chain: "Flan::__destruct() → echoes $name"
key_payload: "CTF{7hr33-ch4rs_pr0bl3m}"
one_liner: "Clash of Flans"
lesson: "- **Cookie array bypass**: `cookie_name[]=value` breaks string functions like `strpos()`
- **PHP deserialization chains** through magic methods are powerful
- **Path length truncation** can strip file extensions — but the math must work out
- `/proc/thread-self/root` is a lesser-known symlink to `/` with different path length"
quality: "medium"
full_path: "midnightctf2026-writeups-Clash of Flans.full.md"
meta_path: "midnightctf2026-writeups-Clash of Flans.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Clash of Flans"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 1
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hax1ng/midnightctf2026-writeups/blob/main/web/clash-of-flans/README.md"
wp_author: "hax1ng"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（midnightctf2026-writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: midnightctf2026-writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Clash of Flans

# Clash of Flans

**Category:** Web | **Difficulty:** Medium | **Flag:** `MCTF{7hr33-ch4rs_pr0bl3m}`

## TL;DR
PHP deserialization via a cookie leads to a magic method gadget chain that reads `/flag.txt` through path traversal with a 100-character truncation trick to strip an unwanted `.cof` file extension.

## What We're Given
A PHP 7.4 web app where you create "Flans" (desserts) and battle them. Source code provided with Dockerfile. The flag is at `/flag.txt`.

## The Vulnerability Chain

### 1. Cookie Blacklist Bypass
`is_bad()` uses `strpos($param, $word) != false`. Send the cookie as an array (`flans[]=<payload>`) — PHP's `strpos()` on an array returns `null`, bypassing the check.

### 2. Deserialization Gadget Chain
```
Flan::__destruct() → echoes $name
  → Clash::__toString() → getSummary()
    → Baker::__get("ClashSummaryByUuid")
      → Baker::getClashSummaryByUuid($args) → file_get_contents()
```

### 3. Path Traversal + 100-char Truncation
`getClashSummaryByUuid()` appends `.cof` and truncates to 100 chars. If we make the path exactly 104 characters, the `.cof` gets truncated away.

The challenge ("three chars problem"): `../` is 3 chars, making the modular arithmetic tricky. The solution uses `/proc/thread-self/root/` (22 chars, == 2 mod 3) instead of `/proc/self/root/` (15 chars, == 0 mod 3) to hit exactly 104 characters.

## Key Takeaways
- **Cookie array bypass**: `cookie_name[]=value` breaks string functions like `strpos()`
- **PHP deserialization chains** through magic methods are powerful
- **Path length truncation** can strip file extensions — but the math must work out
- `/proc/thread-self/root` is a lesser-known symlink to `/` with different path length
