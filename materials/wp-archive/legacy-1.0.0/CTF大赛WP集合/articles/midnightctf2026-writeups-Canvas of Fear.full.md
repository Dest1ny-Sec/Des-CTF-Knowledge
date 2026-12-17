---
title: "Canvas of Fear"
contest: "midnightctf2026-writeups"
year: "2026"
difficulty: "medium"
vuln_type: "pwn_heap"
tags:
  - "Pwn"
  - "Difficulty"
  - "Hard"
  - "pts"
  - "solves"
  - "Flag"
  - "MCTF"
  - "Wh3n_Fe4r_3sc4p3_Th3_C4NV4S"
attack_chain: "**Heap Setup** — Create 4 canvases with predictable layout → **OOB Height Inflation** — Use signed overflow to set canvas A's height to 0x1000 → **Libc Leak** — Free canvas C to unsorted bin, read fd pointer via OOB read"
key_payload: "pwntools / CTF{Wh3n_Fe4r_3sc4p3_Th3_C4NV4S}"
one_liner: "Canvas of Fear"
lesson: "- **Signed vs unsigned comparisons** in bounds checks are a classic source of bugs (`jge` vs `jae`)
- **House of Apple 2** is the go-to FSOP technique for glibc 2.34+ (no hooks)
- **Command injection via newlines** in web-to-binary bridges is powerful
- **3-byte write granularity** from RGB pixel colors is tedious but workable"
quality: "medium"
full_path: "midnightctf2026-writeups-Canvas of Fear.full.md"
meta_path: "midnightctf2026-writeups-Canvas of Fear.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Canvas of Fear"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hax1ng/midnightctf2026-writeups/blob/main/pwn/canvas-of-fear/README.md"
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

# Canvas of Fear

# Canvas of Fear

**Category:** Pwn | **Difficulty:** Hard (499 pts, 5 solves) | **Flag:** `MCTF{Wh3n_Fe4r_3sc4p3_Th3_C4NV4S}`

## TL;DR
A Flask web app manages a C binary that stores pixel canvases. An XSS in the message system lets us control the binary from localhost. A signed integer overflow in the SET command gives us a heap out-of-bounds write, which we escalate to arbitrary read/write, then use House of Apple 2 FSOP to get code execution and read the flag via a SUID binary.

## What We're Given
- `server.py` — Flask server wrapping a C binary (`canvas_manager`) via pwntools
- `canvas_manager` — C binary managing pixel canvases (CREATE, SET, GET, DELETE, GETALL, EXIT)
- `bot/bot.js` — Puppeteer bot visiting `/admin/messages` every 30 seconds from localhost
- `read_flag.c` — SUID root binary that reads `/flag.txt`
- `libc.so.6` — glibc 2.34

Full protections: Full RELRO, canary, NX, PIE.

## The Vulnerability Chain

### 1. Stored XSS via `| safe` filter
The admin messages template renders user content with `{{ msg.content | safe }}`, allowing raw HTML/JS injection. The bot visits this page every 30 seconds from localhost.

### 2. Signed Integer Overflow in `cmd_set`
The SET command computes a pixel index using signed multiplication. The bounds check uses `jge` (signed comparison). If `y * width + x` overflows 32-bit signed range, the result wraps negative and always passes `negative < positive`.

For example, with `width=2`: `y=2147483644, x=0` produces index `-8` signed, writing at `pixels - 24 bytes` — which lands on the canvas struct's `height` field.

### 3. EXIT Command Injection via Newline
If the JSON `id` field contains `\n`, the command splits into two lines for the binary's `fgets` reader.

## Exploitation

The exploit runs as JavaScript inside the bot's browser via XSS, making ~70 `fetch()` calls in under 2 seconds.

1. **Heap Setup** — Create 4 canvases with predictable layout
2. **OOB Height Inflation** — Use signed overflow to set canvas A's height to 0x1000
3. **Libc Leak** — Free canvas C to unsorted bin, read fd pointer via OOB read
4. **Heap Leak** — Read canvas B's pixel pointer via OOB
5. **Arbitrary R/W** — Overwrite canvas B's pixel pointer to read/write anywhere
6. **House of Apple 2 FSOP** — Build fake FILE struct, overwrite `_IO_list_all`, trigger via EXIT command injection
7. **Shell** — `system()` runs `read_flag` and writes output to a Flask static file

XSS delivery via `<svg onload="eval(atob('...'))">`.

## Key Takeaways
- **Signed vs unsigned comparisons** in bounds checks are a classic source of bugs (`jge` vs `jae`)
- **House of Apple 2** is the go-to FSOP technique for glibc 2.34+ (no hooks)
- **Command injection via newlines** in web-to-binary bridges is powerful
- **3-byte write granularity** from RGB pixel colors is tedious but workable
