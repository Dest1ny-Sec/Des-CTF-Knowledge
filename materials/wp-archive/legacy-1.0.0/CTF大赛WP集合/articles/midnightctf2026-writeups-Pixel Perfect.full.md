---
title: "Pixel Perfect"
contest: "midnightctf2026-writeups"
year: "2026"
difficulty: "medium"
vuln_type: "web_rce"
tags:
  - "Misc"
  - "Difficulty"
  - "Easy"
  - "Flag"
  - "MCTF"
  - "C_1s_V3ry_P0w3rful_4nd_4LL_H15_53Cr3ts_4r3_S4f3_H3r3_1n_th3_M1ghTy_C0d3"
attack_chain: "c → Reads one line of C code from the user → Checks it against a banned character list"
key_payload: "CTF{C_1s_V3ry_P0w3rful_4nd_4LL_H15_53Cr3ts_4r3_S4f3_H3r3_1n_th3_M1ghTy_C0d3}"
one_liner: "Pixel Perfect"
lesson: "- **Tab vs space**: When space is blacklisted, `\\t`, `\\v`, and `\\f` are also valid C whitespace
- **`gets()` is your friend in jails**: It reads arbitrary input without needing string literals
- **Structs as arrays**: When `[]` is banned, a struct with multiple `char` members gives you a contiguous buffer"
quality: "medium"
full_path: "midnightctf2026-writeups-Pixel Perfect.full.md"
meta_path: "midnightctf2026-writeups-Pixel Perfect.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Pixel Perfect"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 2
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hax1ng/midnightctf2026-writeups/blob/main/misc/pixel-perfect/README.md"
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

# Pixel Perfect

# Pixel Perfect

**Category:** Misc | **Difficulty:** Easy | **Flag:** `MCTF{C_1s_V3ry_P0w3rful_4nd_4LL_H15_53Cr3ts_4r3_S4f3_H3r3_1n_th3_M1ghTy_C0d3}`

## TL;DR
A C jail escape where you provide one line of C code with a strict character blacklist. The trick is using `gets()` + `system()` with tab characters instead of spaces and a struct for buffer space.

## What We're Given
A Python jail (`jail.py`) that:
1. Reads one line of C code from the user
2. Checks it against a banned character list
3. Wraps it in `int main() { <your code> }` and compiles with `gcc -w -O3`
4. Runs the compiled binary

The flag is at `/flag-<random64chars>.txt` on the server.

## The Banned Characters
```
#[]<>#%$:_ '"*=,?\\/|0123456789-+
```

This eliminates: `#include`, string literals, assignment, numeric literals, `__builtin_*`, pointer dereference, array subscripts, arithmetic, and **spaces**.

What's left: `a-zA-Z(){}; .!~&^@` and **tab characters** (which are valid C whitespace).

## The Trick
Three key insights:

1. **Tab as whitespace**: Space is banned, but tab (`\t`) is not. In C, tabs are valid whitespace separators (`char\ta` compiles the same as `char a`).

2. **Implicit function declarations**: With `-w` suppressing warnings, `gets()` and `system()` can be called without `#include`.

3. **`gets()` + `system()` combo**: Declare a struct buffer using tab-separated `char` members, call `gets(&s)` to read a command, then `system(&s)` to execute it.

## The Payload
```c
struct{char\ta;char\tb;...char\tz;}s;gets(&s);system(&s);
```

This declares a 26-byte struct `s`, reads a command into it via `gets()`, then executes it with `system()`. After compilation, we send `cat /flag*` as stdin.

## Key Takeaways
- **Tab vs space**: When space is blacklisted, `\t`, `\v`, and `\f` are also valid C whitespace
- **`gets()` is your friend in jails**: It reads arbitrary input without needing string literals
- **Structs as arrays**: When `[]` is banned, a struct with multiple `char` members gives you a contiguous buffer
