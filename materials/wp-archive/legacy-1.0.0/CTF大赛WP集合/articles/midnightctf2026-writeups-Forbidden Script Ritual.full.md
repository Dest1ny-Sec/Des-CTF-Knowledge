---
title: "Forbidden Script Ritual"
contest: "midnightctf2026-writeups"
year: "2026"
difficulty: "medium"
vuln_type: "web"
tags:
  - "Web"
  - "Difficulty"
  - "Medium"
  - "Flag"
  - "MCTF"
  - "d28ba1ed8b0d74195002b2844e16d4df"
attack_chain: "x;script-src 'unsafe-inline' ;a=\";console.log(document.cookie);b=\""
key_payload: "CTF{d28ba1ed8b0d74195002b2844e16d4df}"
one_liner: "Forbidden Script Ritual"
lesson: "- **IDNA normalization** bypasses character filters via fullwidth Unicode (U+FF00 block)
- Injecting into **both CSP and JS** simultaneously requires careful dual-context validity
- `urlparse` lowercases hostnames — injected code must be lowercase-compatible"
quality: "medium"
full_path: "midnightctf2026-writeups-Forbidden Script Ritual.full.md"
meta_path: "midnightctf2026-writeups-Forbidden Script Ritual.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Forbidden Script Ritual"
category: "web"
subcategory: "web"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 1
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hax1ng/midnightctf2026-writeups/blob/main/web/forbidden-script-ritual/README.md"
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

# Forbidden Script Ritual

# Forbidden Script Ritual

**Category:** Web | **Difficulty:** Medium | **Flag:** `MCTF{d28ba1ed8b0d74195002b2844e16d4df}`

## TL;DR
A Flask app injects a URL hostname into both the CSP header and inline JavaScript. IDNA encoding NFKC-normalizes fullwidth Unicode characters to their ASCII equivalents, bypassing the forbidden character filter, injecting `script-src 'unsafe-inline'` into CSP, and executing arbitrary JavaScript to steal the bot's cookie.

## What We're Given
- Flask web app with a `domain` query parameter controlling CSP and inline JS
- Puppeteer bot that visits the page with a FLAG cookie
- Forbidden characters: `" ' ; , \n \r < >`

## The Trick: IDNA Normalization
Python's `.encode('idna')` applies NFKC normalization:

| Unicode | Char | NFKC → ASCII | Purpose |
|---------|------|-------------|---------|
| U+FF1B | fullwidth ; | `;` | CSP directive separator |
| U+FF07 | fullwidth ' | `'` | CSP keyword quotes |
| U+FF02 | fullwidth " | `"` | JS string break |

These fullwidth characters pass the filter but after IDNA encoding become real ASCII characters.

## The Injection
After IDNA encoding, the hostname becomes:
```
x;script-src 'unsafe-inline' ;a=";console.log(document.cookie);b="
```

**In CSP:** First `script-src 'unsafe-inline'` wins over the later `script-src 'self'`.

**In JS:** The `"` breaks the string, `console.log(document.cookie)` executes, and `b=""` absorbs the trailing quote.

## Key Takeaways
- **IDNA normalization** bypasses character filters via fullwidth Unicode (U+FF00 block)
- Injecting into **both CSP and JS** simultaneously requires careful dual-context validity
- `urlparse` lowercases hostnames — injected code must be lowercase-compatible
