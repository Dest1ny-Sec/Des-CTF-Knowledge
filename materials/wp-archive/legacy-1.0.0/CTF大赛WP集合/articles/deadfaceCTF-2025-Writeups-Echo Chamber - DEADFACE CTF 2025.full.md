---
title: "Echo Chamber - DEADFACE CTF 2025"
contest: "deadfaceCTF-2025-Writeups"
year: "2025"
difficulty: "medium"
vuln_type: "pwn_fmt"
attack_chain: "Connected with `nc echochamber.deadface.io 13337` and confirmed it parrots any input. → Noticed the prompt text hinting at “vintage” flaws; tested with format string payloads like `%p` and observed raw pointers in the echoed output, confirming a classic format-string vulnerability. → Sent a bare `%s`, causing `printf` to treat the first stack value as a C-string pointer—which resolved to the in-memory flag—and the service printed it directly."
key_payload: "|"
one_liner: "Echo Chamber - DEADFACE CTF 2025"
lesson: "|"
quality: "medium"
full_path: "deadfaceCTF-2025-Writeups-Echo Chamber - DEADFACE CTF 2025.full.md"
meta_path: "deadfaceCTF-2025-Writeups-Echo Chamber - DEADFACE CTF 2025.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Echo Chamber - DEADFACE CTF 2025"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/t4mpr/ctf-writeups/blob/main/deadfaceCTF-2025-Writeups/PWN/echo_chamber.md"
wp_author: "t4mpr"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（t4mpr-ctf-writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: t4mpr-ctf-writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Echo Chamber - DEADFACE CTF 2025

# Echo Chamber - DEADFACE CTF 2025

## Challenge Description
<img src="https://github.com/t4mpr/ctf-writeups/blob/main/deadfaceCTF-2025-Writeups/PWN/images/Echo_Chamber.png?raw=true" alt="echo chamber" width="200"/> 

>DEADFACE loves their vintage tech, but their "Echo Chamber" chat bot has a critical flaw from the old days. It echoes messages without sanitizing input, potentially leaking sensitive data. As a Turbo Tactical operative, connect to the remote service at echochamber.deadface.io:13337 and exploit it to reveal a hidden flag.
>>Submit the flag as deadface{flag_text}.
>>>echochamber.deadface.io:13337


## Challenge Overview
- Target: `echochamber.deadface.io:13337`
- Goal: Exploit the unsanitized echo service to recover the hidden flag.

## Steps
1. Connected with `nc echochamber.deadface.io 13337` and confirmed it parrots any input.
2. Noticed the prompt text hinting at “vintage” flaws; tested with format string payloads like `%p` and observed raw pointers in the echoed output, confirming a classic format-string vulnerability.
3. Sent a bare `%s`, causing `printf` to treat the first stack value as a C-string pointer—which resolved to the in-memory flag—and the service printed it directly.

## Flag
`deadface{r3tr0_f0rm4t_l34k_3xp0s3d}`
