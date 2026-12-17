---
title: "Bits 'n Pieces"
contest: "CIT-CTF-2025"
year: "2025"
difficulty: "medium"
vuln_type: "crypto_hash"
attack_chain: "|"
key_payload: "|"
one_liner: "Bits 'n Pieces"
lesson: "|"
quality: "medium"
full_path: "CIT-CTF-2025-Bits 'n Pieces.full.md"
meta_path: "CIT-CTF-2025-Bits 'n Pieces.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Bits 'n Pieces"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/ctf-cit/CIT-CTF-2025/blob/main/forensics/bits_n_pieces/bits_n_pieces.md"
wp_author: "ctf-cit"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（CIT-CTF-2025）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: CIT-CTF-2025"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Bits 'n Pieces

# Bits 'n Pieces

Somewhere in these digital fragments lies what you've been searching for your entire lifetime, or really just this weekend ;)

**SHA256:** `4b52731748484ecaa9ba3a5c8ec455675c78d0e3f8ac349a2a54e5e1f0cbb2a1`

## Solution

The challenge-related file is bitmap cache from a Remote Desktop session on Windows. Running a tool such as [BMC-tools](https://github.com/ANSSI-FR/bmc-tools) will output the `.bmp` files from the cache. 

From there, using a tool such as [RDPieces](https://github.com/brimorlabs/rdpieces) you can piece the images together like a puzzle and get the flag from the command prompt that was open in the system.

Alternatively, by just scrolling through all the `.bmp` files you can get an idea of what the text is displaying and piece the flag together by simply browsing the image previews in the output folder.

## Flag

> `CIT{c4ch3_m3_if_y0u_c4n}`