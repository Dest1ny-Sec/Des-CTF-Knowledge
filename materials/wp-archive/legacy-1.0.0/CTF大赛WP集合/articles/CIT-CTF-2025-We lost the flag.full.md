---
title: "We lost the flag"
contest: "CIT-CTF-2025"
year: "2025"
difficulty: "medium"
vuln_type: "crypto_hash"
attack_chain: "|"
key_payload: "|"
one_liner: "We lost the flag"
lesson: "|"
quality: "medium"
full_path: "CIT-CTF-2025-We lost the flag.full.md"
meta_path: "CIT-CTF-2025-We lost the flag.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "We lost the flag"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/ctf-cit/CIT-CTF-2025/blob/main/forensics/we_lost_the_flag/we_lost_the_flag.md"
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

# We lost the flag

# We lost the flag

Sorry everyone, we unfortunately lost the flag for this challenge.

**SHA256:** `d1058ed414e6e45f4d2c7cc41baf73b3778a80be18cdf2d6470348c72ab01dfd`

## Solution

Players are given a corrupted file, `lost.png`, however, upon inspecting the magic bytes/header of the file with something like `xxd lost.png | head -n 1` you will see that the magic bytes are not for a PNG, but rather a JPEG. 

To add some flare to this, the magic bytes are swapped further. You must correct the magic bytes to be the same as a JPEG file header.

> `FF D8 FF E0 00 10 4A 46 49 46 00 01`

Finally, you must change the file extension to `.jpg` to reveal the flag in the image.

## Flag

> `CIT{us1ng_m4g1c_1t_s33m5}`