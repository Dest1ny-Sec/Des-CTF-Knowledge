---
title: "The Ancient Citadel"
contest: "cyber-apocalypse-2025"
year: "2025"
difficulty: "medium"
vuln_type: "reverse"
tags:
  - "Medium"
attack_chain: "HTB{street number,postal code city, region} → **Reverse-search** the provided image using **Google Images**. → **Compare** the search results with the castle in the photo. Keep looking until you find a match."
key_payload: "|"
one_liner: "The Ancient Citadel"
lesson: "|"
quality: "medium"
full_path: "cyber-apocalypse-2025-The Ancient Citadel.full.md"
meta_path: "cyber-apocalypse-2025-The Ancient Citadel.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "The Ancient Citadel"
category: "reverse"
subcategory: "reverse"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 1
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hackthebox/cyber-apocalypse-2025/blob/main/OSINT/The Ancient Citadel/README.md"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（cyber-apocalypse-2025）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: cyber-apocalypse-2025"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# The Ancient Citadel

# The Ancient Citadel

**Date:** 18 of March 2025
**Prepared By:** Joaquin Iglesias  
**Challenge Author(s):** Joaquin Iglesias  
**Difficulty:** Medium  
**Classification:** Official  

## Synopsis
Deep in her sanctum beneath Eldoria's streets, Nyla arranges seven crystalline orbs in a perfect circle. Each contains a different vision of stone battlements and weathered walls—possible matches for the mysterious fortress the Queen seeks in the southern kingdoms of Chile. The image in her central crystal pulses with ancient power, showing a majestic citadel hidden among the distant Chilean mountains. Her fingers dance across each comparison crystal, her enchanted sight noting subtle architectural differences between the visions. The runes along her sleeves glow more intensely with each elimination until only one crystal remains illuminated. As she focuses her magical threads on this final vision, precise location runes appear in glowing script around the orb. Nyla smiles in satisfaction as the fortress reveals not just its position, but its true name and history. A more challenging mystery solved by Eldoria's premier information seeker, who knows that even the most distant fortifications cannot hide their secrets from one who compares the patterns of stone and shadow.
## Description
You’ve been provided with an image of a majestic fortress in Latin America. The task is simple: reverse-search the image to begin your search for clues. Once you start searching, you’ll be directed to several castles, and you must check each one for any similarity to the structure in the image. The closer you get, the clearer the path will become.

## Steps to Solve:
1. **Reverse-search** the provided image using **Google Images**.
2. **Compare** the search results with the castle in the photo. Keep looking until you find a match.
3. **Verify** the location of the identified castle and pinpoint the **full address**.
4. **Submit** the full address as the flag.

## Assets Provided:
✔ High-resolution image of the fortress  

## Flag Format:
```
HTB{street number,postal code city, region}
```
