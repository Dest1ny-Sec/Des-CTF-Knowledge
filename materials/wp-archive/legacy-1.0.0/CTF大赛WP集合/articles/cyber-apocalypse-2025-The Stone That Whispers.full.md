---
title: "The Stone That Whispers"
contest: "cyber-apocalypse-2025"
year: "2025"
difficulty: "medium"
vuln_type: "reverse_mobile"
tags:
  - "Newbie"
attack_chain: "HTB{Same_Stone} → **Reverse-search** the given image to determine the general location of the monument. → **Identify** the exact hill where this stone is found."
key_payload: "|"
one_liner: "The Stone That Whispers"
lesson: "|"
quality: "medium"
full_path: "cyber-apocalypse-2025-The Stone That Whispers.full.md"
meta_path: "cyber-apocalypse-2025-The Stone That Whispers.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "The Stone That Whispers"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 1
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hackthebox/cyber-apocalypse-2025/blob/main/OSINT/The Stone That Whispers/README.md"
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

# The Stone That Whispers

# The Stone That Whispers

**Date:** 18 of March 2025
**Prepared By:** Joaquin Iglesias  
**Challenge Author(s):** Joaquin Iglesias  
**Difficulty:** Newbie  
**Classification:** Official  

## Synopsis
In the twilight archives of Eldoria, Nyla studies an image of a mysterious monument. Her enchanted crystals glow as she traces ancient maps with rune-covered fingers. The stone atop the hill of kings calls to her, its secrets hidden in scattered records across realms. As her magical threads of knowledge connect, the true name emerges in glowing script: "The Stone of Destiny." Another mystery solved by the realm's most skilled information seeker, who knows that every artifact leaves traces for those who can read the signs.

## Description
For centuries, a sacred stone has stood tall in a historical landscape, linked to myths of power and sovereignty. Your mission is to:
1. **Reverse-search** the given image to determine the general location of the monument.
2. **Identify** the exact hill where this stone is found.
3. **Use an online map** to pinpoint the stone’s true name.

This challenge tests basic **OSINT skills**, requiring you to use image analysis, map research, and logical deduction to reveal its identity.

## Skills Required:
Reverse Image Searching  
Analyzing Geographic Features  
Internet Search & OSINT Basics  

## Skills Learned:
How to refine search queries based on historical landmarks  
How to verify locations through maps and cross-referencing  
How to identify monuments using OSINT techniques  

## Enumeration
### Step 1: Reverse Search the Image
Upload the provided image to **Google Reverse Image Search** or a similar tool. The results will indicate that the image is associated with a historical monument located on a hill in **Ireland**.

### Step 2: Identify the Hill
By analyzing search results, participants will notice references to **Tara’s Hill**, an ancient site tied to Irish mythology and kingship.

### Step 3: Finding the True Name
Using **Google Maps** or another mapping service, they must explore **Tara’s Hill** and locate the exact monument. Further inspection will reveal that the stone in the image is named **Lia Fail**.

## Flag Extraction
Once the exact name is confirmed, submit the flag in the following format:
```
HTB{Same_Stone}
```
