---
title: "Echoes in Stone"
contest: "cyber-apocalypse-2025"
year: "2025"
difficulty: "medium"
vuln_type: "reverse_mobile"
tags:
  - "Newbie"
attack_chain: "HTB{Saints_The_Cross} → **Reverse-search** the image to locate its general historical site. → **Identify** the exact name of the cross by verifying similar images."
key_payload: "|"
one_liner: "Echoes in Stone"
lesson: "|"
quality: "medium"
full_path: "cyber-apocalypse-2025-Echoes in Stone.full.md"
meta_path: "cyber-apocalypse-2025-Echoes in Stone.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Echoes in Stone"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 1
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hackthebox/cyber-apocalypse-2025/blob/main/OSINT/Echoes in Stone/README.md"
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

# Echoes in Stone

# Echoes in Stone

**Date:** 18 of March 2025 
**Prepared By:** Joaquin Iglesias  
**Challenge Author(s):** Joaquin Iglesias  
**Difficulty:** Newbie  
**Classification:** Official  

## Synopsis
In the twilight archives of Eldoria, Nyla studies an image of an ancient Celtic cross. Her enchanted crystals illuminate the intricate carvings as she searches through forgotten tomes. The cross stands at a crossroads of realms and time, its weathered surface telling tales older than Eldoria itself. As her magical threads of knowledge connect across centuries, the true name of the monument emerges in glowing script before her eyes. Another mystery solved by the realm's most skilled information seeker, who knows that even stone can speak to those who know how to listen.

## Description
Throughout history, many ancient Celtic crosses have been erected, each carrying cultural and religious significance. However, not all of them are the same. By analyzing the given image and searching carefully, you will find that this cross holds a name of great importance.

## Steps to Solve:
1. **Reverse-search** the image to locate its general historical site.
2. **Identify** the exact name of the cross by verifying similar images.

This task requires basic **OSINT** and **visual comparison** skills—spot the differences, confirm the location, and retrieve the name.

## Skills Required:
Internet Search & OSINT Basics  
Reverse Image Searching  
Analyzing Historical Monuments  

## Skills Learned:
How to refine search queries based on partial matches  
How to identify historical artifacts with OSINT techniques  
How to verify information using multiple sources  

## Enumeration
### Step 1: Reverse Search the Image
Start by uploading the provided image to **Google Reverse Image Search** or a similar tool. The results will lead to various historical websites and image archives referencing **Celtic high crosses in Ireland**. However, they won’t immediately display the exact match.

### Step 2: Identifying the Exact Cross
By cross-referencing different sources, participants will notice that not all crosses in the search results match the given image. The key here is to **compare the carvings and structure** with other high crosses found at the same historical site.

### Step 3: Confirm the Name
By carefully analyzing the details, they will discover that the cross in the image is known as **Muiredach's High Cross**, one of the most famous Celtic crosses in Ireland.

## Flag Extraction
Once the exact name is confirmed, submit the flag in the following format:
```
HTB{Saints_The_Cross}
```
