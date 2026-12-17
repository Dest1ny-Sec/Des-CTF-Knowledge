---
title: "README"
contest: "KashiCTF2025"
year: "2025"
difficulty: "medium"
vuln_type: "reverse"
attack_chain: "|"
key_payload: "|"
one_liner: "README"
lesson: "|"
quality: "medium"
full_path: "KashiCTF2025-README.full.md"
meta_path: "KashiCTF2025-README.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "README"
category: "reverse"
subcategory: "reverse"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/MaaSecLab/CTF-Writeups/blob/main/KashiCTF2025/RE/GAME_1-UNTITLED_GAME/README.md"
wp_author: "MaaSecLab"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（MaaSecLab-CTF-Writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: MaaSecLab-CTF-Writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# README

## UNTITLED GAME
### Problem Description
We made a game.

https://drive.google.com/file/d/1bf4WnxE81YIizN2e77x5PrkqGPwllgki/view?usp=drive_link

### Solution

For this challenge we are only given the link to a google drive folder containing the executable. If you download it an execute it you will find yourself in a weird box structure with a few different objects on the floor. None of the object can be interacted with, except for the computer. Using the computer will show us an input field where we will have to input a password. The player keeps saying "To make this work, I need to get out first!", which seems unimporant, but is hinting towards the solution. We could disassemble or decompile the game and then look for the place where the password validation is handled, but tabbing out of the game and into the terminal will give us the flag of the challenge.


Have a great day :)
github.com/johnnnathan
