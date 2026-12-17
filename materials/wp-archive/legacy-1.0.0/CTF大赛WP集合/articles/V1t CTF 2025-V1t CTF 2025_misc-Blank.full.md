---
title: "V1t CTF 2025/misc-Blank"
contest: "V1t CTF 2025"
year: "2025"
difficulty: "medium"
vuln_type: "pwn"
tags:
  - "misc"
attack_chain: "v1t{wh1t3_3y3s}"
key_payload: "|"
one_liner: "V1t CTF 2025/misc-Blank"
lesson: "|"
quality: "medium"
full_path: "V1t CTF 2025-V1t CTF 2025_misc-Blank.full.md"
meta_path: "V1t CTF 2025-V1t CTF 2025_misc-Blank.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "V1t CTF 2025/misc-Blank"
category: "pwn"
subcategory: "pwn"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 1
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/paveledits/Writeups/blob/main/V1t CTF 2025/misc-Blank/Writeup.md"
wp_author: "paveledits"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（paveledits-Writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: paveledits-Writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# V1t CTF 2025/misc-Blank

# V1t CTF 2025/misc-Blank

Writeup for the Challenge "Blank" misc category in V1t CTF 2025 playing  
with THEM?!


------------------------------------------------------------------------

**Category:** misc
**Description:** This image is blank is it ?
**Flag Format:** v1t{*}

## Challenge

We are given only an image called "white.png" as a download.

------------------------------------------------------------------------

## Step 1 --- Initial Analysis

At first glance it looks like a white image, but because of the description I assumed the image would have something hidden inside the image itself, not in the binary of the image.

------------------------------------------------------------------------

## Step 2 --- Digging Deeper

So i opened up the image in Photoshop and played a around with it.

------------------------------------------------------------------------

## Step 3 --- Exploit / Solution

After a little bit of playing around i found out that if you lower the brightness and the contrast all the way you can see following:

<img width="1260" height="434" alt="Screenshot 2025-11-07 at 3 56 25 PM" src="https://github.com/user-attachments/assets/2cbe485e-f64f-4f5f-a0e1-a067900a27cc" />

---

## Flag

```
v1t{wh1t3_3y3s}
```
