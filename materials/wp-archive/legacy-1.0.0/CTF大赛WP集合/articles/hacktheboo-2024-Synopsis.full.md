---
title: "Synopsis"
contest: "hacktheboo-2024"
year: "2024"
difficulty: "medium"
vuln_type: "web_lfi"
attack_chain: "a = int(input())"
key_payload: "|"
one_liner: "Synopsis"
lesson: "|"
quality: "medium"
full_path: "hacktheboo-2024-Synopsis.full.md"
meta_path: "hacktheboo-2024-Synopsis.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Synopsis"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 1
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hackthebox/hacktheboo-2024/blob/main/coding/[Very Easy] addition/README.md"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（hacktheboo-2024）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: hacktheboo-2024"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Synopsis

<img src="../../assets/banner.png" style="zoom: 80%;" align=center />

<img src="../../assets/logo.png" style="zoom: 80%;" align='left' /><font size="6">Addition</font>

1<sup>st</sup> October 2024

Prepared By: ir0nstone

Challenge Author(s): ir0nstone

Difficulty: <font color='green'>Very Easy</font>

# Synopsis
Given two numbers, return the sum.

## Skills Required
* Basic Python

# Solution
Take in the inputs, parse them to integers and then print the sum.

```py
a = int(input())
b = int(input())

print(a+b)
```