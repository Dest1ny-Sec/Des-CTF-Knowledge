---
title: "Where Was Chine"
contest: "midnightctf2026-writeups"
year: "2026"
difficulty: "medium"
vuln_type: "pwn_heap"
tags:
  - "OSINT"
  - "Difficulty"
  - "Medium"
  - "Flag"
  - "MCTF"
  - "Zhaoyuan_Park"
attack_chain: "**LinXiayu35170 on Twitter/X** — minimal content, mostly a breadcrumb. Mentions \"Lucas Juillet @heaprunner\" → **heaprunner on GitHub** — a \"pattern-analysis\" repo with Python files → **pattern_model.py** contained two critical pieces of data:"
key_payload: "CTF{Zhaoyuan_Park}"
one_liner: "Where Was Chine"
lesson: "- Username enumeration is essential — check every platform systematically
- Look for cross-platform connections: Twitter bio/tweets may reference other platforms
- GitHub repos can contain hidden data in variable values and hardcoded coordinates
- When coordinates point to a city, enumerate ALL parks, not just the most famous one"
quality: "medium"
full_path: "midnightctf2026-writeups-Where Was Chine.full.md"
meta_path: "midnightctf2026-writeups-Where Was Chine.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Where Was Chine"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hax1ng/midnightctf2026-writeups/blob/main/osint/where-was-chine/README.md"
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

# Where Was Chine

# Where Was Chine

**Category:** OSINT | **Difficulty:** Medium | **Flag:** `MCTF{Zhaoyuan_Park}`

## TL;DR
A Chinese student's social media trail leads to a GitHub repo containing coordinates pointing to Handan, China — the park where her body was found is Zhaoyuan Park.

## What We're Given
- A fictional Chinese student named Lin Xiayu, username LinXiayu35170
- She studied French in France (35170 = postal code of Bruz, near Rennes)
- She returned to China and was found dead in a park
- Flag format: `MCTF{Xxxx_Xxxx}`

## The Solve Chain

1. **LinXiayu35170 on Twitter/X** — minimal content, mostly a breadcrumb. Mentions "Lucas Juillet @heaprunner"
2. **heaprunner on GitHub** — a "pattern-analysis" repo with Python files
3. **pattern_model.py** contained two critical pieces of data:
   - `self.runner = "lulu kicourt"` (French for "Lulu who runs")
   - `base_lat = 36.61, base_lon = 114.49` — coordinates pointing to **Handan, Hebei Province, China**
4. Reverse geocoding confirmed Handan city. After trying several parks, **Zhaoyuan Park** was the correct answer.

## Key Takeaways
- Username enumeration is essential — check every platform systematically
- Look for cross-platform connections: Twitter bio/tweets may reference other platforms
- GitHub repos can contain hidden data in variable values and hardcoded coordinates
- When coordinates point to a city, enumerate ALL parks, not just the most famous one
