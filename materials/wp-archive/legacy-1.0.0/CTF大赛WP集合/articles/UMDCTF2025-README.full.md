---
title: "README"
contest: "UMDCTF2025"
year: "2025"
difficulty: "medium"
vuln_type: "web_logic"
attack_chain: "|"
key_payload: "|"
one_liner: "README"
lesson: "|"
quality: "medium"
full_path: "UMDCTF2025-README.full.md"
meta_path: "UMDCTF2025-README.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "README"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/MaaSecLab/CTF-Writeups/blob/main/UMDCTF2025/OHIO/GERARD-MANLEY-HOPKINS/README.md"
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

## gerard-manley-hopkins

### Problem Description
"as kingfishers catch fire, dragonflies draw flame; as tumbled over rim in roundy wells stones ring; like each tucked string tells, each hung bell's bow swung finds tongue to fling out broad its name; each mortal thing does one thing and the same: deals out that being indoors each one dwells; selves - goes itself; myself it speaks and spells, crying what i do is me: for that i came. i say more: the just man justices; keeps grace: that keeps all his goings graces; acts in god's eye what in god's eye he is - christ - for christ plays in ten thousand places, lovely in limbs, and lovely in eyes not his to the father through the feature of men's faces.

sorry i just really like poetry. what road are we on?"
360 image of a location is given

### Solution
Zooming in on the trash can on the right shows "Dailey's" which when searched seems to operate in Wellsville, Ohio. Then using the house number on the left and searching it with the city name reveals a Zillow listing for the house. The street adress is "Hillcrest Rd, Wellsville, OH 43968"
