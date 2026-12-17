---
title: "What wiki?"
contest: "DownUnderCTF-2025"
year: "2025"
difficulty: "medium"
vuln_type: "misc"
attack_chain: "|"
key_payload: "|"
one_liner: "What wiki?"
lesson: "|"
quality: "medium"
full_path: "DownUnderCTF-2025-What wiki.full.md"
meta_path: "DownUnderCTF-2025-What wiki.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "What wiki?"
category: "misc"
subcategory: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/DownUnderCTF/Challenges_2025_Public/blob/main/beginner/wiki/HINTS.md"
wp_author: "DownUnderCTF"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（DownUnderCTF-2025）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: DownUnderCTF-2025"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# What wiki?

# What wiki?

Have you finished horoscopes?
If not, you should probably go do that.. 

If you have, maybe you should have a look around inside horoscopes.

# So many things?

What protocol is it? Have you read up into it? Maybe its super simple to parse and you could write a scraper?

# Its hard to find things 

Are you using a gemini client? Can it perhaps use find in page? 

# What am i looking for? 

Well.. the flag! What do all our flags start with?.... (DUCTF{)

# What should I use? 

Golang has a super go builtin library for parsing it 
Python and Lua are also good options.

# I can't make it work

You can solve this manually by clicking on every single link and look if you really don't wanna do it...


