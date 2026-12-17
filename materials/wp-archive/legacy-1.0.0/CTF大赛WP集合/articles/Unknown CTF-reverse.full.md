---
title: "reverse"
contest: "Unknown CTF"
year: "2025"
difficulty: "medium"
vuln_type: "reverse"
attack_chain: "challenge name: 题目名称 → writeup文件夹下提供的额外文件，一般为IDA的`.i64`文件 → refer writeup: links or writer name/homepage"
key_payload: "|"
one_liner: "reverse"
lesson: "|"
quality: "medium"
full_path: "Unknown CTF-reverse.full.md"
meta_path: "Unknown CTF-reverse.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "reverse"
category: "reverse"
subcategory: "reverse"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/DayDayDayDreaming/CTF-detailed-writeups/blob/main/reverse/readme.md"
wp_author: "DayDayDayDreaming"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（DayDayDayDreaming）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: DayDayDayDreaming"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# reverse

# reverse

- 同一比赛的多道re题放在同一目录，`year_game_chall`
- 如果有相似度较高或是考点较为集中的chall，合并到某一文件夹，文件夹名称为题目类型



writeup开头通常包含以下信息(可选)：

1. 赛事名称、年份、链接
2. challenge name: 题目名称
3. description: 题目描述
4. file: 题目给予的文件
5. writeup文件夹下提供的额外文件，一般为IDA的`.i64`文件
6. writeup writer: 
7. refer writeup: links or writer name/homepage



# Game Name and Challenge Name

> challenge name: `xxx`   level: 1(checkin) 2(easy) 3(medium) 4(hard) 5(hell)
>
> file: `chall`
>
> ld.so and .i64 with comments provided
>
> writeup writer: a url
>
> something wanna say...

