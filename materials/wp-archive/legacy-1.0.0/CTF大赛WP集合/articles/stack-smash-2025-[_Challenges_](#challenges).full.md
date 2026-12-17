---
title: "[**Challenges**](#challenges)"
contest: "stack-smash-2025"
year: "2025"
difficulty: "medium"
vuln_type: "pwn_heap"
attack_chain: "|"
key_payload: "|"
one_liner: "[**Challenges**](#challenges)"
lesson: "|"
quality: "medium"
full_path: "stack-smash-2025-[_Challenges_](#challenges).full.md"
meta_path: "stack-smash-2025-[_Challenges_](#challenges).meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "[**Challenges**](#challenges)"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hackthebox/stack-smash-2025/blob/main/README.md"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（stack-smash-2025）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: stack-smash-2025"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# [**Challenges**](#challenges)

<p align='center'>
  <img src='assets/banner.png' alt="HTB">
</p>

# [**Challenges**](#challenges)

| Category | Name | Objective | Difficulty [⭐⭐⭐⭐⭐] |
| - | - | - | - |
| Pwn | [It's a me, Jumpio!](<It's a-me, Jumpio!>) | Abusing a logical bug in strcmp to bypass the check with a negative value. | ⭐ |
| Pwn | [Super Jumpio Kart](<Super Jumpio Kart>) | Leaking libc and canary from a format string vulnerability, then write a loop of 7 iterations to send dynamically data and then perform a classic ret2libc attack. | ⭐⭐ |
| Pwn | [Jumpio's Love Letter](<Jumpio's Love Letter>) | Get complete program control and obtain a shell using a File Struct exploit involving vtables. | ⭐⭐⭐ |
| Pwn | [Refreshments](<Refreshments>) | House of Orange | ⭐⭐⭐⭐ |
| Pwn | [Villainous](<Villainous>) | Protocol reversing and C++ vtable exploitation | ⭐⭐⭐⭐⭐ |
