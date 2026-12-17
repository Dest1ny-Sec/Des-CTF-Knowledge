---
title: "Writeup - not-so-web-1"
contest: "ACTF-2025"
year: "2025"
difficulty: "medium"
vuln_type: "web_ssti"
attack_chain: "|"
key_payload: "|"
one_liner: "Writeup - not-so-web-1"
lesson: "|"
quality: "medium"
full_path: "ACTF-2025-Writeup - not-so-web-1.full.md"
meta_path: "ACTF-2025-Writeup - not-so-web-1.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Writeup - not-so-web-1"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/team-s2/ACTF-2025/blob/main/web/not-so-web-1/WRITEUP.md"
wp_author: "team-s2"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（ACTF-2025）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: ACTF-2025"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Writeup - not-so-web-1

# Writeup - not-so-web-1

This challenge aims to *investigate cookie forgery*.
Since the `IV` is controllable, hence the username can be changed to `admin` through CBC XOR flipping to log in.

https://cryptohack.org/courses/symmetric/flipping_cookie

After that, simply searching python flask SSTI can get so many effective payloads to achieve RCE.

> It is worth mentioning that during the test, it was found that some unfiltered keywords like `eval` seemed to be blocked. I guess it was caused by the firewall of the tournament server.

The difficulty of this question is basically enough for anyone with a little experience to solve it. The core purpose is to throw a smoke bomb for the second question.