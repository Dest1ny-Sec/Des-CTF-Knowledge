---
title: "[**Challenges**](#challenges)"
contest: "bug-bounty-ctf-2025"
year: "2025"
difficulty: "medium"
vuln_type: "web_xss"
attack_chain: "|"
key_payload: "|"
one_liner: "[**Challenges**](#challenges)"
lesson: "|"
quality: "medium"
full_path: "bug-bounty-ctf-2025-[_Challenges_](#challenges).full.md"
meta_path: "bug-bounty-ctf-2025-[_Challenges_](#challenges).meta.md"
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
wp_url: "https://github.com/hackthebox/bug-bounty-ctf/blob/main/bug-bounty-ctf/README.md"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（bug-bounty-ctf-2025）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: bug-bounty-ctf-2025"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# [**Challenges**](#challenges)

<p align='center'>
  <img src='./assets/banner.png' alt="HTB">
</p>


# [**Challenges**](#challenges)

| Category | Name                                                  | Objective   | Difficulty [⭐⭐⭐⭐⭐] |
| -------- | ----------------------------------------------------- | ------------------------------------------------------------- | ----------------------- |
| **Web** | [CriticalOps](web/criticalops) | Secret Key Disclosure, JWT | ⭐ |
| **Web** | [JinjaCare](web/jinjacare) | Server Side Template Injection | ⭐ |
| **Web** | [Neovault](web/neovault) | IDOR and MongoDB id bruteforce | ⭐ | 
| **Web** | [CitiSmart](web/citismart) | Directory Fuzzing, API, Information Disclosure | ⭐⭐ |
| **Web** | [Speednet](web/speednet) | Graphql Introspection, IDOR, Bypass 2FA, Graphql Batching Attack, Account Takeover | ⭐⭐ |
| **Web** | [Novaenergy](web/novaenergy) | Directory Fuzzing, API, Information Disclosure | ⭐⭐ |
| **Web** | [sattrack](web/sattrack) | JS Analysis, Client Side Prototype Pollution, JSON Injection, CSP Bypass, XSS | ⭐⭐⭐ |
