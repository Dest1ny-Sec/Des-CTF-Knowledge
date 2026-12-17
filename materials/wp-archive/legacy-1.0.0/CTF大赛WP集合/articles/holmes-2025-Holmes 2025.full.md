---
title: "Holmes 2025"
contest: "holmes-2025"
year: "2025"
difficulty: "medium"
vuln_type: "forensic_mem"
attack_chain: "|"
key_payload: "|"
one_liner: "Holmes 2025"
lesson: "|"
quality: "medium"
full_path: "holmes-2025-Holmes 2025.full.md"
meta_path: "holmes-2025-Holmes 2025.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Holmes 2025"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hackthebox/holmes-2025/blob/main/README.md"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（holmes-2025）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: holmes-2025"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Holmes 2025

<p align='center'>
  <img src='assets/banner.png' alt="HTB">
</p>

# Holmes 2025

<p align='center'>
  <img src='assets/ChallengeBanner.jpg' alt="Holmes 2025">
</p>

| Category | Name | Description | Difficulty [⭐⭐⭐⭐⭐] |
|-|-|-|-|
|Threat Intelligence | [1: The Card](</The Card/>) | Holmes receives a breadcrumb from Dr. Nicole Vale - fragments from a string of cyber incidents across Cogwork-1. Each lead ends the same way: a digital calling card signed JM. | ⭐⭐ |
| SOC | [2: The Watchman's Residue](</The Watchmans Residue/>) | With help from D.I. Lestrade, Holmes acquires logs from a compromised MSP connected to the city’s financial core. The MSP’s AI servicedesk bot looks to have been manipulated into leaking remote access keys - an old trick of Moriarty’s. | ⭐⭐⭐ |
| DFIR | [3: The Enduring Echo](</The Enduring Echo/>) | LeStrade passes a disk image artifacts to Watson. It's one of the identified breach points, now showing abnormal CPU activity and anomalies in process logs. | ⭐⭐ |
| DFIR | [4: The Tunnel Without Walls](</The Tunnel Without Walls/>) | A memory dump from a connected Linux machine reveals covert network connections, fake services, and unusual redirects. Holmes investigates further to uncover how the attacker is manipulating the entire network! | ⭐⭐⭐⭐ |
| Malware Analysis | [5: The Payload](</The Payload/>) | With the malware extracted, Holmes inspects its logic. The strain spreads silently across the entire network. Its goal? Not destruction-but something more persistent…friends. | ⭐⭐⭐⭐ |