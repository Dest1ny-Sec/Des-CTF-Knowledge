---
title: "DISS TRACK - DEADFACE CTF Writeup"
contest: "deadfaceCTF-2025-Writeups"
year: "2025"
difficulty: "medium"
vuln_type: "crypto"
tags:
  - "OSINT"
attack_chain: "|"
key_payload: "|"
one_liner: "DISS TRACK - DEADFACE CTF Writeup"
lesson: "|"
quality: "medium"
full_path: "deadfaceCTF-2025-Writeups-DISS TRACK - DEADFACE CTF Writeup.full.md"
meta_path: "deadfaceCTF-2025-Writeups-DISS TRACK - DEADFACE CTF Writeup.meta.md"
images_removed: true
images_removed_count: 1
schema_version: "v3.1.0-GitHub-Import"
summary: "DISS TRACK - DEADFACE CTF Writeup"
category: "crypto"
subcategory: "crypto"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 1
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/t4mpr/ctf-writeups/blob/main/deadfaceCTF-2025-Writeups/OSINT/diss_track.md"
wp_author: "t4mpr"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（t4mpr-ctf-writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: t4mpr-ctf-writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# DISS TRACK - DEADFACE CTF Writeup

# DISS TRACK - DEADFACE CTF Writeup

**Category:** `OSINT`

## Challenge Description
<img src="https://github.com/t4mpr/ctf-writeups/blob/main/deadfaceCTF-2025-Writeups/OSINT/images/Diss_Track.png?raw=true" alt="Dis-connec-ted" width="200"/> 

>We where looking at the message board and saw that lilith and deephax communicated that they would have a secret way of talking to each other while they ran an attack. We cant make heads or tales of it but we did note that they mentioned Band names and referenced some songs.
>>Enter the answer as deadface{flag text}.

## DISS TRACK - OSINT

- Clues from message board 
https://ghosttown.deadface.io/t/how-do-y-all-decompress-after-ops/84/9
- Conversation between lillith and deephax "Hey Deep, Since you like music so much I put something together for that THING that’s happening.
check it out tell me what you think
34qdvkzNI5IIZUR5kVOpNx"

### Solve

Pasting the 34qdvkzNI5IIZUR5kVOpNx part of what she said into https://open.spotify.com/playlist/34qdvkzNI5IIZUR5kVOpNx
reveals the flag.

![solve](images/Diss_Track-2.png)

``deadface{D!6_7H47_Cr^ZY_rHY7HM!}`` 