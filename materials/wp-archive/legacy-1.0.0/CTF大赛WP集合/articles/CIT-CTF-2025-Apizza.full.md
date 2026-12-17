---
title: "Apizza"
contest: "CIT-CTF-2025"
year: "2025"
difficulty: "medium"
vuln_type: "crypto_hash"
attack_chain: "GPS Latitude                    : 41 deg 18' 29.88\" N"
key_payload: "|"
one_liner: "Apizza"
lesson: "|"
quality: "medium"
full_path: "CIT-CTF-2025-Apizza.full.md"
meta_path: "CIT-CTF-2025-Apizza.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Apizza"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 1
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/ctf-cit/CIT-CTF-2025/blob/main/osint/apizza/apizza.md"
wp_author: "ctf-cit"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（CIT-CTF-2025）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: CIT-CTF-2025"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Apizza

# Apizza

Everyone always talks about how good New Haven style pizza is. It's the kind of pizza you simply feel in your bones afterwards.

**SHA256:** `e7ea064509425e93d1773518d6a23143fe0fd00b5e8b4103e6da884e098a358d`

## Solution

The picture is a Google Earth screenshot of Frank Pepe's Pizza in New Haven. However, running `exiftool` against the image reveals a set of coordinates that lead to the Skull and Bones secret society building in New Haven which was the flag. Note that the flag had a few acceptable formats which were not listed below.

```
GPS Latitude                    : 41 deg 18' 29.88" N
GPS Longitude                   : 72 deg 55' 48.00" W
GPS Position                    : 41 deg 18' 29.88" N, 72 deg 55' 48.00" W
```

## Flag

> `CIT{skull_and_bones}`

