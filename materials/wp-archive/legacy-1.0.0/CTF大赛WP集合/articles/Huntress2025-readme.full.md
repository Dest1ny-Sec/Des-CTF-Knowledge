---
title: "readme"
contest: "Huntress2025"
year: "2025"
difficulty: "medium"
vuln_type: "forensic_stego"
attack_chain: "Category: Warmups"
key_payload: "flag{d60ea9faec46c2de1c72533ae3ad11d7}"
one_liner: "readme"
lesson: "|"
quality: "medium"
full_path: "Huntress2025-readme.full.md"
meta_path: "Huntress2025-readme.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "readme"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 1
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/sp34rh34d/CTF-writeups/blob/main/Huntress2025/Maximum Sound/readme.md"
wp_author: "sp34rh34d"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（sp34rh34d-CTF-writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: sp34rh34d-CTF-writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# readme

## Chall description
```
Category: Warmups
Dang, this track really hits the target! It sure does get loud though, headphone users be warned!!
```

## Procedure
After try with a lot of stego tools, I decided to try with `SSTV`, and I was able to recover a `PNG` file with a stranger image.\
`sstv -d ~/Downloads/maximum_sound.wav -o ~/result.png`


<img width="320" height="256" alt="result" src="https://github.com/user-attachments/assets/8cc6ce71-562b-49be-a767-dec8121b25a1" />

After read about, I found this reference, this was a `MaxiCode`. Ahhhh that's why his name is `Maximum` 🫠
<img width="1764" height="958" alt="image" src="https://github.com/user-attachments/assets/4dba7d0f-91a5-4502-a707-ec28f5bfe380" />

Now I was able to recover the flag using this online [tool](https://products.aspose.app/barcode/recognize/maxicode#/recognized)
<img width="800" height="595" alt="Screenshot 2025-10-03 at 11 31 33 PM" src="https://github.com/user-attachments/assets/62442c4c-baf2-4a48-978c-029994ae0534" />

Flag `flag{d60ea9faec46c2de1c72533ae3ad11d7}`
