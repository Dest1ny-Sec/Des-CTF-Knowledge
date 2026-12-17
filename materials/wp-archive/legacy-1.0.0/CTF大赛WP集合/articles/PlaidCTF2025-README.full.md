---
title: "README"
contest: "PlaidCTF2025"
year: "2025"
difficulty: "medium"
vuln_type: "reverse"
attack_chain: "|"
key_payload: "|"
one_liner: "README"
lesson: "|"
quality: "medium"
full_path: "PlaidCTF2025-README.full.md"
meta_path: "PlaidCTF2025-README.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "README"
category: "reverse"
subcategory: "reverse"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/MaaSecLab/CTF-Writeups/blob/main/PlaidCTF2025/REV/Prospectin/README.md"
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

## Fool's Gulch 
### Problem Description
Welcome to Fool's Gulch, prospector! Word around the saloon is that old Jeremiah Plaid struck gold somewhere in these hills before he disappeared. His journal entries mention a secret sequence that leads to The Mother Lode - the richest gold vein in all the territory. Can you decipher Jeremiah's cryptic notes and find the treasure that's eluded so many fortune seekers? Enter the correct sequence, and you might just strike it rich! Remember, not all gold that glitters is worth the same. The purer your find, the higher your claim will be valued at the assayer's office.

Old Man Jenkins' map to his modest gold claim has been floating around Fool's Gulch for years. Most think it's worthless, but you've noticed something peculiar in the worn-out corners...

https://plaidctf.com/files/prospectin.cdc5496a4fa3697a4e15149f7493ebfb7e576f674e9ebff8990fc2fa0129375b.tgz

### Solution
An ELF file is given and by looking at it with Ghidra it shows that points can be earned for every if statement that is true (there are 400 of them). Not all statements have to be true and upon further investigation you'll see that some are opposites of each other and can never both be true. I used Z3 with every character of the flag being a variable and all 400 constraints being soft constraints added to the solver. After running this for some sec the flag is returned in hex. Cyberchef is used to translate to UTF-8 and then the string is reversed. 

Have a nice day :D

https://github.com/mlwauben
