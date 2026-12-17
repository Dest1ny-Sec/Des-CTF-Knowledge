---
title: "README"
contest: "FortID2025"
year: "2025"
difficulty: "medium"
vuln_type: "web_rce"
attack_chain: "|"
key_payload: "|"
one_liner: "README"
lesson: "|"
quality: "medium"
full_path: "FortID2025-README.full.md"
meta_path: "FortID2025-README.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "README"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/MaaSecLab/CTF-Writeups/blob/main/FortID2025/PWN/PROTECT_THE_ENVIRONMENT/README.md"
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

## Protect the Environment 

### Problem Description
Protect the earth? We can't even protect our environment variables...

### Solution

The author of the challenge gives us three files, libc version 2.27, the c code and the executable file. Inside the source code we can find a simple main function that reads a 64 byte string that holds the name of the operation the user wants to perform and another 64 bytes that with the name of the environment variable on which the user wants to perform the operation. 

The source code has implemented the 2 operations, the "protect" and "print" operations. The "print" operation prints the value of the variable to the terminal and the "protect" operation performs a single rot13 rotation on the Value assigned to the key. Since the entire implementation is very secure, we must find a way to print the value of the "FLAG" variable, despite it being disallowed by the program. 

The "getenv()" function works by looking at the memory where the environment variables are stored, and returns the VALUE of the KEY that matches with the name that is passed to it. By tricking the program into printing the value of FLAG, by using a different alias, we would be able to get the flag. Since we know how the flags are formatted "FortID{...}" we would also know the first 7 characters of the Value of the FLAG variable, and their subsequent rotated versions. The 'F' character is 19 rotations away from '='. With some local testing, I found out that using "print x" with the value of FLAG looking similar to "FLAG=x=..." wouldn't work, but calling "print FLAG=x" would. We can make this approach even more powerful by immediately replacing the 'x' with a '='. As a result we would have "FLAG==...", with "print FLAG" and "print FLAG=" pointing to the same area in memory (without the first character, which is replaced by '=') while using different aliases. We can rotate (protect) the VALUE of FLAG 19 times, to turn the 'F' from "FortID{...}" into a '='. Then we can use "print FLAG=" to get the rotated flag (with the '=' added to the front), and putting that through a reverse rot13 algorithm, we get the flag.


Have a great day :)
github.com/johnnnathan
