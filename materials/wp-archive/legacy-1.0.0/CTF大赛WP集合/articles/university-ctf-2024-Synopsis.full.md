---
title: "Synopsis"
contest: "university-ctf-2024"
year: "2024"
difficulty: "medium"
vuln_type: "pwn_fmt"
attack_chain: ">>> secret = [71, 32, 83, 83, 30, 73, 95, 98]"
key_payload: "|"
one_liner: "Synopsis"
lesson: "|"
quality: "medium"
full_path: "university-ctf-2024-Synopsis.full.md"
meta_path: "university-ctf-2024-Synopsis.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Synopsis"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 1
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hackthebox/university-ctf-2024/blob/main/reversing/[Very Easy] CryoWarmup/README.md"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（university-ctf-2024）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: university-ctf-2024"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Synopsis

<img src="../../assets/banner.png" style="zoom: 80%;" align=center />

<img src="../../assets/htb.png" style="zoom: 80%;" align='left' /><font size="6">CryoWarmup</font>

  10<sup>th</sup> 12 24 / Document No. D24.102.244

  Prepared By: clubby

  Challenge Author: clubby

  Difficulty: <font color=green>Very Easy</font>

  Classification: Official






# Synopsis

CryoWarmup is a Very Easy reversing challenge. Players will answer quiz questions on reverse engineering fundamentals.

## Skills Learned
    - Basics of assembly and decompilers

# Solution

## 1. What libc function is used to check if the password is correct?

`strcmp` is called within `validate_password`

## 2. What is the size of the password buffer, based on the argument to `scanf`?

`%49s` is used as the `scanf` format string, so the length is 49 bytes

## 3. What is the name of the function that modifies the user's input?

`generate_key` takes a pointer to the user input and performs XOR/addition operations on it

## 4. What would be the result of applying the operation from this function to a string containing one character, 'B'? Provide your answer as a hex number, e.g. `0x4f`.

Using Python, `hex((ord('B') ^ 0x2a) + 5)` gives us `0x6d`

## 5. What is printed if the password is correct?

The program prints 'Access granted!'

## 6. How long is the password, based on the value that the user's input is compared against (not including the final null byte)?

The value compared against is 8 bytes long.

## 7. What is the password?

We can use Python to invert the transformation:

```py
>>> secret = [71, 32, 83, 83, 30, 73, 95, 98]
>>> decoded = bytes([(s - 5) ^ 0x2a for s in secret])
>>> decoded
b'h1dd3npw'
```

The password is `h1dd3npw`.
