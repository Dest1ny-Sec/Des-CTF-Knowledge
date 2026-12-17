---
title: "README"
contest: "GreyCatTheFlagCTF2025"
year: "2025"
difficulty: "medium"
vuln_type: "web_rce"
attack_chain: "x/8bx $rdx → RDX = 0xc1de1494171d9e2f → Breaking into a password-protected executable."
key_payload: "|"
one_liner: "README"
lesson: "|"
quality: "medium"
full_path: "GreyCatTheFlagCTF2025-README.full.md"
meta_path: "GreyCatTheFlagCTF2025-README.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "README"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 4
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/MaaSecLab/CTF-Writeups/blob/main/GreyCatTheFlagCTF2025/EZPZ/REVERSING_101/README.md"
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

## Reversing 101

### Problem Description

The challenge consists of two parts:

1. Breaking into a password-protected executable.
2. Passing the knowledge verification quiz.

---

### Solution

By analyzing the decompiled source code of the software, we observe the following:

#### 1. Main Flow

* Reads password input.
* Calls function `a()` to get the password length (a custom implementation of `strlen`).
* Checks if the password length is exactly 15 characters.
* Calls function `b()`, a deterministic key generation algorithm (returns the same key every time).
* Calls function `c()`, which performs **RC4 encryption** using the password and a key passed via the `RDX` register.

---

### Exploitation Steps

1. **Set a breakpoint** at function `c`, then enter a 15-character password.

2. When the breakpoint is hit, **inspect the `RDX` register** to retrieve the encryption key (```x/8bx $rdx```):

   ```
   RDX = 0xc1de1494171d9e2f
   ```

3. **Extract the encrypted password** (the `enc` array) by printing its contents in GDB (```x/15bx &enc```):

   ```
   0x406058 <enc+0>:  0xd1  0x58  0x15  0x8a  0xee  0xb5  0xbb  0x52
   0x406060 <enc+8>:  0x0c  0x6b  0xa4  0xab  0x6d  0x7d  0xb7
   ```

---

### Final Step

Write a simple Python script to decrypt the `enc` array using the RC4 algorithm and the extracted key. Since RC4 is symmetric, decryption is straightforward.

Once decrypted, you just need to complete the quiz on the server with the things found along the way and you get the flag.

