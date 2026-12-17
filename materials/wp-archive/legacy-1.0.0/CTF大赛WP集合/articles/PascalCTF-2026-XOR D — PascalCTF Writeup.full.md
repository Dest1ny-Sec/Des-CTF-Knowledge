---
title: "XOR D — PascalCTF Writeup"
contest: "PascalCTF-2026"
year: "2026"
difficulty: "medium"
vuln_type: "crypto"
attack_chain: "thon"
key_payload: "|"
one_liner: "XOR D — PascalCTF Writeup"
lesson: "|"
quality: "medium"
full_path: "PascalCTF-2026-XOR D — PascalCTF Writeup.full.md"
meta_path: "PascalCTF-2026-XOR D — PascalCTF Writeup.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "XOR D — PascalCTF Writeup"
category: "crypto"
subcategory: "crypto"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 1
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/MaaSecLab/CTF-Writeups/blob/main/PascalCTF-2026/CRYPTO/XorD/Xord.md"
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

# XOR D — PascalCTF Writeup

# XOR D — PascalCTF Writeup

## Challenge Description
We are given a Python script and a ciphertext file. The script seeds Python's RNG with a constant value and XORs a generated keystream with the flag.

## Vulnerability
The RNG is seeded with a fixed value (`1337`), making the keystream predictable.

## Solution
Re-generate the same keystream and XOR it with the ciphertext.

## Exploit Code
```python
import random

random.seed(1337)
with open("output.txt") as f:
    data = bytes.fromhex(f.read().strip())

keystream = bytes(random.getrandbits(8) for _ in range(len(data)))
flag = bytes(a ^ b for a,b in zip(data, keystream))
print(flag.decode())
```

