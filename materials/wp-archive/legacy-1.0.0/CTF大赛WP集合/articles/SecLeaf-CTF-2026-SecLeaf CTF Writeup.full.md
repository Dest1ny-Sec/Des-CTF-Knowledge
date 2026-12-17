---
title: "SecLeaf CTF Writeup"
contest: "SecLeaf-CTF-2026"
year: "2026"
difficulty: "medium"
vuln_type: "crypto"
attack_chain: "U2VjTGVhZntiNDUzNjRfMXNfbjB0XzNuY3J5cHQxMG59 → echo \"U2VjTGVhZntiNDUzNjRfMXNfbjB0XzNuY3J5cHQxMG59\" | base64 -d"
key_payload: "|"
one_liner: "SecLeaf CTF Writeup"
lesson: "|"
quality: "medium"
full_path: "SecLeaf-CTF-2026-SecLeaf CTF Writeup.full.md"
meta_path: "SecLeaf-CTF-2026-SecLeaf CTF Writeup.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "SecLeaf CTF Writeup"
category: "crypto"
subcategory: "crypto"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 4
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/N4P1x/Writeups/blob/main/SecLeaf-CTF-2026/crypto/military_grade_encryption Writeup.md"
wp_author: "N4P1x"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（N4P1x-Writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: N4P1x-Writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# SecLeaf CTF Writeup

# SecLeaf CTF Writeup

**Challenge Name:** Encrypted Military Transmission  
**Author:** N4P1

## Overview

We were given an encrypted transmission file (`encrypted.txt`) and tasked with recovering a hidden message. The challenge suggested that the encryption scheme was unknown, so initial analysis was required to determine the encoding method.

## File Analysis

The content of the file was:

```
U2VjTGVhZntiNDUzNjRfMXNfbjB0XzNuY3J5cHQxMG59
```

At first glance, the string appears to be random alphanumeric characters ending with `=` padding, which is a strong indicator of **Base64 encoding**.

## Decoding Process

Base64 is commonly used for encoding binary data into ASCII text. To decode it, we used any standard Base64 decoder (Linux `base64`, CyberChef, or Python).

### Command used:

```
echo "U2VjTGVhZntiNDUzNjRfMXNfbjB0XzNuY3J5cHQxMG59" | base64 -d
```

## Result

The decoded output was:

```
SecLeaf{b45364_1s_n0t_3ncrypt10n}
```

## Flag

```
SecLeaf{b45364_1s_n0t_3ncrypt10n}
```

## Conclusion

This challenge was a simple encoding identification task rather than real encryption. The key takeaway is to always check for common encodings like Base64 when encountering structured alphanumeric strings, especially in CTF environments.