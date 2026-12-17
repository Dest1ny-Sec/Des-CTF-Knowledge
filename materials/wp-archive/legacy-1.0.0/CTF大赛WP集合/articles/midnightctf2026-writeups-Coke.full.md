---
title: "Coke"
contest: "midnightctf2026-writeups"
year: "2026"
difficulty: "medium"
vuln_type: "crypto_aes"
tags:
  - "Crypto"
  - "Difficulty"
  - "Hard"
  - "Flag"
  - "MCTF"
  - "h4rdc0re_rank_metr1c_extens10n_overb4ck"
attack_chain: "**Distortion Recovery** — Stack Frobenius powers of `Gpub` and compute the kernel to identify the distortion subspace → **Projection** — Project out the distortion to recover the underlying Gabidulin code structure → **Support Recovery** — Use Frobenius relations to recover the evaluation points of the Gabidulin code"
key_payload: "CTF{h4rdc0re_rank_metr1c_extens10n_overb4ck}"
one_liner: "Coke"
lesson: "- Rank metric cryptography is an active area of post-quantum research
- The distortion technique adds security but can be reversed through Frobenius power analysis
- SageMath's `sage.coding.gabidulin_code` module handles the heavy lifting once the code structure is recovered"
quality: "medium"
full_path: "midnightctf2026-writeups-Coke.full.md"
meta_path: "midnightctf2026-writeups-Coke.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Coke"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hax1ng/midnightctf2026-writeups/blob/main/crypto/coke/README.md"
wp_author: "hax1ng"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（midnightctf2026-writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: midnightctf2026-writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Coke

# Coke

**Category:** Crypto | **Difficulty:** Hard | **Flag:** `MCTF{h4rdc0re_rank_metr1c_extens10n_overb4ck}`

## TL;DR
A rank metric code-based cryptosystem using Gabidulin codes with a distortion matrix. We recover the distortion space, project it out, decode the resulting Gabidulin code, and decrypt the AES-encrypted flag.

## The Challenge
We're given a public key matrix `Gpub` over GF(2^64), a ciphertext vector `y`, and AES-encrypted flag data. The cryptosystem is based on rank metric codes — specifically a distorted Gabidulin code.

## Solution
The attack proceeds in four phases:

1. **Distortion Recovery** — Stack Frobenius powers of `Gpub` and compute the kernel to identify the distortion subspace
2. **Projection** — Project out the distortion to recover the underlying Gabidulin code structure
3. **Support Recovery** — Use Frobenius relations to recover the evaluation points of the Gabidulin code
4. **Decoding** — Apply SageMath's built-in Gabidulin decoder (Gao algorithm) to recover the message, then use it to derive the AES key and decrypt the flag

The implementation uses SageMath for finite field arithmetic and Gabidulin code decoding.

## Key Takeaways
- Rank metric cryptography is an active area of post-quantum research
- The distortion technique adds security but can be reversed through Frobenius power analysis
- SageMath's `sage.coding.gabidulin_code` module handles the heavy lifting once the code structure is recovered
