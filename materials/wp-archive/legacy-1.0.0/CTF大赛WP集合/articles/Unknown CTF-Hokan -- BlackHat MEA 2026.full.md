---
title: "Hokan -- BlackHat MEA 2026"
contest: "Unknown CTF"
year: "2026"
difficulty: "medium"
vuln_type: "crypto_hash"
attack_chain: "text → sudo apt install -y python3 python3-pip sagemath → Query the oracle at 8 chosen points (small fixed vectors work)."
key_payload: "pwntools / pwntools."
one_liner: "Hokan -- BlackHat MEA 2026"
lesson: "|"
quality: "medium"
full_path: "Unknown CTF-Hokan -- BlackHat MEA 2026.full.md"
meta_path: "Unknown CTF-Hokan -- BlackHat MEA 2026.meta.md"
images_removed: true
images_removed_count: 3
schema_version: "v3.1.0-GitHub-Import"
summary: "Hokan -- BlackHat MEA 2026"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 3
images_count: 3
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/secopssite/BHMEA26/blob/main/crypto/hokan.md"
wp_author: "secopssite/ShadyHackers"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（BHMEA26）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: BHMEA26"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Hokan -- BlackHat MEA 2026

<div align="center">

# Hokan -- BlackHat MEA 2026

![Difficulty](https://img.shields.io/badge/Difficulty-Medium-orange?style=for-the-badge)
![Category](https://img.shields.io/badge/Category-Crypto-blue?style=for-the-badge)
![Status](https://img.shields.io/badge/Status-Solved-brightgreen?style=for-the-badge)

</div>

> Educational, authorized CTF environment (BlackHat MEA Qualification CTF 2026).

## Challenge Information

| Field | Value |
|-------|-------|
| Name | Hokan |
| Category | Crypto |
| Difficulty | Medium |
| Solves | ~142 |
| Prompt | *"...Wait, 8 queries?"* |
| Flag | per-instance — example: `BHFlagY{651a2a5a3f4579b739f4671463cdb0b5}` |

## Overview

The secret is a **sparse multivariate polynomial** (11 variables, total degree ≤ 11, only
5 non-zero terms) with an **unknown modulus**, and you only get **8 oracle evaluations**.
**LLL** finds small integer relations among the evaluations; those relations recover the
monomial **exponent vectors** and **coefficient ratios**, and the **GCD of minors** of the
evaluation matrix pins the hidden modulus.

## Analysis

```text
Model    : sparse polynomial over 11 variables, total degree <= 11, 5 nonzero terms
Oracle   : 8 samples
Recovery : LLL -> exponent vectors -> coefficient ratios -> GCD of minors -> modulus
```

Lattice reduction on a matrix built from the 8 evaluations yields short integer relations.
Those relations determine which monomials are present (their exponent vectors) and the
ratios between their coefficients; taking the **GCD of the minors** of the sample matrix
recovers the modulus that everything is reduced under. With the modulus and terms known,
solve for the coefficients → the polynomial encodes the flag.

## Enumeration

```bash
sudo apt install -y python3 python3-pip sagemath
pip3 install pwntools
nc <HOST> <PORT>       # confirm: 11 variables, how to send an evaluation point, 8-query cap
```

## Solution

1. Query the oracle at 8 chosen points (small fixed vectors work).
2. Build the evaluation matrix; run **LLL** to get small integer relations → the 5
   monomial **exponent vectors** and coefficient ratios.
3. Compute the **GCD of the minors** to recover the modulus.
4. Solve the resulting linear system for the coefficients → reconstruct the polynomial →
   decode the flag.

```bash
sage solve.sage      # LLL relation-finding + GCD-of-minors modulus recovery
```

## Flag

Per-instance. Example from a solved run: `BHFlagY{651a2a5a3f4579b739f4671463cdb0b5}`
(md5-style suffix generated per instance — re-solve for your own).

## Notes / gotchas

- "Sparse polynomial + tiny query budget + unknown modulus" ⇒ LLL for the relations
  (exponents + coefficient ratios) and **GCD of minors** for the modulus. It's a
  **multivariate** interpolation (11 vars), solved via lattice relations rather than a
  univariate recurrence.

## References

- Official author writeup + solver:
  [stack1245/BlackHat-MEA-Qualification-CTF-2026](https://github.com/stack1245/BlackHat-MEA-Qualification-CTF-2026)
  → `crypto/Hokan/` (`solve.py`, `writeup/en.md`, `analysis/original-write-up.md`).

## Tooling

SageMath (LLL, finite fields, matrix minors), pwntools.
