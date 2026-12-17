---
title: "Popcnt Oracle -- BlackHat MEA 2026"
contest: "Unknown CTF"
year: "2026"
difficulty: "medium"
vuln_type: "crypto_rsa"
attack_chain: "text → sudo apt install -y python3 python3-pip && pip3 install pwntools pycryptodome"
key_payload: "pwntools pycryptodome / from pwn import remote"
one_liner: "Popcnt Oracle -- BlackHat MEA 2026"
lesson: "|"
quality: "medium"
full_path: "Unknown CTF-Popcnt Oracle -- BlackHat MEA 2026.full.md"
meta_path: "Unknown CTF-Popcnt Oracle -- BlackHat MEA 2026.meta.md"
images_removed: true
images_removed_count: 3
schema_version: "v3.1.0-GitHub-Import"
summary: "Popcnt Oracle -- BlackHat MEA 2026"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 4
images_count: 3
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/secopssite/BHMEA26/blob/main/crypto/popcnt-oracle.md"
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

# Popcnt Oracle -- BlackHat MEA 2026

<div align="center">

# Popcnt Oracle -- BlackHat MEA 2026

![Difficulty](https://img.shields.io/badge/Difficulty-Medium-orange?style=for-the-badge)
![Category](https://img.shields.io/badge/Category-Crypto-blue?style=for-the-badge)
![Status](https://img.shields.io/badge/Status-Solved-brightgreen?style=for-the-badge)

</div>

> Educational, authorized CTF environment (BlackHat MEA Qualification CTF 2026).

## Challenge Information

| Field | Value |
|-------|-------|
| Name | Popcnt Oracle |
| Category | Crypto |
| Difficulty | Medium |
| Solves | ~278 |
| Prompt | *"Poping Shower!"* |
| Flag | per-instance — example: `BHFlagY{7ec59fc32589300df70f41b11db3e6ec}` |

## Overview

An RSA challenge with a **Hamming-weight oracle**: for a chosen value you learn
`HW(a·m mod n)` — the popcount of a *multiplied* plaintext. Using RSA's multiplicative
homomorphism you multiply the ciphertext by `a^e`, then recover the plaintext **bit by
bit** with inverse-halving and complement queries (a `3m` query resolves the
equal-weight ambiguity). Finally verify with `pow(m,e,n) == c`.

> Correction vs. our original notes: this is a **direct bit-recovery** off the HW oracle,
> **not** a Ben-Or/Tiwari recurrence reconstruction.

## Analysis

```text
Oracle          : HW(m)                     (Hamming weight / popcount)
RSA transform   : c' = c * a^e mod n   ->   HW(a * m mod n)
Bit recovery    : inverse halving + complement query
Ambiguity fix   : query 3*m
Verification    : pow(m, e, n) == c
```

Multiplying the ciphertext by an encryption of a chosen `a` gives the Hamming weight of
`a·m mod n`. Choosing `a = 2^{-1} mod n` (inverse halving) shifts `m` right by one bit:
comparing `HW(m)` with `HW(m/2)` reveals the LSB (whether a 1-bit was shifted out), and a
complement query disambiguates. A `3·m` query resolves cases where two candidates share
the same weight. Iterate to recover all bits of `m`.

## Enumeration

```bash
sudo apt install -y python3 python3-pip && pip3 install pwntools pycryptodome
nc <HOST> <PORT>     # learn: how to send a query, that it returns HW of the derived value
```

## Solution

```python
from pwn import remote
from Crypto.Util.number import inverse
io = remote("HOST", PORT)
n, e, c = <from_prompt>

def hw_query(a):                     # returns HW(a*m mod n) via c*a^e
    cprime = (c * pow(a, e, n)) % n
    io.sendlineafter(b"c:", str(cprime).encode())
    return int(io.recvline().split()[-1])

inv2 = inverse(2, n)
# recover bits with inverse-halving + complement; use HW(3*m) to break ties
# ... reconstruct m, then verify:
assert pow(m, e, n) == c
print(long_to_bytes(m))              # contains the flag
```

```bash
python3 solve.py HOST PORT
```

## Flag

Per-instance. Example from a solved run: `BHFlagY{7ec59fc32589300df70f41b11db3e6ec}`
(md5-style suffix generated per instance — re-solve for your own).

## Notes / gotchas

- A Hamming-weight oracle + RSA malleability (`c·a^e`) = bit-by-bit plaintext recovery
  via inverse-halving; the `3·m` query is the trick for equal-weight ambiguities.

## References

- Official author writeup + solver:
  [stack1245/BlackHat-MEA-Qualification-CTF-2026](https://github.com/stack1245/BlackHat-MEA-Qualification-CTF-2026)
  → `crypto/Popcnt Oracle/` (`solve.py`, `writeup/en.md`, `analysis/original-write-up.md`).

## Tooling

pwntools, pycryptodome; RSA multiplicative homomorphism + HW-oracle bit recovery.
