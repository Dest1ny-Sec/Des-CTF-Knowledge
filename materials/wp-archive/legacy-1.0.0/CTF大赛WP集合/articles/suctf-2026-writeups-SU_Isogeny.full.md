---
title: "SU_Isogeny"
contest: "suctf-2026-writeups"
year: "2026"
difficulty: "medium"
vuln_type: "crypto_aes"
tags:
  - "Crypto"
  - "Difficulty"
  - "Hard"
  - "Flag"
  - "SUCTF"
  - "Actu41ly_th1s_iS_4_Pr0blem_7hat_w4s_s0lved_1n_2023_https"
  - "eprint"
  - "iacr"
attack_chain: "A·B + 2A - 2B + 12 ≡ 0 (mod p) → thon"
key_payload: "CTF{Actu41ly_th1s_iS_4_Pr0blem_7hat_w4s_s0lved_1n_2023_https://eprint.iacr.org/2023/1409}"
one_liner: "SU_Isogeny"
lesson: "- **CIHNP**: The isogeny HNP reduces shared secret recovery to Coppersmith when ~54% of MSBs are known
- **2-isogeny = bilinear**: The key formula `A·B + 2A - 2B + 12 = 0` is degree 1 in each variable — much simpler than using modular polynomials (degree 24+)
- **[N/3] = 2-isogeny**: For CSIDH-512, the 2-isogeny corresponds to the class group element N/3, accessible via the all-ones exponent vector
- **flatter >> FPLLL**: For 125×125 lattices with 3000+ bit entries, flatter (20s) is ~100x faster"
quality: "medium"
full_path: "suctf-2026-writeups-SU_Isogeny.full.md"
meta_path: "suctf-2026-writeups-SU_Isogeny.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "SU_Isogeny"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 3
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hax1ng/suctf-2026-writeups/blob/main/crypto/SU_Isogeny.md"
wp_author: "hax1ng"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（suctf-2026-writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: suctf-2026-writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# SU_Isogeny

# SU_Isogeny

**Category:** Crypto | **Difficulty:** Hard (606pt) | **Flag:** `SUCTF{Actu41ly_th1s_iS_4_Pr0blem_7hat_w4s_s0lved_1n_2023_https://eprint.iacr.org/2023/1409}`

## TL;DR
CSIDH-512 key exchange where the server leaks the top 311 of 511 bits of the shared secret. Recover the full secret using the Commutative Isogeny Hidden Number Problem (CIHNP) attack from eprint 2023/1409 — Coppersmith's method on bilinear 2-isogeny relations.

## What We're Given
- Source: `main.sage` implementing CSIDH-512 with CSI-FiSh parameters (74 primes: 3-373 + 587)
- Server with 4 options: get public keys, get "gift" (partial shared secret), get encrypted flag, exit
- The gift leaks `int(shared_secret) >> 200` — the top 311 bits of the 511-bit Montgomery coefficient

## Initial Recon
- The prime `p = 4 * prod(primes) - 1` is the standard CSIDH-512 prime
- CSI-FiSh class group data is publicly available: cyclic group of order N ≈ 2^258, with known dlogs and HKZ basis
- The `cal` function is deterministic — standard CSIDH with double quadratic twist
- The gift uniquely determines the shared secret (supersingular curves have density ~2^{-252}, so at most one valid coefficient exists in any 2^200 range)

## The Vulnerability / Trick
The attack is the **Commutative Isogeny Hidden Number Problem** from the paper "Solving the Hidden Number Problem for CSIDH and CSURF via Automated Coppersmith" (eprint 2023/1409, Meers & Nowakowski).

**Key insight**: The 2-isogeny on Montgomery curves y²=x³+Ax²+x gives a **bilinear** relation:
```
A·B + 2A - 2B + 12 ≡ 0 (mod p)
```
where B = 2(A+6)/(2-A) is the Montgomery coefficient of the 2-isogeny codomain.

Crucially, the 2-isogeny corresponds to class group element N/3 (verified: [N/3]·E₀ = E₆ = 2-isogeny of E₀). This means we can use the server's oracle to obtain the MSBs of B and C (the forward and backward 2-isogeny neighbors of the shared secret).

With ~61% of MSBs known (threshold is ~54%), **Coppersmith's method** on three bilinear equations in three unknowns recovers the LSBs.

## Building the Exploit

### Step 1: Collect oracle data (single server connection)
```python
# Get public keys
pkA, pkB = get_pubkeys()
# Get shared secret MSBs: A >> 200
gift_A = get_gift(pkA, pkB)
# Compute [N/3]*E_pkA locally (exponent vector all-ones)
N3_pkA = csidh_action(pkA, [1]*74)
# Get B = f(c+N/3) MSBs from oracle
gift_B = get_gift(N3_pkA, pkB)
# Compute [2N/3]*E_pkA locally (exponent vector all-(-1))
two_N3_pkA = csidh_action(pkA, [-1]*74)
# Get C = f(c+2N/3) MSBs from oracle
gift_C = get_gift(two_N3_pkA, pkB)
# Get encrypted flag
ct = get_flag()
```

### Step 2: Set up Coppersmith (3 bilinear equations)
```sage
A0 = gift_A * 2^200  # MSB of A
B0 = gift_B * 2^200  # MSB of B
C0 = gift_C * 2^200  # MSB of C

f1 = (A0+x)*(B0+y) + 2*(A0+x) - 2*(B0+y) + 12  # A→B
f2 = (C0+z)*(B0+y) + 2*(B0+y) - 2*(C0+z) + 12  # B→C
f3 = (A0+x)*(C0+z) - 2*(A0+x) + 2*(C0+z) + 12  # A→C
```

### Step 3: Run automated Coppersmith (eprint 2023/1409 code)
With multiplicity i=2, the monomial set M = (f1·f2·f3)² has 125 monomials, giving a 125×125 lattice. The `constructOptimalShiftPolys` function builds the lattice in <1 second. **flatter** reduces the lattice in ~20 seconds (vs hours with FPLLL).

### Step 4: Extract roots and decrypt
The reduced basis yields 124 short polynomials. Groebner basis over small primes + CRT recovers the unknown LSBs x, y, z. Then `shared = A0 + x` gives the exact shared secret, and `sha256(str(shared))` gives the AES key.

## Key Takeaways
- **CIHNP**: The isogeny HNP reduces shared secret recovery to Coppersmith when ~54% of MSBs are known
- **2-isogeny = bilinear**: The key formula `A·B + 2A - 2B + 12 = 0` is degree 1 in each variable — much simpler than using modular polynomials (degree 24+)
- **[N/3] = 2-isogeny**: For CSIDH-512, the 2-isogeny corresponds to the class group element N/3, accessible via the all-ones exponent vector
- **flatter >> FPLLL**: For 125×125 lattices with 3000+ bit entries, flatter (20s) is ~100x faster than FPLLL (hours)
- **CSI-FiSh data**: The publicly available class group data (dlogs, HKZ basis) from the CSI-FiSh signature scheme is essential
