---
title: "SU_old_bin"
contest: "suctf-2026-writeups"
year: "2026"
difficulty: "medium"
vuln_type: "crypto_lcg"
tags:
  - "Reversing"
  - "Difficulty"
  - "Hard"
  - "Flag"
  - "flag"
attack_chain: "$ file old.bin → thon → Peel through firmware obfuscation layers (XOR → IMG0 → XZ → corrupted ELF)"
key_payload: "python3 solve3.py / flag{3putis6omqi3u7034722576kpze4udduejoko8zr3e6ozvp8mosm6065q1}"
one_liner: "SU_old_bin"
lesson: "- **Firmware challenges have layers**: XOR obfuscation → image format → compression → corrupted ELF headers. Peel them one at a time.
- **Not all ciphers are invertible**: The `x ^= f(x)` pattern where `f` depends on `x` creates a non-bijective mapping. Recognize it early and plan for brute-force preimage search instead of trying to algebraically invert.
- **Python operator precedence kills**: `^` has lower precedence than `+` in Python (and C!). Always parenthesize mixed XOR/arithmetic expressi"
quality: "medium"
full_path: "suctf-2026-writeups-SU_old_bin.full.md"
meta_path: "suctf-2026-writeups-SU_old_bin.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "SU_old_bin"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 9
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hax1ng/suctf-2026-writeups/blob/main/rev/su_old_bin.md"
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

# SU_old_bin

# SU_old_bin

**Category:** Reversing | **Difficulty:** Hard | **Flag:** `flag{3putis6omqi3u7034722576kpze4udduejoko8zr3e6ozvp8mosm6065q1}`

## TL;DR
An "old firmware" image contains a MIPS64 network server that validates a flag through a custom modified SM4 cipher. The firmware is XOR-obfuscated, the ELF has a corrupted magic, the GOT is trashed, and the mixing layer is non-invertible — so you can't just "decrypt backwards." Instead, decrypt the SM4 layer, reverse the substitution, then brute-force the non-invertible mixing layer by enumerating all 256 possible inputs per byte.

## What We're Given
A single file `old.bin` (339KB) described as "old firmware." The flag format is `flag{xxxxx}`.

## Initial Recon

```bash
$ file old.bin
old.bin: data
$ xxd old.bin | head -1
00000000: 3632 384f 7b7f 7f7f 577f 7f7f 7f5f 7f7f  628O{...W...._..
```

Not immediately recognizable. The `7f` byte dominates the file (2459 occurrences), which is suspiciously the most common byte. In firmware, padding is usually `0xFF`. If the entire file is XORed with `0x7F`, then `0x7F ^ 0x7F = 0x00` (padding), and the first bytes `36 32 38 4F` become `49 4D 47 30` = **"IMG0"** — a firmware image header!

```python
decoded = bytes([b ^ 0x7f for b in data])
# First bytes: IMG0....(...UBHDRv1U-Boot 1.1.3 (HN build)
# Board: malta     <- MIPS Malta!
# Build: CTF-BUILD
```

This is a U-Boot firmware image for a **MIPS Malta** board. The firmware contains multiple segments including XZ-compressed payloads.

### Extracting the ELF

The main payload is XZ-compressed at offset `0x2028` (785KB decompressed). The first 4 bytes of the decompressed payload are `48 95 9c 81` instead of the expected `7f 45 4c 46` (ELF magic) — someone corrupted just the magic bytes. Fix them and we get:

```
ELF 64-bit LSB executable, MIPS, MIPS64 rel2 version 1 (SYSV), statically linked, stripped
```

Key strings in the binary: `VALIDATION_SUCCESS`, `VALIDATION_FAILURE`, `bootcmd=run ctf_boot`.

## The Vulnerability / Trick

This challenge tests your ability to:
1. Peel through firmware obfuscation layers (XOR → IMG0 → XZ → corrupted ELF)
2. Reverse-engineer a custom modified SM4 block cipher on a MIPS64 architecture
3. Recognize that one layer of the cipher is **non-invertible** and adapt your approach

### The Cipher Architecture

The binary is a network server (port 5534) that validates a 64-byte flag input through a multi-layer cipher:

```
Input (flag bytes, 64B)
    │
    ▼
[1] Initial XOR: buf[i] = input[i] ^ (key_table[(i*7)&0x3f] + i)
    │
    ▼
[2] Mixing (6 rounds, PRNG-seeded):
    For each round r, random value v:
      buf[i] ^= (v + i + r)         ← XOR with key stream
      buf[i] = rotl1_byte(buf[i])    ← rotate left 1 bit
      buf[i] ^= SBOX[buf[i] + r*13] ← NON-INVERTIBLE: x ^= f(x)
    │
    ▼
[3] Substitution/Permutation:
    result[i] = SBOX[buf[perm[i]] ^ mix_table[i%48]] ^ key_table[i]
    │
    ▼
[4] Modified SM4 Encryption (4 blocks, ECB):
    - 34 rounds (not standard 32)
    - Round function: (T(x1⊕x2⊕x3⊕rk) ⊕ x0) + 0x1337
    - Mid-round XOR injections at rounds 8, 16, 24
    - Custom FK/CK constants, shifted S-box, extra XOR constants
    │
    ▼
[5] Compare with 64 expected ciphertext bytes
```

The **critical insight** is in step 2: `buf[i] ^= SBOX[(buf[i] + k) & 0xff]`. This is the operation `x ← x ⊕ f(x)`, which is a **non-bijective** (many-to-one) function — meaning there's no algebraic inverse. You can't just "undo" this step. Multiple different inputs can produce the same output.

### Key Generation

All key material (key_table, perm_table, mix_table) is derived deterministically from a hardcoded seed using **xoshiro256\*\*** PRNG, initialized via **SplitMix64**:

```python
seed = [0xfff55731369d7563, 0x16e58eb22fbd5c72,
        0x3632ed844c43f5b0, 0x390980a442221584]
```

The PRNG state is "frozen" after 223 calls (64 for key_table + 63 for shuffle + 96 for mix_table). Subsequent uses (challenge/response, mixing) operate on **copies** of this frozen state, so the original never advances.

## Building the Exploit

### Step 1: Reproduce the PRNG and Key Tables

Implement xoshiro256** and SplitMix64, seed from the hardcoded values, and generate key_table (64 bytes), perm_table (64 elements, Fisher-Yates shuffled), and mix_table (48 bytes). This requires exactly 223 PRNG calls.

### Step 2: Decrypt SM4 (Layer 4, reverse)

The SM4 key is derived from the constants `0x0123456789abcdef` and `0xfedcba9876543210` (the standard SM4 test key, but with **custom FK, CK values** and modifications):
- Custom FK: `[0xa3b1baf1, 0x56aa3367, 0x677d91a0, 0xb27022eb]`
- Custom CK: 32 values similar to standard but with modified low bytes
- 34 rounds with `+0x1337` added to round output
- S-box shifted by `+0x37` in lookup (effectively `SM4_SBOX[(x+0x36) & 0xff]`)
- `0xdeadbeef` XOR in cipher_rotl (cancels out due to even number of applications)

Decryption is straightforward: reverse the final swap, reverse the 34 rounds in reverse order, undo the initial `0xAAAAAAAA` XOR.

### Step 3: Reverse Substitution (Layer 3, reverse)

```python
for i in range(0x40):
    sbox_out = decrypted[i] ^ key_table[i]
    sbox_in = inv_sbox[sbox_out]
    buf[perm_table[i] & 0x3f] = sbox_in ^ mix_table[i % 0x30]
```

### Step 4: Reverse the Non-Invertible Mixing (Layer 2, brute-force)

This is the key challenge. For each byte position and each mixing round, we have `x ← x ⊕ SBOX[(x + k) & 0xff]`. To reverse this, we brute-force: try all 256 possible input values and check which produces the known output.

```python
for round_num in range(5, -1, -1):
    v = round_randoms[round_num]
    for i in range(0x3f, -1, -1):
        k = (round_num * 13) & 0xff
        current = buf[i]
        # Find old such that old ^ SBOX[(old + k) & 0xff] == current
        for old in range(256):
            if old ^ SBOX[(old + k) & 0xff] == current:
                buf[i] = old
                break
        buf[i] = rotr1_byte(buf[i])       # undo rotl1
        buf[i] ^= (v + i + round_num)     # undo XOR
```

In practice, `x ⊕ SBOX[x + k]` is close enough to bijective that most positions have a unique preimage. Where multiple candidates exist, the `flag{` prefix constraint resolves the ambiguity.

### Step 5: Reverse Initial XOR (Layer 1, trivial)

```python
flag[i] = buf[i] ^ ((key_table[(i*7) & 0x3f] + i) & 0xff)
```

### Bugs That Cost Hours

Two subtle Python bugs nearly derailed the solve:

1. **Operator precedence**: `T_enc(...) ^ x[0] + 0x1337` in Python evaluates as `T_enc(...) ^ (x[0] + 0x1337)` because `+` binds tighter than `^`. The binary does `(T_enc(...) ^ x[0]) + 0x1337`. Fix: explicit parentheses.

2. **XOR vs assignment**: Binary Ninja's decompilation showed `buf[i] = SBOX[...]`, but the actual MIPS assembly uses `xor` — it's `buf[i] ^= SBOX[...]`. This changes the mixing from invertible (simple inverse S-box lookup) to non-invertible (requires brute-force preimage search).

## Running It

```
$ python3 solve3.py
FK: ['0xa3b1baf1', '0x56aa3367', '0x677d91a0', '0xb27022eb']
IV words: ['0xefcdab89', '0x67452301', '0x10325476', '0x98badcfe']
SM4 roundtrip OK

=== Decrypting expected ciphertext ===
After SM4 decrypt: [64 hex bytes]
After reverse subst: [64 hex bytes]
After reverse mixing: [64 hex bytes]

Detected input length: 62
FLAG FOUND: flag{3putis6omqi3u7034722576kpze4udduejoko8zr3e6ozvp8mosm6065q1}
```

Verified by forward-encrypting the flag through all layers — the output matches the expected ciphertext byte-for-byte.

## Key Takeaways

- **Firmware challenges have layers**: XOR obfuscation → image format → compression → corrupted ELF headers. Peel them one at a time.
- **Not all ciphers are invertible**: The `x ^= f(x)` pattern where `f` depends on `x` creates a non-bijective mapping. Recognize it early and plan for brute-force preimage search instead of trying to algebraically invert.
- **Python operator precedence kills**: `^` has lower precedence than `+` in Python (and C!). Always parenthesize mixed XOR/arithmetic expressions. This is a classic CTF debugging trap.
- **Decompiler output can lie**: Binary Ninja showed `=` where the assembly clearly used `xor`. Always verify critical operations against the disassembly, especially for unfamiliar architectures like MIPS64.
- **Statically-linked stripped binaries are tough**: No symbols, no dynamic linking hints. Pattern-match against known PRNGs (xoshiro256**, SplitMix64) and ciphers (SM4 S-box, Feistel structure) to accelerate analysis.
- **Corrupted GOT doesn't mean corrupted code**: The code and read-only data were fine — only the writable data segment (GOT) had garbage, preventing execution but not static analysis.
