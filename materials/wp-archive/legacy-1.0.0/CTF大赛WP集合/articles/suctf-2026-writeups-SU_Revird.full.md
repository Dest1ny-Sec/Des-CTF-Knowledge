---
title: "SU_Revird"
contest: "suctf-2026-writeups"
year: "2026"
difficulty: "medium"
vuln_type: "crypto_aes"
tags:
  - "Reverse"
  - "Engineering"
  - "Difficulty"
  - "Hard"
  - "Flag"
  - "SUCTF"
  - "D0_y0U_unD3r5t4nd_Th15_m491c4l_435"
attack_chain: "$ file chal.exe Revird.sys → thon → Calls `FUN_140002f00` (the REAL validation function)"
key_payload: "python3 solve.py / CTF{D0_y0U_unD3r5t4nd_Th15_m491c4l_435?_41218}"
one_liner: "SU_Revird"
lesson: "- **TLS callbacks** can hide the real program logic before `main()` ever runs
- **Process hollowing** is a common malware technique repurposed as a CTF obfuscation layer
- **Exception-based control flow** (INT3, RaiseException, div-by-zero) can hide IOCTL calls from static analysis
- The PRNG cancellation trick is elegant: both sides generate identical streams that XOR away, making the effective operation simpler than it appears
- When analyzing custom crypto, identify which components are stand"
quality: "medium"
full_path: "suctf-2026-writeups-SU_Revird.full.md"
meta_path: "suctf-2026-writeups-SU_Revird.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "SU_Revird"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 3
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hax1ng/suctf-2026-writeups/blob/main/rev/SU_Revird.md"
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

# SU_Revird

# SU_Revird

**Category:** Reverse Engineering | **Difficulty:** Hard | **Flag:** `SUCTF{D0_y0U_unD3r5t4nd_Th15_m491c4l_435?_41218}`

## TL;DR
A Windows EXE uses process hollowing to inject a decrypted worker PE that encrypts the flag through a kernel driver via exception-based IOCTLs. The encryption is custom AES-128-CBC with combined round keys from two separate key expansions, a merged S-box (driver S-box XOR LCG table), doubled ShiftRows, and PRNG cancellation.

## What We're Given
Two files:
- `chal.exe` — Windows x64 console application (38KB)
- `Revird.sys` — Windows x64 kernel driver (19KB), protected with Themida

The challenge name "Revird" is "driver" backwards — a hint that the driver is key.

## Initial Recon
```bash
$ file chal.exe Revird.sys
chal.exe:   PE32+ executable for MS Windows (console), x86-64
Revird.sys: PE32+ executable for MS Windows (native), x86-64

$ strings chal.exe | grep -i flag
Please input the flag:
Wrong flag, bye!
```

Quick disassembly of `main()` shows a simple XOR 0x5A check against hardcoded bytes — decodes to `SUCTF{fake_flag_ohh_oh_fake_flag_oh_yeah_yeah!!}`. This is a **decoy**.

## The Real Entry Point

Examining the PE's TLS callback table reveals a second entry at `0x140002fc0` that:
1. Calls `FUN_140002f00` (the REAL validation function)
2. Calls `ExitProcess()` — so `main()` never runs!

The real validation function prompts for input, passes it to `FUN_1400020e0` (a 3600-byte monster), and checks the return value.

## Process Hollowing

`FUN_1400020e0` is the heart of the challenge:

1. **API Resolution**: Walks the PEB to find kernel32.dll and ntdll.dll, then resolves function addresses by custom FNV-like hash
2. **PE Decryption**: Decrypts 0x4410 bytes of embedded data using custom AES-128-CBC to produce a worker PE
3. **Process Hollowing**: Creates a suspended copy of itself, unmaps the image, injects the decrypted PE, fixes relocations, and resumes
4. **Flag Transfer**: Writes the user's flag to the child's stdin via pipe
5. **Result Check**: Waits for child exit — exit code 1 means correct flag

The AES decryption uses a custom S-box and Rcon with generator 3 (instead of standard AES's 2). Key is derived from XOR of two arrays in `.rdata`.

## The Worker PE

After decryption, we get `worker.exe` (PDB path: `E:\CTF\SUCTF2026\SU_revird\Revird\x64\Release\worker.pdb`). It:

1. Reads the flag from stdin
2. Opens `\\.\Revird` device
3. Encrypts the flag in 16-byte blocks using **exception-based** IOCTL calls
4. Compares 64 bytes of output against expected ciphertext
5. Returns 1 (correct) or 0 (wrong)

### Exception-Based Control Flow

The worker uses four different exception triggers to communicate with the driver:
- `INT3` (breakpoint exception) → mapped to IOCTL opcode
- `RaiseException(0xe0421002)` → different opcode
- Division by zero → another opcode
- `GetCurrentThreadId` with null deref → yet another

An exception filter (`FUN_1400012c0`) catches these, builds the IOCTL buffer, calls `DeviceIoControl`, and processes the response. For the SubBytes operation, it additionally XOR's each output byte with values from an LCG-generated table (seed `0xc0ffee13`).

## The Encryption (Decoded)

After careful analysis, the encryption is **modified AES-128-CBC** with these changes:

1. **Combined S-box**: The worker generates a PRNG stream that XOR's with the state before the driver applies its S-box. But the driver generates the *same* PRNG stream (identical algorithm and seeds) and XOR's again — they cancel! The effective SubBytes is `driver_sbox[x] XOR lcg_table[x]`, which forms a valid permutation.

2. **Combined Round Keys**: Both the worker and driver perform independent AES key expansions with different keys, and both XOR their round keys into the state. The effective round key is `worker_rk[r] XOR driver_rk[r]`.

3. **Double ShiftRows**: Both driver and worker apply standard AES ShiftRows, resulting in rows shifted by (0, 2, 0, 2) positions.

4. **Standard MixColumns**: The driver's GF(2^8) multiplication uses polynomial 0x1b — same as standard AES.

5. **Custom Rcon**: Generator 3 instead of 2 for key expansion.

## Building the Exploit

```python
# Combined S-box = driver_sbox[x] ^ LCG[x]
state_lcg = 0xc0ffee13
LCG = []
for _ in range(256):
    state_lcg = (state_lcg * 0x19660d + 0x3c6ef35f) & 0xFFFFFFFF
    LCG.append((state_lcg >> 24) & 0xff)
COMBINED_SBOX = bytes([DRIVER_SBOX[i] ^ LCG[i] for i in range(256)])

# Combined round keys
worker_ek = key_expansion(WORKER_KEY)  # with custom S-box and Rcon
driver_ek = key_expansion(DRIVER_KEY)
combined_ek = [worker_ek[i] ^ driver_ek[i] for i in range(176)]

# Decrypt each block: InvARK → InvDoubleShiftRows → InvSubBytes → InvMixColumns
```

The full solver implements AES-128-CBC decryption with these custom components.

## Running It

```
$ python3 solve.py
Decrypted hex: 53554354467b44305f793055...
Decrypted: SUCTF{D0_y0U_unD3r5t4nd_Th15_m491c4l_435?_41218}

FLAG: SUCTF{D0_y0U_unD3r5t4nd_Th15_m491c4l_435?_41218}
```

## Key Takeaways
- **TLS callbacks** can hide the real program logic before `main()` ever runs
- **Process hollowing** is a common malware technique repurposed as a CTF obfuscation layer
- **Exception-based control flow** (INT3, RaiseException, div-by-zero) can hide IOCTL calls from static analysis
- The PRNG cancellation trick is elegant: both sides generate identical streams that XOR away, making the effective operation simpler than it appears
- When analyzing custom crypto, identify which components are standard (MixColumns, polynomial) and which are modified (S-box, Rcon, ShiftRows)
- Having two separate key expansions XOR'd together is an effective way to split a secret across two binaries
