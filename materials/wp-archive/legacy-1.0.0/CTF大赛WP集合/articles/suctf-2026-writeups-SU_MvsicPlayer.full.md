---
title: "SU_MvsicPlayer"
contest: "suctf-2026-writeups"
year: "2026"
difficulty: "medium"
vuln_type: "crypto_hash"
tags:
  - "Reverse"
  - "Difficulty"
  - "Hard"
  - "Flag"
  - "SUCTF"
attack_chain: "$ file ddd.su_mv_enc → win-unpacked/resources/app.asar → extracted to: → **NAPI handler** (`0x180007380`) — Validates the input is a RIFF/WAVE file, parses fmt/data chunks, then calls the cipher"
key_payload: "CTF{16ac79d3510d6ea4b5338fade80459b8}"
one_liner: "SU_MvsicPlayer"
lesson: "- **VM-based obfuscation** is a common anti-RE technique in CTFs. The approach is always the same: reverse the VM interpreter, extract the bytecode, build an emulator, trace the algorithm.
- **Instrument, don't manually trace.** Building a C VM emulator with memory-write logging was far more productive than trying to read 9,000+ bytecode instructions by hand.
- **Verify forward before inverting.** Getting the forward cipher to match the VM output exactly is essential — any bug means the inverse "
quality: "medium"
full_path: "suctf-2026-writeups-SU_MvsicPlayer.full.md"
meta_path: "suctf-2026-writeups-SU_MvsicPlayer.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "SU_MvsicPlayer"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 8
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hax1ng/suctf-2026-writeups/blob/main/rev/SU_MvsicPlayer.md"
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

# SU_MvsicPlayer

# SU_MvsicPlayer

**Category:** Reverse | **Difficulty:** Hard (425pt) | **Flag:** `SUCTF{16ac79d3510d6ea4b5338fade80459b8}`

## TL;DR
An Electron music player encrypts its custom `.su_mv` audio files using a native Node.js addon (`vm_encryptor.node`) that implements a custom ARX block cipher inside a bytecode VM. We extract the bytecode, build a VM emulator, reverse-engineer the cipher algorithm, implement the inverse, and decrypt the file to recover the original WAV.

## What We're Given
- `win-unpacked/` — An unpacked Electron application (`SU_MvsicPlayer.exe`)
- `ddd.su_mv_enc` — An encrypted music file (5,292,228 bytes), starts with "SVE4" magic
- `readme.txt` — States that the player encrypts music on close, and the flag is `SUCTF{md5(original .su_mv file)}`

## Initial Recon

```bash
$ file ddd.su_mv_enc
data
$ xxd ddd.su_mv_enc | head -1
00000000: 5356 4534 2fd9 9145 f1a4 e0c8 e36a 608d  SVE4/..E.....j`.
```

The encrypted file starts with `SVE4`. Looking at the Electron app structure:

```
win-unpacked/resources/app.asar → extracted to:
  main.js          — obfuscated Electron main process
  preload.js       — IPC bridge exposing suPlayerApi
  src/main/native-bridge.js — loads vm_encryptor.node native addon
  src/common/sumv-browser.js — .su_mv file parser (decompress + RC4)
  src/renderer/app.js — UI logic
  native/build/Release/vm_encryptor.node — Windows x64 DLL (the cipher)
```

The key insight from reading the JS: when the player closes or playback ends, it calls `vmEncryptorBridge.vmEncrypt(payload)` where `payload` is the decoded WAV PCM data. The native addon does the actual encryption.

## The Vulnerability / Trick

The encryption lives inside a **custom virtual machine** implemented in the native `vm_encryptor.node` DLL. The VM executes ~19,500 bytes of bytecode implementing a custom ARX block cipher.

**Why a VM?** It's an anti-reversing technique — instead of implementing the cipher directly in x86, the author compiled it to a custom bytecode ISA, making static analysis much harder. You can't just open the DLL in Ghidra and read the cipher; you need to reverse the VM interpreter first, extract the bytecode, and then reverse the bytecode.

### The VM Architecture

Using Ghidra headless decompilation on the `.node` DLL, we identified:

1. **NAPI handler** (`0x180007380`) — Validates the input is a RIFF/WAVE file, parses fmt/data chunks, then calls the cipher
2. **Bytecode builder** (`FUN_180002e00`) — 1,600+ lines constructing the VM program
3. **Bytecode linker** (`FUN_180001d90`) — Decodes instructions, resolves jump targets using FNV-1a hashing
4. **VM executor** (`FUN_1800023e0`) — The interpreter with a 32-opcode switch statement:

| Opcode | Mnemonic | Description |
|--------|----------|-------------|
| 0x00 | HALT | Stop execution |
| 0x01-0x04 | PUSH imm | Push 8/16/32/64-bit immediate |
| 0x05-0x06 | PUSHR/POPR | Register access (16 regs) |
| 0x07-0x0d | ADD/SUB/MUL/DIV/XOR/AND/OR | Arithmetic |
| 0x0e-0x0f | CMP_EQ/CMP_LT | Comparisons |
| 0x10-0x12 | JMP/JMP_T/JMP_F | Control flow |
| 0x13-0x1a | LOAD/STORE 8/16/32/64 | Memory access |
| 0x1b-0x1c | SHL/SHR | Bitwise shifts |
| 0x1d-0x1f | DUP/SWAP/DROP | Stack manipulation |

### Extracting the Bytecode

We built a C harness that loads the DLL via Wine, calls `FUN_180002e00`, and dumps the resulting bytecode buffer. One gotcha: the Wine stdout had CRLF corruption (55 extra `0x0d` bytes), which we fixed to get the correct 19,493-byte bytecode.

### The Cipher: Custom ARX Block Cipher

By building a C VM emulator with full memory-write tracing, we reconstructed the cipher:

- **Block size:** 64 bytes (split into `pt[0..7]` and `w[0..7]` — 16 big-endian uint32 words)
- **Rounds:** 4
- **Key schedule:** ARX permutation on an 8-word state with rotation constants `[3, 5, 7, 11, 13, 17, 19, 23]`
- **Round constants:** Base `0x73756572` ("suer"), increment `0x70336364` ("dc3p")
- **Key derivation constants:** `[0, 0x62616f7a, 0x6f6e6777, 0x696e6221]`
- **Initial permutation state:** Hardcoded `{0x00010203, 0x04050607, ..., 0x1c1d1e1f}`

Each round consists of:
1. **Key schedule**: Advance the perm state via ARX, derive round keys `k[0..7]` and cross-terms `x[0..3]`
2. **Speck Feistel**: On w pairs — `t0 = (ror32(w[2i], 8) + w[2i+1]) ^ k[i]`, `t1 = rol32(w[2i+1], 3) ^ t0`
3. **TEA-like R computation**: Mixes w values with round keys using shift-and-add patterns
4. **State update**: `new_pt = w_after_speck`, `new_w = R ^ old_pt`

Between blocks, the permutation state is updated: `perm[i] = ct_pt[i] ^ ct_w[i]` (XOR of the ciphertext halves).

## Building the Exploit

### Forward Cipher Verification

First, we built a C VM emulator (`vm_fast.c`) that correctly runs the bytecode:

```c
// Register setup matches the native DLL's FUN_180001380:
regs[13] = input_size;      // r13 = data size
regs[14] = input_data_ptr;  // r14 = input buffer
regs[15] = state_ptr;       // r15 = cipher state (0xe8 bytes)
regs[12] = output1_ptr;     // r12 = working buffer
regs[11] = output2_ptr;     // r11 = output buffer
```

### Inverse Cipher

The key to inversion: **run the rounds backwards**. Pre-compute all round keys (they're input-independent), then for each round in reverse:

```c
// Round inversion (from decrypt2.c):
// 1. Recompute keys for this round
// 2. ws = current pt (which was w_after_speck in forward)
// 3. Compute R from ws using same formula
// 4. Recover original pt: op[i] = w[i] ^ R[i]
// 5. Invert Speck Feistel on ws to get original w
// 6. Set pt = op, w = inverted_ws
```

The Speck Feistel inversion:
```c
static void speck_feistel_inv(uint32_t w[8], const uint32_t k[4]) {
    for (int i = 3; i >= 0; i--) {
        uint32_t t0 = w[2*i], t1 = w[2*i+1];
        uint32_t b = ror32(t1 ^ t0, 3);
        uint32_t a = rol32((t0 ^ k[i]) - b, 8);
        w[2*i] = a; w[2*i+1] = b;
    }
}
```

### Padding Removal

The cipher pads input to a 64-byte boundary using PKCS7-style padding (last byte = padding length, all padding bytes equal).

### Verification

We verified correctness by re-encrypting the decrypted file through the VM:

```bash
$ ./vm_fast ddd.su_mv reencrypted.bin
$ cmp <(dd if=ddd.su_mv_enc bs=4 skip=1) reencrypted.bin
# No output — perfect match!
```

## Running It

```bash
$ gcc -O2 -o decrypt2 decrypt2.c
$ ./decrypt2
Ciphertext: 5292224 bytes, 82691 blocks
First 16 bytes: 52 49 46 46 82 c0 50 00 57 41 56 45 66 6d 74 20
As string: RIFF
Padding: 54 bytes of 0x36, original size: 5292170
Written 5292170 bytes to ddd.su_mv

$ file ddd.su_mv
RIFF (little-endian) data, WAVE audio, Microsoft PCM, 16 bit, stereo 44100 Hz

$ md5sum ddd.su_mv
16ac79d3510d6ea4b5338fade80459b8  ddd.su_mv

$ strings ddd.su_mv | grep SUCTF
SUCTF{here_is_the_flag}    # bonus: embedded in IART metadata
```

The flag per the challenge rules (`SUCTF{md5(wav file)}`):

```
SUCTF{16ac79d3510d6ea4b5338fade80459b8}
```

## Key Takeaways

- **VM-based obfuscation** is a common anti-RE technique in CTFs. The approach is always the same: reverse the VM interpreter, extract the bytecode, build an emulator, trace the algorithm.
- **Instrument, don't manually trace.** Building a C VM emulator with memory-write logging was far more productive than trying to read 9,000+ bytecode instructions by hand.
- **Verify forward before inverting.** Getting the forward cipher to match the VM output exactly is essential — any bug means the inverse won't work on the real ciphertext.
- **ARX ciphers are invertible by design.** Addition, rotation, and XOR are all individually invertible, so the full cipher can be reversed round-by-round without needing any cryptographic break.
- **Watch for CRLF corruption** when extracting binary data through text-mode pipes (especially on Windows/Wine).
- **Electron apps** store their logic in `resources/app.asar` — use `npx asar extract` to get the JS source. Native addons (`.node` files) are just DLLs with N-API exports.
