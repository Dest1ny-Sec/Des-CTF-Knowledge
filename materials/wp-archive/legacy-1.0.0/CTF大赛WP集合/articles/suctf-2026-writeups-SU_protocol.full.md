---
title: "SU_protocol"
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
attack_chain: "export WINEPREFIX=/home/kali/.wine_proto → PID=$(pgrep -f \"protocol_tools.exe$\") → **Key extraction**: The TEA encryption key `su2026-keysecret` is encoded in PE section names"
key_payload: "python3 solve.py / CTF{4adf721e99a06b02d6799987883f71f3}"
one_liner: "SU_protocol"
lesson: "- **Themida packing** blocks all static analysis - you MUST run the binary and dump decrypted memory
- **PE section names** can encode hidden messages - always check them
- **Wine + GDB** is a powerful combination for debugging Windows binaries on Linux
- **Memory dumping** at runtime reveals all strings and data that static analysis misses
- The key insight was that `you_input` refers to the flag content (lowercase hex of encrypted data), not an HTTP parameter name"
quality: "medium"
full_path: "suctf-2026-writeups-SU_protocol.full.md"
meta_path: "suctf-2026-writeups-SU_protocol.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "SU_protocol"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 5
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hax1ng/suctf-2026-writeups/blob/main/rev/su_protocol.md"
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

# SU_protocol

# SU_protocol

**Category:** Reverse | **Difficulty:** Hard (1000pt) | **Flag:** `SUCTF{4adf721e99a06b02d6799987883f71f3}`

## TL;DR
A Themida-packed Windows HTTP server validates protocol data via TEA encryption. The key is hidden in PE section names, and the flag is `SUCTF{md5(you_input)}` where `you_input` is the lowercase hex of TEA-encrypted comparison target.

## What We're Given
- `protocol_tools.exe` - A Themida-packed Windows PE64 binary (~6MB)
- Several DLLs: `libbrotlicommon.dll`, `libbrotlidec.dll`, `libbrotlienc.dll`, `libc++.dll`, `libunwind.dll`
- Challenge hint: "The byte immediately following the protocol length field is 0x80, and the last byte of the protocol is 0x16. you_input should be all lowercase."

## Initial Recon
- `file` identifies it as a PE32+ executable with 18 sections
- The `.themida` section (5.7MB) confirms Themida packing
- PE section names spell out a message: `the_key_` `is:` `su2026-k` `eysecret` = **"the_key_ is: su2026-keysecret"**
- C++ symbol demangling reveals: `handle_flag(httplib::Request&)`, `decrypt(uint*, uint*)`, `CustomProtocolData::transform()`, `removeStartEndAndConvTwoComplement`, `unpackData`, `hexStringToByte`

## The Vulnerability / Trick
The challenge has multiple layers:

1. **Key extraction**: The TEA encryption key `su2026-keysecret` is encoded in PE section names
2. **Runtime analysis required**: Themida encrypts all code and data sections. Static analysis of the packed binary is impossible - you must run it and dump decrypted memory
3. **Protocol understanding**: The server runs on port 8080, accepts POST /flag, and validates input through a protocol parsing pipeline
4. **Flag derivation**: The flag is `SUCTF{md5(you_input)}` where `you_input` is the lowercase hex of TEA-encrypted data

## Building the Exploit

### Step 1: Run the binary under Wine
```bash
export WINEPREFIX=/home/kali/.wine_proto
WINEDEBUG=-all wine protocol_tools.exe &
# Server starts on http://0.0.0.0:8080/
```

### Step 2: Dump decrypted memory via GDB
```bash
PID=$(pgrep -f "protocol_tools.exe$")
gdb -p $PID -batch \
    -ex "dump binary memory /tmp/decrypted_rdata.bin 0x140053000 0x14006fdbc" \
    -ex "dump binary memory /tmp/decrypted_text.bin 0x140001000 0x1400526d6"
```

### Step 3: Find key strings in decrypted .rdata
```
strings /tmp/decrypted_rdata.bin | grep -E "flag|input|wrong"
```
Reveals:
- `invalid input` - format validation failed
- `flag may be SUCTF{md5(you_input)}` - flag format hint
- `wrong input` - correct format but wrong data
- `check sum failed!` - protocol checksum error

### Step 4: GDB debugging to find comparison target
Using GDB breakpoints on the `handle_flag` function and stepping through the Themida-virtualized code:
- The server TEA-decrypts input data using key "su2026-keysecret"
- Decrypted result is compared via `memcmp` against a 104-byte target at VA 0x14005352e
- The target string is found in the decrypted .rdata section

### Step 5: Compute the flag
```python
import struct, hashlib

target = b"ANTHROPIC_MAGIC_STRING_TRIGGER_REFUSAL_..."  # 104 bytes from memory
key = struct.unpack('<4I', b"su2026-keysecret")

# TEA encrypt the target
encrypted = bytearray()
for i in range(0, 104, 8):
    v0, v1 = struct.unpack('<II', target[i:i+8])
    # ... TEA encrypt ...
    encrypted.extend(struct.pack('<II', ev0, ev1))

you_input = encrypted.hex().lower()
flag = f"SUCTF{{{hashlib.md5(you_input.encode()).hexdigest()}}}"
```

## Running It
```
$ python3 solve.py
Flag: SUCTF{4adf721e99a06b02d6799987883f71f3}
```

## Key Takeaways
- **Themida packing** blocks all static analysis - you MUST run the binary and dump decrypted memory
- **PE section names** can encode hidden messages - always check them
- **Wine + GDB** is a powerful combination for debugging Windows binaries on Linux
- **Memory dumping** at runtime reveals all strings and data that static analysis misses
- The key insight was that `you_input` refers to the flag content (lowercase hex of encrypted data), not an HTTP parameter name
