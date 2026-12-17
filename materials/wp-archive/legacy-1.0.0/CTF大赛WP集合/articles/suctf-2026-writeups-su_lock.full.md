---
title: "su_lock"
contest: "suctf-2026-writeups"
year: "2026"
difficulty: "medium"
vuln_type: "crypto_aes"
tags:
  - "Reversing"
  - "Difficulty"
  - "Hard"
  - "Flag"
  - "SUCTF"
  - "SJCMA23-AX8MQ3IU-8UHCSO90-QCM1S0L"
attack_chain: "thon → $ python3 solve.py → **Lock screen GUI** (25KB): Process-hollowed into `C:\\Windows\\System32\\svchost.exe`. Has an \"Enter Flag Here\" textbox and \"Verify\" button. Uses GDI+ to render the lock screen with the extracted JPG/WM"
key_payload: "python3 solve.py / CTF{SJCMA23-AX8MQ3IU-8UHCSO90-QCM1S0L}"
one_liner: "su_lock"
lesson: "- ROT13 on binary ZIP data is a clever obfuscation: it only affects alphabetic bytes, corrupting signatures and filenames while leaving compressed data mostly intact
- RC4 with a visible key string (\"SUCTF2026\") is easy to spot but requires understanding the calling convention
- Modified XXTEA requires careful disassembly -- the shift values differ from standard implementations
- Kernel driver bytecode VMs are a common CTF pattern for hiding verification logic
- The entire challenge can be solve"
quality: "medium"
full_path: "suctf-2026-writeups-su_lock.full.md"
meta_path: "suctf-2026-writeups-su_lock.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "su_lock"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 2
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hax1ng/suctf-2026-writeups/blob/main/rev/su_lock.md"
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

# su_lock

# su_lock

**Category:** Reversing | **Difficulty:** Hard | **Flag:** `SUCTF{SJCMA23-AX8MQ3IU-8UHCSO90-QCM1S0L}`

## TL;DR
A Rust binary disguised as a lock screen program embeds two RC4-encrypted PEs (a lock screen GUI and a kernel driver), along with a ZIP overlay containing media files. The lock screen encrypts user input with modified XXTEA and sends it to the driver for verification via a bytecode VM. Reverse the XXTEA and bytecode to recover the flag.

## What We're Given
A 34MB PE binary `Locksetup.exe` described as a "hidden lock-screen program" that should be analyzed in a Windows VM with Test Mode enabled. There's also an Inno Setup installer `Everything_Setup_1.4.1.exe` that wraps the legitimate voidtools Everything search tool.

## Initial Recon
- `Locksetup.exe` is a PE32+ x86-64 Rust binary (only ~500KB of actual code, rest is overlay)
- `strings` reveals: `SUCTF2026`, `zip-0.6.6` crate, `CreateServiceA/OpenServiceA/StartServiceA/DeleteService`, AES-related zip strings
- PE sections total ~500KB, but the file is 34MB -- a 34MB overlay starts at file offset `0x7f400`
- The overlay starts with `CX\x03\x04` instead of `PK\x03\x04` -- modified ZIP signatures

## The Architecture

This challenge has multiple layers:

### Layer 1: ZIP Overlay (ROT13 obfuscation)
The 34MB overlay is a ZIP file where all `PK` magic bytes have been replaced with `CX`. But `CX` is actually the ROT13 of `PK`! The binary applies ROT13 to all alphabetic bytes to restore the ZIP. This also transforms the filenames: `1.wct` becomes `1.jpg` and `2.jzi` becomes `2.wmv`. These are the lock screen wallpaper and video.

### Layer 2: RC4-Encrypted PEs
Two data blobs in `.rdata` are RC4-encrypted with the key `SUCTF2026`:

1. **Lock screen GUI** (25KB): Process-hollowed into `C:\Windows\System32\svchost.exe`. Has an "Enter Flag Here" textbox and "Verify" button. Uses GDI+ to render the lock screen with the extracted JPG/WMV.

2. **KMDF Driver** (13KB): Written to `C:\Windows\Temp\drive.sys` and installed as service `CtfCoreSvc`. Creates device `\\.\CtfMalDevice`. Uses `ObRegisterCallbacks` for process protection. Signed with a WDK test certificate (hence requiring Test Mode).

### Layer 3: String Obfuscation
All strings (file paths, service names, DLL names) are obfuscated using a two-step scheme:
1. A hash function computes an offset from a base address using a seed value
2. Data at the computed address is XOR'd with a key table to produce the plaintext

Decoded strings include:
- `C:\Windows\System32\svchost.exe` (process hollow target)
- `C:\Windows\Temp\drive.sys` (driver path)
- `CtfCoreSvc` (service name)
- `ntdll.dll` / `NtQuerySystemInformation` (anti-debug)

### Layer 4: Modified XXTEA Encryption
The lock screen converts the 40-byte flag input to 10 uint32s and encrypts with a **modified XXTEA** cipher. The modification is in the shift values:
- Standard XXTEA: `y<<2`, `z>>5`, `y>>3`, `z<<4`
- Modified: `y<<3`, `z>>4`, `y>>2`, `z<<5`

The key and delta come from the driver via IOCTL `0x222004`.

### Layer 5: Bytecode VM in Driver
The driver implements a simple 4-register bytecode VM with 5 opcodes:
- `0x10 reg imm32`: Load immediate
- `0x20 reg1 reg2`: Store to output buffer
- `0x30 reg1 reg2`: Load from input buffer
- `0x40 reg1 reg2`: Compare (fail if not equal)
- `0xFF`: Return success

Two bytecode programs handle the IOCTLs:
- **IOCTL 0x222004**: Returns the XXTEA parameters (delta + 4 key words)
- **IOCTL 0x222008**: Compares each encrypted dword against hardcoded expected values

## Building the Exploit

From the driver bytecode, we extract:
```python
delta = 0x9e376a8e
key = [0xdeadbeef, 0xcafebabe, 0x1337c0de, 0x0badf00d]
expected = [0x8da1e7b1, 0xcaa432e5, 0x6eec27bc, 0xefc12b53, 0xfa7505c2,
            0x54ac88a6, 0x2f96ad99, 0x77741a15, 0x3e8673c1, 0xc2b9f282]
```

Then reverse the modified XXTEA (11 rounds, 10 elements) to recover the plaintext.

## Running It
```
$ python3 solve.py
Flag: SUCTF{SJCMA23-AX8MQ3IU-8UHCSO90-QCM1S0L}
```

## Key Takeaways
- ROT13 on binary ZIP data is a clever obfuscation: it only affects alphabetic bytes, corrupting signatures and filenames while leaving compressed data mostly intact
- RC4 with a visible key string ("SUCTF2026") is easy to spot but requires understanding the calling convention
- Modified XXTEA requires careful disassembly -- the shift values differ from standard implementations
- Kernel driver bytecode VMs are a common CTF pattern for hiding verification logic
- The entire challenge can be solved statically without running the binary on Windows
