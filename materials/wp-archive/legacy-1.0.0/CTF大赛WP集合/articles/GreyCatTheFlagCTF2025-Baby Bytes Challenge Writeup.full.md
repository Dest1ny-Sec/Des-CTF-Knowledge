---
title: "Baby Bytes Challenge Writeup"
contest: "GreyCatTheFlagCTF2025"
year: "2025"
difficulty: "medium"
vuln_type: "pwn"
attack_chain: "c → $ ./baby_bytes → `scanf(\"%d\", &choice);`"
key_payload: "|"
one_liner: "Baby Bytes Challenge Writeup"
lesson: "|"
quality: "medium"
full_path: "GreyCatTheFlagCTF2025-Baby Bytes Challenge Writeup.full.md"
meta_path: "GreyCatTheFlagCTF2025-Baby Bytes Challenge Writeup.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Baby Bytes Challenge Writeup"
category: "pwn"
subcategory: "pwn"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 5
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/MaaSecLab/CTF-Writeups/blob/main/GreyCatTheFlagCTF2025/EZPZ/BABY_BYTES/README.md"
wp_author: "MaaSecLab"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（MaaSecLab-CTF-Writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: MaaSecLab-CTF-Writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Baby Bytes Challenge Writeup

# Baby Bytes Challenge Writeup

## Challenge Overview

- **Binary**: `baby_bytes` (x86_64 Linux, non-PIE)
- **Goal**: Trigger the `win()` function to get a shell
- **Provided primitives**:
  - **Leak**: Address of `choice` (stack pointer) via
    ```c
    printf("Here's your address of choice: %p\n", &choice);
    ```
  - **Arbitrary single-byte read** (option 1)
  - **Arbitrary single-byte write** (option 2) at any address

## Vulnerability

- The program loops:
  1. `scanf("%d", &choice);`
  2. If `choice == 1`, read a byte at an arbitrary address
  3. If `choice == 2`, write a byte at an arbitrary address (with `mprotect` to RWX)
  4. Otherwise, exit
- **No PIE**: code, GOT, and `.text` are at fixed addresses
- **Stack ASLR**: only the stack is randomized, but we leak one stack address (`&choice`)

## Exploitation Strategy

1. **Target**: Overwrite `main`’s saved return address on the stack so that `leave; ret` lands in `win()`.
2. **Locate addresses**:
   - Leak gives `&choice = leak_addr`
   - In this binary, `saved_rip_addr = leak_addr + 0x1C`
3. **Craft writes**:
   - Obtain `WIN_ADDR` (address of `win()`, e.g. `0x401289`)
   - Convert to an 8-byte little-endian array
   - For each byte index `i` in `0…7`, use option 2 to write that byte to `saved_rip_addr + i`
4. **Trigger**: Send invalid menu choice (e.g. `3`) to break the loop, causing `main` to `ret` into `win()`

## Detailed Steps

### 1. Leak the stack address

```bash
$ ./baby_bytes
Here's your address of choice (pun intended): 0x7ffd5383f59c
You need to call the function at this address to win: 0x401289
```

### 2. Compute saved_rip_addr

```text
choice     = 0x7ffd5383f59c
saved_rip  = choice + 0x1C
```

### 3. Overwrite return address byte-by-byte

```text
WIN_ADDR = 0x401289
Little-endian bytes: [0x89, 0x12, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00]
```

### 4. Trigger the hijack

```bash
> 3
Invalid option! Exiting...
$    # now you’re in win() → shell
```

## Summary

By leaking a single stack address and using the arbitrary-byte write primitive, we redirect execution into `win()` by overwriting `main`’s return address. Once the loop exits, the `ret` lands in `win()`, spawning a shell.
