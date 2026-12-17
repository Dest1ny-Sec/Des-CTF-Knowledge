---
title: "heapn0te-ic"
contest: "midnightctf2026-writeups"
year: "2026"
difficulty: "medium"
vuln_type: "pwn_heap"
tags:
  - "Pwn"
  - "Difficulty"
  - "Hard"
  - "pts"
  - "solves"
  - "Flag"
  - "MCTF"
  - "Th1s_0ne_w4s_1nt3resintg_"
attack_chain: "**Libc Leak** — Fill tcache, consolidate chunks into unsorted bin, overflow to read fd pointer → **Heap Leak** — Free 3 chunks, read safe-linked fd pointer, decode heap address → **Fake FILE Construction** — Spanning two chunks, with embedded ROP chain in wide data"
key_payload: "CTF{Th1s_0ne_w4s_1nt3resintg_?_H0pe_you_enjoyed_1t!}"
one_liner: "heapn0te-ic"
lesson: "- **XOR ciphers are linear** — GF(2)^64 decomposition turns a single-byte XOR overflow into arbitrary 64-bit writes
- **`setcontext` is the ultimate FSOP gadget** — full register control from a single indirect call
- **SUID + `system()` is a trap** — dash drops SUID privileges; call `setuid(0)` first
- **Overlapping data structures** require careful offset math — wide data serves as both FSOP metadata and ROP chain"
quality: "medium"
full_path: "midnightctf2026-writeups-heapn0te-ic.full.md"
meta_path: "midnightctf2026-writeups-heapn0te-ic.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "heapn0te-ic"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hax1ng/midnightctf2026-writeups/blob/main/pwn/heapnote/README.md"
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

# heapn0te-ic

# heapn0te-ic

**Category:** Pwn | **Difficulty:** Hard (484 pts, 5 solves) | **Flag:** `MCTF{Th1s_0ne_w4s_1nt3resintg_?_H0pe_you_enjoyed_1t!}`

## TL;DR
A SUID-root heap note program with a djb2-based XOR cipher that allows heap overflow. We chain a libc leak, heap leak, tcache poisoning via GF(2)^64 XOR decomposition, and House of Apple 2 FSOP with `setcontext` for a stack pivot into a ROP chain that calls `setuid(0)` then `system("/bin/sh")` to get a root shell.

## What We're Given
- SSH access with a SUID-root binary (`chall`)
- `libc.so.6` (glibc 2.39), `ld-linux-x86-64.so.2`
- Flag at `/root/flag.txt`, readable only by root

The binary is a heap note manager: create, view, delete, exit. Each note is `malloc(0x88)` with a 1-byte size, 4-byte seed, and up to 126 bytes of content encrypted with a djb2-based XOR cipher.

Full protections: Full RELRO, canary, NX, PIE, SHSTK, IBT.

## The Vulnerabilities

### 1. Signed Size Check → Cipher Overflow
`create_message` checks `if (size > 0x7e)` with signed comparison. Negative sizes pass. With `size = -112`, `size.b = 0x90 = 144`. The cipher XORs 144 bytes starting at offset 8, but the chunk only has 136 bytes — overflowing 16 bytes into the next chunk's metadata.

### 2. GF(2)^64 XOR Decomposition
Since each seed produces a deterministic 64-bit keystream block, and XOR is linear over GF(2), any target XOR value can be decomposed into a set of seeds. We build a basis by Gaussian elimination over ~70 seeds, then decompose any 64-bit target into ~30 XOR rounds.

### 3. House of Apple 2 + setcontext
FSOP through `_IO_wfile_jumps` → `_IO_wdoallocbuf` → `setcontext()`. This gives full register control and a stack pivot into a ROP chain: `setuid(0)` → `system("/bin/sh")`.

## Exploit Phases

1. **Libc Leak** — Fill tcache, consolidate chunks into unsorted bin, overflow to read fd pointer
2. **Heap Leak** — Free 3 chunks, read safe-linked fd pointer, decode heap address
3. **Fake FILE Construction** — Spanning two chunks, with embedded ROP chain in wide data
4. **Tcache Poisoning** — Apply ~30 XOR rounds to redirect tcache fd to `_IO_list_all`
5. **Trigger** — `exit()` → FSOP → `setcontext` → `setuid(0)` → `system("/bin/sh")`

## Key Takeaways
- **XOR ciphers are linear** — GF(2)^64 decomposition turns a single-byte XOR overflow into arbitrary 64-bit writes
- **`setcontext` is the ultimate FSOP gadget** — full register control from a single indirect call
- **SUID + `system()` is a trap** — dash drops SUID privileges; call `setuid(0)` first
- **Overlapping data structures** require careful offset math — wide data serves as both FSOP metadata and ROP chain
