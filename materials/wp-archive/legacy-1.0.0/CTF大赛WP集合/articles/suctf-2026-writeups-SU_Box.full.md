---
title: "SU_Box"
contest: "suctf-2026-writeups"
year: "2026"
difficulty: "medium"
vuln_type: "pwn_heap"
tags:
  - "Pwn"
  - "Difficulty"
  - "Hard"
  - "pts"
  - "Flag"
  - "SUCTF"
  - "y0u_kn"
  - "w_v8_p"
attack_chain: "|"
key_payload: "CTF{y0u_kn@w_v8_p@tch_gap_we1!}"
one_liner: "SU_Box"
lesson: "- V8 pointer compression makes exploitation harder because compressed pointers can't be easily resolved to full addresses. The backing_store being a full 64-bit pointer in the OOB was the key primitive.
- Finding the Isolate via roots table density scanning is a reliable technique that doesn't require knowing the cage layout.
- GOT overwrite is simpler than finding RWX WASM code pages when you have a writable GOT (Partial RELRO).
- The exploit has ~80% reliability per attempt due to heap layout "
quality: "medium"
full_path: "suctf-2026-writeups-SU_Box.full.md"
meta_path: "suctf-2026-writeups-SU_Box.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "SU_Box"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hax1ng/suctf-2026-writeups/blob/main/pwn/subox.md"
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

# SU_Box

# SU_Box

**Category:** Pwn | **Difficulty:** Hard (833 pts) | **Flag:** `SUCTF{y0u_kn@w_v8_p@tch_gap_we1!}`

## TL;DR
V8 JavaScript engine (9.3.345.11) embedded in a Java app via J2V8. Exploit CVE-2021-38003 (TheHole leak -> Map corruption -> OOB) to get arbitrary read/write, then overwrite libj2v8's `free@GOT` with libc's `system()` to execute `/bin/cat /flag`.

## What We're Given
A Docker container running a Java app that reads JavaScript from stdin and executes it in an embedded V8 engine. The only JS API is `log()` for output. The flag is at `/flag`.

## Initial Recon
- J2V8 wraps V8 9.3.345.11 (~Chrome 93, mid-2021) -- this version is vulnerable to CVE-2021-38003
- `libj2v8-linux-x86_64.so` has **Partial RELRO** -- GOT.PLT is writable
- glibc 2.39 on Ubuntu 24.04

## The Vulnerability
CVE-2021-38003: `JSON.stringify` can overflow and leak "TheHole" -- a V8 internal value that should never be exposed to JavaScript. Using TheHole as a Map key, we can corrupt the Map's internal state (set size to -1), which allows writing to arbitrary offsets in the V8 heap via `map.set()`.

## Building the Exploit

### Step 1: OOB Array
Heap spray to place objects in predictable order: `[1.1, 1.1]` arrays, `{ele: null}` objects, and `ArrayBuffer(0x100)`. Then corrupt one array's FixedDoubleArray length to 0xFFFF for out-of-bounds access.

### Step 2: Arbitrary R/W
The ArrayBuffer's backing_store (a full 64-bit pointer) is visible at `arr[15]` in the OOB region. Overwriting it redirects a DataView to read/write at any address.

### Step 3: Find the Isolate
The backing_store is in the V8 cage's committed region, near the Isolate. Scan +/-6MB from the backing_store for the Isolate's roots table -- a dense region of tagged full pointers. Then verify by checking `embedded_blob_code_` at Isolate + 0xd8d8 against the ELF magic at the computed `lib_base`.

### Step 4: Find libc
Read `free@GOT` from libj2v8 to get a resolved libc address. Scan backward page-by-page for the ELF header to find libc_base.

### Step 5: GOT Overwrite
Overwrite `free@GOT` with `system()` (libc + 0x58750). Write "/bin/cat /flag" to the ArrayBuffer backing_store. Then null the ArrayBuffer reference and trigger GC -- when V8 frees the backing_store buffer, it calls `system("/bin/cat /flag")`.

## Key Takeaways
- V8 pointer compression makes exploitation harder because compressed pointers can't be easily resolved to full addresses. The backing_store being a full 64-bit pointer in the OOB was the key primitive.
- Finding the Isolate via roots table density scanning is a reliable technique that doesn't require knowing the cage layout.
- GOT overwrite is simpler than finding RWX WASM code pages when you have a writable GOT (Partial RELRO).
- The exploit has ~80% reliability per attempt due to heap layout randomization.
- The flag (`y0u_kn@w_v8_p@tch_gap_we1!`) references the **patch gap** — the window between when a vulnerability is patched upstream (V8/Chrome 95, Oct 2021) and when downstream consumers (J2V8) ship the fix. J2V8 never updated, so the 4-year-old CVE is still exploitable.
