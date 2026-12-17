---
title: "NNSCTF 2025/rev-breaker"
contest: "NNSCTF 2025"
year: "2025"
difficulty: "medium"
vuln_type: "pwn"
tags:
  - "Rev"
attack_chain: "python"
key_payload: "|"
one_liner: "NNSCTF 2025/rev-breaker"
lesson: "|"
quality: "medium"
full_path: "NNSCTF 2025-NNSCTF 2025_rev-breaker.full.md"
meta_path: "NNSCTF 2025-NNSCTF 2025_rev-breaker.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "NNSCTF 2025/rev-breaker"
category: "pwn"
subcategory: "pwn"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 1
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/paveledits/Writeups/blob/main/NNSCTF 2025/Beginner-breaker/Writeup.md"
wp_author: "paveledits"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（paveledits-Writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: paveledits-Writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# NNSCTF 2025/rev-breaker

# NNSCTF 2025/rev-breaker

Writeup for the Challenge "breaker" rev category in NNSCTF 2025 playing
with THEM?!

------------------------------------------------------------------------

**Category:** Rev

**Author:** fantomet

**Description:** Did you know that "breaking" a program can mean more
than one thing? GDB certainly has its own idea of what that means.
Unfortunately, a cat ran across my keyboard in the middle of debugging,
and now everything looks like nonsense. Can you make sense of the chaos
and recover the flag?

**Flag Format:** NNS{*}

## Challenge

We are given a binary inside `breaker.tar.gz`.\
The binary copies two arrays from `.rodata` and runs a loop:

    c[i] = A[i] ^ B[i % 77]

The result is the flag, but it is sent to a dummy function and never
printed.

------------------------------------------------------------------------

## Step 1 --- First thoughts

The challenge mentions GDB "chaos", but looking at the disassembly shows
a clear XOR loop.\
The task is to dump the arrays from `.rodata` and reconstruct the flag.

------------------------------------------------------------------------

## Step 2 --- Recovering the arrays

From the binary:

-   `A` has 90 integers\
-   `B` has 77 integers

The flag is produced by XORing `A[i]` with `B[i % 77]`.

------------------------------------------------------------------------

## Step 3 --- Exploit script

``` python
import struct

bin_path = "rev"
RODATA_VADDR  = 0x473000
RODATA_OFFSET = 0x73000

A_VADDR = 0x4731a0
B_VADDR = 0x473320

with open(bin_path, "rb") as f:
    f.seek(RODATA_OFFSET + (A_VADDR - RODATA_VADDR))
    A = list(struct.unpack("<90i", f.read(90*4)))

    f.seek(RODATA_OFFSET + (B_VADDR - RODATA_VADDR))
    B = list(struct.unpack("<76i", f.read(76*4)))
    f.seek(RODATA_OFFSET + (B_VADDR - RODATA_VADDR) + 76*4)
    B.append(struct.unpack("<i", f.read(4))[0])

C = [A[i] ^ B[i % 77] for i in range(90)]
s = bytes(c & 0xff for c in C).decode("latin1")
print(s.split("}")[0] + "}")
```

------------------------------------------------------------------------

## Step 4 --- Result

Running the script gives:

    NNS{moves_like_jagger_but_rev}

------------------------------------------------------------------------

## Flag

    NNS{moves_like_jagger_but_rev}

------------------------------------------------------------------------

## Notes

At first I thought the challenge wanted some GDB trickery because of the
description, but it turned out much simpler.\
It was basically just about noticing the XOR loop and grabbing the data
from `.rodata`. Once the arrays were dumped, the flag fell out right
away. Pretty fun warm‑up style reversing task.

