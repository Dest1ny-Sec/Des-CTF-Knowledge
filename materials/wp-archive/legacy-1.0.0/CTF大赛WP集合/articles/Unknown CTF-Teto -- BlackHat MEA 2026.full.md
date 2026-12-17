---
title: "Teto -- BlackHat MEA 2026"
contest: "Unknown CTF"
year: "2026"
difficulty: "medium"
vuln_type: "pwn_rop"
attack_chain: "sudo apt install -y gdb python3 python3-pip && pip3 install pwntools → python3 solve.py LOCAL=1                                  # local test"
key_payload: "pwntools / python3 solve.py LOCAL=1                                  # local test"
one_liner: "Teto -- BlackHat MEA 2026"
lesson: "|"
quality: "medium"
full_path: "Unknown CTF-Teto -- BlackHat MEA 2026.full.md"
meta_path: "Unknown CTF-Teto -- BlackHat MEA 2026.meta.md"
images_removed: true
images_removed_count: 3
schema_version: "v3.1.0-GitHub-Import"
summary: "Teto -- BlackHat MEA 2026"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 2
images_count: 3
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/secopssite/BHMEA26/blob/main/pwn/teto.md"
wp_author: "secopssite/ShadyHackers"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（BHMEA26）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: BHMEA26"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Teto -- BlackHat MEA 2026

<div align="center">

# Teto -- BlackHat MEA 2026

![Difficulty](https://img.shields.io/badge/Difficulty-Insane-critical?style=for-the-badge)
![Category](https://img.shields.io/badge/Category-PWN-blue?style=for-the-badge)
![Status](https://img.shields.io/badge/Status-Solved-brightgreen?style=for-the-badge)

</div>

> Educational, authorized CTF environment (BlackHat MEA Qualification CTF 2026).

## Challenge Information

| Field | Value |
|-------|-------|
| Name | Teto |
| Category | PWN (terminal Tetris) |
| Difficulty | Insane |
| Solves | ~38 (least-solved in the event) |
| Prompt | *"How many tetris pwn have you seen in CTFs?"* |
| Target | `tcp.flagyard.com:<PORT>` |
| Solved by | teammate `AcidBurn` |
| Exploit | [`teto/solve.py`](teto/solve.py) |
| Flag | per-instance — example: `BHFlagY{6c890129abf30a3d6fb7d2b7bdb9606e}` |

## Overview

A terminal Tetris with **all** mitigations (PIE, canary, Full RELRO, NX). `set_cell(x,y)`
accepts `y=-1`, writing into the `width` field; since the `x` bound is `x < width`,
OR-ing bits into `width` **grows the bound** and turns the 1-bit write into an arbitrary
OOB write (CSAW-2020 "blox" style). You leak via the board renderer, then hijack
control-flow to a one_gadget.

## The bug

`Game = { uint32 score; uint16 height; uint16 width; uint8 stage[40]; }` on the stack.
`set_cell(x,y)` guard is `if (y < -1) return;` → `y=-1` writes `idx=-2+(x>>3)` into
`width`. Bound check `x < width` means growing `width` unlocks a forward OOB write.

## Enumeration

```bash
sudo apt install -y gdb python3 python3-pip && pip3 install pwntools
cp teto /tmp/ && cd /tmp
file teto && pwn checksec teto      # PIE, canary, Full RELRO, NX
```

## Solution

### 1. Leak with the board renderer

When `width` is corrupted, the screen-draw routine reads past the board and prints
`#`/`.` per cell — i.e. it prints memory bit by bit. Reconstruct qwords from the render:

- `main_ret @0x60` → `libc = main_ret - 0x2A1CA`
- a PIE return `@0x40` → PIE base
- saved `rbp @0x58` → stack base `B`

(`solve.py`'s `partial_qword(rows, offset)` does exactly this from the width-80 render.)

### 2. The two tricks that make the write work

Naive OR-writes hit a wall (reachable widths are supersets of `0xA` → even strides →
byte-parity preserved; the `0x7f` libc high byte overflows the tiny per-game budget).
AcidBurn's exploit beats both:

- **Restart the game for many write windows.** Overwrite **`main`'s** return with a
  **restart gadget** `libc + 0x12BDCE` so a top-out loops into a fresh game — ~**25
  games per connection**, so OR-bits accumulate across games and the per-game budget
  stops mattering.
- **`width = 14` keeps `stride = 2` while reaching odd bytes.** `(14+7)/8 = 2`, so a
  line-clear's `memset` doesn't wipe the region you're building, yet `x` can now be
  `10..13`, reaching **bits 2-5 of the odd stage bytes** power-of-two widths can't touch.
  (`solve.py`: `aaw` grows `10→14`, then `w`→30, then `→0x801e`.)

### 3. Endgame — exit-handler one_gadget

Place the one_gadget `libc + 0x583ec` at `idx 0x150`, reached via `__run_exit_handlers`
(write `libc+0x17A28F` at `0x100`, zero `rbx` via `pie+0x2EC4` at `0x120`). This is
CET-robust (indirect call into an `endbr64` libc gadget) and runs
`echo REMOTE_PWNED; id; cat /flag-*`.

### 4. Run it

```bash
python3 solve.py LOCAL=1                                  # local test
python3 solve.py HOST=<host> PORT=<port> CONNECTIONS=12   # retries until ASLR aligns
# on success: REMOTE_PWNED, id, then the flag from cat /flag-*
```

> `solve.py` needs its planner companions (`exploit_agent.py`, `fast_full_planner.py`,
> `remote_loop.py`, `width14_fastbeam.py`) and precomputed schedules
> (`full_main_schedule_repaired.pkl`, `width14_final_5748.pkl`) — beam-search planners
> over the deterministic `srand(1)` piece stream; not bundled here.

## Flag

Per-instance (the endgame drops a shell and `cat /flag-*`). Example from a solved run:
`BHFlagY{6c890129abf30a3d6fb7d2b7bdb9606e}`. The official author writeup confirms the
same shape: one-bit-OR write via `set_cell y=-1`, PIE/libc/stack leaks, deterministic
glibc `rand` for scheduling, endgame **`posix_spawn('/bin/sh')`**, mitigations IBT+SHSTK.

## Notes / gotchas

- Corruptible bound field (`width`) → grow it → arbitrary OOB write.
- Leak by abusing the **renderer that prints memory**.
- **Restart-gadget → many games** (budget) + **`width=14` keeps `stride=2`** (parity)
  are the two escapes. Prefer an **exit-handler/indirect-call** one_gadget (CET-robust).

## References

- Official author writeup + solver:
  [stack1245/BlackHat-MEA-Qualification-CTF-2026](https://github.com/stack1245/BlackHat-MEA-Qualification-CTF-2026)
  → `pwn/Teto/` (`solve.py`, `writeup/en.md`, `analysis/original-write-up.md`).

## Tooling

pwntools, gdb; beam-search Tetris planners (`solve.py` + companions).
