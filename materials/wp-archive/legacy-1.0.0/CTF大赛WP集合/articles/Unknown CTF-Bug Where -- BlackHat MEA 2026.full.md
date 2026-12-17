---
title: "Bug Where -- BlackHat MEA 2026"
contest: "Unknown CTF"
year: "2026"
difficulty: "medium"
vuln_type: "crypto_hash"
attack_chain: "text → sudo apt install -y qemu-system-x86 build-essential gcc gdb → Set up io_uring with a **provided-buffer bundle**; release it but keep the dangling"
key_payload: "|"
one_liner: "Bug Where -- BlackHat MEA 2026"
lesson: "|"
quality: "medium"
full_path: "Unknown CTF-Bug Where -- BlackHat MEA 2026.full.md"
meta_path: "Unknown CTF-Bug Where -- BlackHat MEA 2026.meta.md"
images_removed: true
images_removed_count: 3
schema_version: "v3.1.0-GitHub-Import"
summary: "Bug Where -- BlackHat MEA 2026"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 3
images_count: 3
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/secopssite/BHMEA26/blob/main/pwn/bug-where.md"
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

# Bug Where -- BlackHat MEA 2026

<div align="center">

# Bug Where -- BlackHat MEA 2026

![Difficulty](https://img.shields.io/badge/Difficulty-Insane-critical?style=for-the-badge)
![Category](https://img.shields.io/badge/Category-PWN%20(Kernel)-blue?style=for-the-badge)
![Status](https://img.shields.io/badge/Status-Solved-brightgreen?style=for-the-badge)

</div>

> Educational, authorized CTF environment (BlackHat MEA Qualification CTF 2026).

## Challenge Information

| Field | Value |
|-------|-------|
| Name | Bug Where |
| Category | PWN — Linux kernel |
| Difficulty | Insane |
| Solves | ~49 |
| Prompt | *"Use whatever you own."* |
| Kernel | Linux 7.2-rc3 |
| Flag | per-instance — example: `BHFlagY{ef2d81621299ed9b3a5d1f418cc352d2}` |

## Overview

A Linux **kernel** challenge in the **io_uring** subsystem. "Use whatever you own" =
you keep referencing a **provided-buffer bundle** after it's released → a **dangling
iovec → double-free**. Reclaim the freed object as a `pipe_buffer`, replace its
operations table, and reach the privilege-escalation path. KASLR is beaten with a QEMU
prefetch side channel.

> Correction vs. our original live analysis: this is **io_uring**, not SCTP. Our
> in-event work pursued an SCTP-UAF hypothesis; the official/intended bug is the io_uring
> provided-buffer double-free below.

## Analysis

```text
Subsystem   : io_uring provided-buffer bundles
Fault       : dangling iovec after releasing a provided-buffer bundle -> double free
Reclaim     : pipe_buffer  (replace its pipe_buf_operations table)
Hardening   : CONFIG_KMALLOC_PARTITION_RANDOM (randomized kmalloc partitions)
KASLR leak  : QEMU PREFETCH side channel
```

A stale `iovec` reference after a provided-buffer bundle is freed creates the
double-free. Reclaiming that slot as a `pipe_buffer` and swapping its `ops` pointer
gives control of a kernel function pointer invoked on pipe operations → run the
escalation path.

## Enumeration

```bash
sudo apt install -y qemu-system-x86 build-essential gcc gdb
mkdir fs && cd fs && zcat ../rootfs.cpio.gz | cpio -idm && cd ..
cat run.sh          # note mitigations: KASLR, kmalloc partition randomization, etc.
```

## Solution

1. Set up io_uring with a **provided-buffer bundle**; release it but keep the dangling
   iovec reference → trigger the **double free**.
2. Spray `pipe_buffer` objects to **reclaim** the freed slot; overwrite the
   `pipe_buf_operations` table pointer with a controlled one.
3. Defeat KASLR via the **QEMU PREFETCH timing side channel** to locate kernel symbols
   despite `CONFIG_KMALLOC_PARTITION_RANDOM`.
4. On a pipe operation, the hijacked ops pointer runs the escalation path
   (`commit_creds(prepare_kernel_cred(0))`) → root → read the flag.

```bash
gcc -static -o exploit exploit.c    # into the initramfs, then in the VM:
./exploit && cat /flag*
```

## Flag

Per-instance. Example from a solved run: `BHFlagY{ef2d81621299ed9b3a5d1f418cc352d2}`.
(The md5-style suffix is generated per instance — re-solve for your own instance's value.)

## Notes / gotchas

- Modern kernel pwn: io_uring provided-buffer bundles are a rich UAF/double-free source;
  `pipe_buffer` is the classic reclaim target (control the `ops` table → function-pointer
  hijack). Randomized kmalloc partitions push you toward a KASLR side channel (QEMU
  prefetch here).

## References

- Official author writeup + working solver (thanks to
  [stack1245/BlackHat-MEA-Qualification-CTF-2026](https://github.com/stack1245/BlackHat-MEA-Qualification-CTF-2026)):
  `pwn/Bug Where/` (`solve.py`, `writeup/en.md`, `analysis/original-write-up.md`).

## Tooling

QEMU (+ prefetch KASLR side channel), gcc `-static`, gdb; `cpio` for the initramfs.
