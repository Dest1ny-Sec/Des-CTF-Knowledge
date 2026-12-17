---
title: "Writeup - AFL sandbox"
contest: "ACTF-2025"
year: "2025"
difficulty: "medium"
vuln_type: "web_rce"
attack_chain: "|"
key_payload: "|"
one_liner: "Writeup - AFL sandbox"
lesson: "|"
quality: "medium"
full_path: "ACTF-2025-Writeup - AFL sandbox.full.md"
meta_path: "ACTF-2025-Writeup - AFL sandbox.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Writeup - AFL sandbox"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/team-s2/ACTF-2025/blob/main/pwn/AFL-sandbox/WRITEUP.md"
wp_author: "team-s2"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（ACTF-2025）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: ACTF-2025"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Writeup - AFL sandbox

# Writeup - AFL sandbox

This challenge uses [AFL](https://github.com/google/AFL/tree/master) fuzzer to fuzz player-provided shellcode, with extra imposed seccomp jail, hoping that the being fuzzed code can escape the fuzzing and leak the flag.

In a nutshell, the shellcode need to steal the flag under below conditions (see source code in harness.c):

- stdin is redirect, stdout and stderr is "closed".
    - https://github.com/google/AFL/blob/master/afl-fuzz.c#L2067
- use only "open", "read", "write", "exit", "exit_group", "brk", "shmat" syscalls.

## Intended Solution

As you can already see the *shmat* syscall, it is seldom used in any CTF pwning challenge.

That is, the player should implement the AFL forkserver logic and transmit *fake coverage* to let the parent fuzzer output what the flag is. See `example.c` as a demo.

> By the way, rather than the coverage, side-channel via CRASH is also doable. Just get clear what the AFL and the forkserver speak using 198 and 199 file descriptors.

## Unintended Solution

Using a timeout side channel can be much easier without implementing any forkserver code.

In addition, thanks to the @N0WayBack team, you can just use `write` syscall to fake a `random.py` and achieve a straightforward RCE to get the flag >_<, what a stupid environment and privilege management.

## Besides

After checking the writeups, I found that most of players are directly using assembly to finish the shellcode. Please checkout the [example.c](./example.c) and the [linker script](./custom_linker.ld) that help you develop quick C based shellcode.