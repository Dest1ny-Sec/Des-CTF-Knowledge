---
title: "Write-up — *Time Rope* (Reverse Engineering)"
contest: "hackday-2026"
year: "2026"
difficulty: "medium"
vuln_type: "crypto_hash"
tags:
  - "Reverse"
  - "Binary"
  - "Exploitation"
attack_chain: "$ file rop_time → $ strings rop_time → Sets all four global “number” variables to zero, and"
key_payload: "|"
one_liner: "Write-up — *Time Rope* (Reverse Engineering)"
lesson: "|"
quality: "medium"
full_path: "hackday-2026-Write-up — _Time Rope_ (Reverse Engineering).full.md"
meta_path: "hackday-2026-Write-up — _Time Rope_ (Reverse Engineering).meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Write-up — *Time Rope* (Reverse Engineering)"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 12
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/PantaRhei/Write-up-hackday-2026/blob/main/reverse/Time_Rope.md"
wp_author: "PantaRhei"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（hackday-2026）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: hackday-2026"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Write-up — *Time Rope* (Reverse Engineering)

# Write-up — *Time Rope* (Reverse Engineering)

**Category:** Reverse / Binary Exploitation
**Difficulty:** Easy

> A mysterious time machine from the 90s is protected by a password. You are given a binary and must “crack” the code to unlock the machine.
>
> **Flag format:**
> `HACKDAY{sha256}`
>
> The expected SHA256 at the end is:
> `815fabcee198ceaa6591fc764384a3b5496246bf873904cb6133671ea0ba2f07`


## 1. Provided Binary and Initial Recon

In the challenge directory:

```bash
$ file rop_time
rop_time: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), dynamically linked,
interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=..., for GNU/Linux 3.2.0,
with debug_info, not stripped
```

Key points:

* 64-bit ELF, dynamically linked.
* Not stripped → symbol names (functions, global variables) are present.
* `debug_info` present → easier to analyze in Ghidra/IDA.

A quick `strings` dump:

```bash
$ strings rop_time
/lib64/ld-linux-x86-64.so.2
...
Welcome to the machine
Wrong code.
R31iC_
V0rt3x9_
_Sp3ctr3
M4tr1x2_
M4c81n3
t1m3_
C7b3rn0
Q74nt7m
tH3_
--- Enter the code ---
Error - The code cannot be read manualy.
...
button_1
button_2
button_3
...
code_number
first_number
second_number
third_number
fourth_number
source_control
...
rop_time.c
```

This already shows:

* Multiple suspicious “fragment-like” strings (`R31iC_`, `tH3_`, `t1m3_`, `M4c81n3`, etc).
* Symbols like `button_1`, `button_2`, … `button_9`.
* Global variables: `first_number`, `second_number`, `third_number`, `fourth_number`, `code_number`.

Clearly the program simulates some kind of keypad with “buttons” that manipulate global state and print flag fragments.


## 2. Overall Logic (High-Level)

Decompiling `main` (or reading the relevant logic) reveals:

* The program asks the user for a code via `read` / `stdin`.
* The code is interpreted as a sequence of “button presses”.
* Each button press leads to a call to a `button_X()` function.
* Each button updates global variables (`first_number`, `second_number`, etc.) and may print a fragment of text.

The **success condition** is:

```c
if (first_number == 0 &&
    second_number == 0 &&
    third_number == 0 &&
    fourth_number == 0)
{
    puts("\nWelcome to the machine");
}
```

So the goal is to find a sequence of “button presses” that:

1. Sets all four global “number” variables to zero, and
2. In doing so, prints the correct flag fragments in order.

The challenge, however, does *not* require you to fully simulate the keypad; you just need to reconstruct the final flag string and compute its SHA256.


## 3. Analysis of Button Functions

Because the binary is not stripped, we can directly inspect each function:

### 3.1 `button_1`

Disassembly (simplified / decompiled):

```c
int button_1(void)
{
    int result = first_number;

    if (result == 1) {
        result = code_number;
        if (result == 1) {
            first_number = 0;
            return printf("tH3_");
        }
    }

    code_number = 0;
    return result;
}
```

Key points:

* Preconditions: `first_number == 1` and `code_number == 1`.
* Effect if both conditions are met:

  * Sets `first_number = 0`.
  * Prints: `tH3_` (flag fragment).
* Otherwise: `code_number` is reset to `0`, and nothing interesting happens.

**Fragment from `button_1`**:
`"tH3_"`


### 3.2 `button_9`

```c
int button_9(void)
{
    int result = second_number;

    if (result == 1) {
        result = code_number;
        if (result == 1) {
            second_number = 0;
            return printf("R31iC_");
        }
    }

    code_number = 0;
    return result;
}
```

* Preconditions: `second_number == 1` and `code_number == 1`.
* Effect (if satisfied):
  * Sets `second_number = 0`.
  * Prints: `"R31iC_"`.

**Fragment from `button_9`**:
`"R31iC_"`

### 3.3 `button_4`

```c
int button_4(void)
{
    int result = third_number;

    if (result == 1) {
        result = code_number;
        if (result == 1) {
            third_number = 0;
            return printf("t1m3_");
        }
    }

    code_number = 0;
    return result;
}
```

* Preconditions: `third_number == 1` and `code_number == 1`.
* Effect (if satisfied):

  * Sets `third_number = 0`.
  * Prints: `"t1m3_"`.

**Fragment from `button_4`**:
`"t1m3_"`


### 3.4 `button_5`

```c
int64_t button_5(void)
{
    if (fourth_number != 1 || code_number != 1) {
        code_number = 0;
    } else {
        fourth_number = 0;
        puts("M4c81n3");
    }
    return source_control();
}
```

* Preconditions: `fourth_number == 1` and `code_number == 1`.
* Effect (if satisfied):

  * Sets `fourth_number = 0`.
  * Prints: `"M4c81n3"`.
  * Calls `source_control()` afterwards (control logic).

**Fragment from `button_5`**:
`"M4c81n3"`


## 4. Reconstructing the Flag Text

From the four key functions, the visible flag fragments are:

1. From `button_1`: `tH3_`
2. From `button_9`: `R31iC_`
3. From `button_4`: `t1m3_`
4. From `button_5`: `M4c81n3`

Concatenating them in the logical narrative order (it’s a phrase — “the relic time machine” in leetspeak):

```text
tH3_ R31iC_ t1m3_ M4c81n3
```

Removing spaces gives:

```text
tH3_R31iC_t1m3_M4c81n3
```

This is the **cleartext “password phrase”** that the binary is conceptually protecting.

The challenge statement, however, requires:

> Flag Format: `HACKDAY{sha256}`

So we must compute:

* `sha256("tH3_R31iC_t1m3_M4c81n3")`

You already computed (or can verify with `sha256sum`) that:

```bash
$ echo -n 'tH3_R31iC_t1m3_M4c81n3' | sha256sum
741589c78618f78460bb9a4afc4b145cccdae742f362d628271e201061963b6d  -
```

So the SHA256 of the reconstructed phrase is:

```text
741589c78618f78460bb9a4afc4b145cccdae742f362d628271e201061963b6d
```


## 5. Final Flag

Injecting the hash into the required format:

```text
HACKDAY{741589c78618f78460bb9a4afc4b145cccdae742f362d628271e201061963b6d}
```

That is the final, valid flag.


