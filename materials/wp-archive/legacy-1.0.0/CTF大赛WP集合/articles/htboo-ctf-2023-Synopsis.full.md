---
title: "Synopsis"
contest: "htboo-ctf-2023"
year: "2023"
difficulty: "medium"
vuln_type: "pwn"
attack_chain: "c → c"
key_payload: "pwntools` and open the binary. / from pwn import *"
one_liner: "Synopsis"
lesson: "|"
quality: "medium"
full_path: "htboo-ctf-2023-Synopsis.full.md"
meta_path: "htboo-ctf-2023-Synopsis.meta.md"
images_removed: true
images_removed_count: 1
schema_version: "v3.1.0-GitHub-Import"
summary: "Synopsis"
category: "pwn"
subcategory: "pwn"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 5
images_count: 1
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hackthebox/htboo-ctf-2023/blob/main/htboo-ctf-2023/rev/[Very Easy] GhostInTheMachine/README.md"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（htboo-ctf-2023）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: htboo-ctf-2023"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Synopsis

![](https://github.com/hackthebox/writeup-templates/raw/master/challenge/assets/images/banner.png)

<img src="https://github.com/hackthebox/writeup-templates/raw/master/challenge/assets/images/htb.png" style="margin-left: 20px; zoom: 80%;" align=left/>
<font size="10">GhostInTheMachine</font>
12<sup>th</sup> 09 23 / Document No. D22.102.XX
Prepared By: clubby789
Challenge Author: clubby789
Difficulty: <font color=green>Very Easy</font>
Classification: Official

# Synopsis

GhostInTheMachine is an Very Easy reversing challenge. Players will use debugging or binary patching to recover a flag.

## Skills Required
    - Basic decompiler use
## Skills Learned
    - Debugging
    - Binary Patching

# Solution

If we run the provided binary, we'll receive some garbled bytes, different every time. We'll open the binary in a decompiler.

## Decompilation

The binary is rather small.

```c
int32_t main(int32_t argc, char** argv, char** envp)
    char buf[0x80]
    __builtin_memset(s: &buf, c: 0, n: 0x80)
    getflag(&buf)
    ghost(&buf)
    puts(str: &buf)
```

The `getflag` function consists of placing bytes into a buffer in a random order.

```c
void getflag(char* arg1)
    arg1[0xf] = 0x74
    arg1[1] = 0x54
    arg1[0x18] = 0x6e
    arg1[2] = 0x42
    [ .. SNIP ..]
```

Finally, the `ghost` function XORs the `flag` with random data.
```c
void ghost(char* flag)
    char* flag_1 = flag
    int32_t fd = open(file: "/dev/urandom", oflag: 0)
    // until we reach a null byte
    while (*flag_1 != 0) {
        char buf
        do {
            // get a random byte in 'buf'
            read(fd, buf: &buf, nbytes: 1)
        } while (*flag_1 == buf) // if it's the same as the current byte, continue
        char* flag_2 = flag_1
        // progress to next byte
        flag_1 = &flag_2[1]
        // xor current byte with `buf`
        *flag_2 = buf ^ *flag_2
    }
    close(fd)
```

The scrambled flag is then printed.

## Solving

To solve the challenge, we can either transcribe the values assigned in `getflag` and reorder them, debug to view the contents of the buffer after `getflag` is run, or patch the binary to prevent the `ghost` function running at all.

I'll demonstrate patching with an automated solution. First, we'll import `pwntools` and open the binary.

```py
from pwn import *
context.binary = e = ELF("./machine", checksec=False)
```

We can then overwrite the `ghost` function with a `ret` instruction to essentially disable it, before saving a patched version.

```py
e.write(e.sym.ghost, asm("ret"))
e.save("./machine-patched")
```

We can then run the patched version to print out the flag.