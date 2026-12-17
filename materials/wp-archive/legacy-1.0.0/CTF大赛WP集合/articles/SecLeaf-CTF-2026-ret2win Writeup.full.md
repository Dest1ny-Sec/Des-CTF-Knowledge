---
title: "ret2win Writeup"
contest: "SecLeaf-CTF-2026"
year: "2026"
difficulty: "medium"
vuln_type: "pwn_rop"
attack_chain: "asm → thon"
key_payload: "|"
one_liner: "ret2win Writeup"
lesson: "|"
quality: "medium"
full_path: "SecLeaf-CTF-2026-ret2win Writeup.full.md"
meta_path: "SecLeaf-CTF-2026-ret2win Writeup.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "ret2win Writeup"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 3
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/N4P1x/Writeups/blob/main/SecLeaf-CTF-2026/pwn/ret2win Writeup.md"
wp_author: "N4P1x"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（N4P1x-Writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: N4P1x-Writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# ret2win Writeup

**ret2win Writeup by N4P1**

The challenge was a classic stack-based ret2win on a 64-bit ELF binary. The binary is not stripped, so symbols are visible right away. A quick `strings` pass shows the interesting messages:

- `Tell me your name:`
- `Hello, %s`
- `Access Granted!`
- `Flag: %s`

That strongly suggested a hidden success function.

The key finding was in `vuln`:

```asm
sub    $0x40,%rsp
lea    -0x40(%rbp),%rax
mov    $0xc8,%esi
call   fgets@plt
```

A 0x40-byte local buffer is read with `fgets(..., 0xc8, ...)`, so the function accepts far more data than the stack buffer can hold. On x86-64, the saved return address is 72 bytes from the start of the buffer, so the crash primitive is a straightforward RIP overwrite.

The binary also contains a `win` function at `0x4011b1`. Disassembly shows that `win` decodes an embedded string, prints `Access Granted!`, then prints the flag and exits. That means the exploit does not need ROP chains, libc leaks, or stack pivots. It just needs to return directly into `win`.

Exploit payload:

```python
b"A" * 72 + p64(0x4011b1)
```

Running the binary with that input redirected execution into `win`, which printed the flag:

```text
SecLeaf{sm4sh_th3_st4ck}
```

So the challenge was solved by exploiting the oversized `fgets` read in `vuln` and redirecting control flow to the hidden `win` function.