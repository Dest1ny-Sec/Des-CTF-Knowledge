---
title: "Beneath the Fourth Moon"
contest: "midnightctf2026-writeups"
year: "2026"
difficulty: "medium"
vuln_type: "crypto"
tags:
  - "Crypto"
  - "Difficulty"
  - "Medium"
  - "Flag"
  - "MCTF"
  - "eb9b65f02ff7443a1b260247d90e36700b7a54a18446527dbdb8377d285f61a30c2564de1e42696e5826c92d95f41eae8f1f8769aeeecbf46bc98689c893615a"
attack_chain: "Constraints: → 2682440^4 + 15365639^4 + 18796760^4 = 20615673^4"
key_payload: "from pwn import *"
one_liner: "Beneath the Fourth Moon"
lesson: "- **Know your number theory classics.** Euler's sum of powers conjecture and its counterexamples are well-known results. The challenge title (\"Fourth Moon\" = fourth powers) and description (\"quartic Diophantine\") are strong hints.
- **Challenge titles and descriptions always contain clues.** \"Fourth\" in the title directly points to the degree of the equation.
- **Negative values don't change even powers.** Since `(-x)^4 = x^4`, the constraint `🌆 < 0` is cosmetic — any solution with all positive "
quality: "medium"
full_path: "midnightctf2026-writeups-Beneath the Fourth Moon.full.md"
meta_path: "midnightctf2026-writeups-Beneath the Fourth Moon.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Beneath the Fourth Moon"
category: "crypto"
subcategory: "crypto"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 4
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hax1ng/midnightctf2026-writeups/blob/main/crypto/beneath-the-fourth-moon/README.md"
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

# Beneath the Fourth Moon

# Beneath the Fourth Moon

**Category:** Crypto | **Difficulty:** Medium | **Flag:** `MCTF{eb9b65f02ff7443a1b260247d90e36700b7a54a18446527dbdb8377d285f61a30c2564de1e42696e5826c92d95f41eae8f1f8769aeeecbf46bc98689c893615a}`

## TL;DR
The challenge asks you to solve the quartic Diophantine equation `a^4 + b^4 + c^4 = d^4`. This is Euler's sum of powers conjecture, and the solution is the famous Elkies (1988) counterexample.

## What We're Given
A netcat service that presents a quartic equation using emoji variables:

```
Constraints:
  🌆 < 0
  🚀 > 👾 > 🤖 > 🌆

Equation:
  👾**4 + 🤖**4 + 🌆**4 = 🚀**4
```

We need to provide integer values for all four variables satisfying both the equation and the ordering constraints.

## Initial Recon
- The challenge title "Beneath the **Fourth** Moon" hints at fourth powers
- The description mentions a "quartic Diophantine equation" — quartic means degree 4
- The equation `a^4 + b^4 + c^4 = d^4` is a famous problem in number theory

## The Vulnerability / Trick
This is a direct reference to **Euler's sum of powers conjecture**. Euler conjectured in 1769 that for any integer n > 2, at least n nth powers are required to sum to an nth power. For n=4, this would mean you need at least 4 fourth powers to make another fourth power.

This conjecture stood for over 200 years until **Noam Elkies** found a counterexample in 1988:

```
2682440^4 + 15365639^4 + 18796760^4 = 20615673^4
```

This shows that **three** fourth powers can sum to a fourth power, disproving Euler's conjecture.

The twist is that one variable (🌆) must be negative. Since `x^4 = (-x)^4` (fourth powers are always positive), we can simply assign the smallest value as negative without changing the equation's validity.

## Building the Exploit
The mapping to challenge variables is straightforward:
- 👾 = 18796760 (largest of the three summands)
- 🤖 = 15365639 (middle value)
- 🌆 = -2682440 (smallest, made negative per constraint)
- 🚀 = 20615673 (the sum)

This satisfies all constraints: `🌆 < 0` and `🚀 > 👾 > 🤖 > 🌆`.

```python
from pwn import *

r = remote('dyn-01.midnightflag.fr', 12985)

# Elkies (1988) counterexample
r.recvuntil(b'Enter the value of')
r.sendline(b'18796760')       # 👾
r.recvuntil(b'Enter the value of')
r.sendline(b'15365639')       # 🤖
r.recvuntil(b'Enter the value of')
r.sendline(b'-2682440')       # 🌆
r.recvuntil(b'Enter the value of')
r.sendline(b'20615673')       # 🚀

print(r.recvall(timeout=5).decode())
```

## Running It
```
Correct! Here's your flag:
MCTF{eb9b65f02ff7443a1b260247d90e36700b7a54a18446527dbdb8377d285f61a30c2564de1e42696e5826c92d95f41eae8f1f8769aeeecbf46bc98689c893615a}
```

## Key Takeaways
- **Know your number theory classics.** Euler's sum of powers conjecture and its counterexamples are well-known results. The challenge title ("Fourth Moon" = fourth powers) and description ("quartic Diophantine") are strong hints.
- **Challenge titles and descriptions always contain clues.** "Fourth" in the title directly points to the degree of the equation.
- **Negative values don't change even powers.** Since `(-x)^4 = x^4`, the constraint `🌆 < 0` is cosmetic — any solution with all positive values works by negating the smallest.
