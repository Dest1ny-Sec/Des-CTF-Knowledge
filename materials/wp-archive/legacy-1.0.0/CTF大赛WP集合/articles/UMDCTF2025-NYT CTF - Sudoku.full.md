---
title: "NYT CTF - Sudoku"
contest: "UMDCTF2025"
year: "2025"
difficulty: "medium"
vuln_type: "reverse"
attack_chain: "**Declare** the 81 integer variables using Z3’s `Ints`. → **Add domain constraints**: ensure values are between 1 and 9. → **Model the equality and inequality chain** exactly as received from the challenge."
key_payload: "|"
one_liner: "NYT CTF - Sudoku"
lesson: "|"
quality: "medium"
full_path: "UMDCTF2025-NYT CTF - Sudoku.full.md"
meta_path: "UMDCTF2025-NYT CTF - Sudoku.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "NYT CTF - Sudoku"
category: "reverse"
subcategory: "reverse"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/MaaSecLab/CTF-Writeups/blob/main/UMDCTF2025/NYT/SUDOKU/README.md"
wp_author: "MaaSecLab"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（MaaSecLab-CTF-Writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: MaaSecLab-CTF-Writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# NYT CTF - Sudoku

# NYT CTF - Sudoku

## Challenge Description

> *"Try this numbers game, minus the math."*

This succinct tagline hints that while the challenge looks like a math puzzle (and is themed like Sudoku), it does **not** require arithmetic or logic in the traditional Sudoku sense. Instead, it's a constraint puzzle cloaked in numeric form.

## Challenge Overview

The "Sudoku" challenge was accessed via a netcat (`nc`) connection. Upon initial random input, the server responded with a structured set of constraints — strongly implying a Constraint Satisfaction Problem (CSP).

Despite its name, it was **not a standard Sudoku**. Instead, it involved:

- **81 integer variables** (`s0` through `s80`), mimicking a 9x9 grid.
- Each variable must be an integer between **1 and 9**, noticed from the mentioned constraints.
- A **chain of value constraints** using both equality and inequality (e.g., `s[68] > s[58] == s[26]`).
- A **long chain of inequality constraints**: several hundred `s[a] != s[b]` rules connecting many variables.

## Strategy

The structure of the constraints made it an ideal candidate for symbolic solving. The approach:

1. **Declare** the 81 integer variables using Z3’s `Ints`.
2. **Add domain constraints**: ensure values are between 1 and 9.
3. **Model the equality and inequality chain** exactly as received from the challenge.
4. **Solve** the model using Z3.
5. **Verify** that the solution satisfies all original constraints.

## Solution

The Z3 SMT solver produced a valid assignment — a list of 81 digits satisfying all the constraints. This result was confirmed with assertions re-checking the entire constraint set.

The final output was a single 81-digit string — an input to be sent back to the server.

