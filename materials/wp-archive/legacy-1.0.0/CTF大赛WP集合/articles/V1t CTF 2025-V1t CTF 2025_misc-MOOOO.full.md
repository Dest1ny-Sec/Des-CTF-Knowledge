---
title: "V1t CTF 2025/misc-MOOOO"
contest: "V1t CTF 2025"
year: "2025"
difficulty: "medium"
vuln_type: "web_rce"
tags:
  - "misc"
attack_chain: "zsh → thismaybeapasswordbutwhoreallyknowsimjustmessginitisapassword"
key_payload: "|"
one_liner: "V1t CTF 2025/misc-MOOOO"
lesson: "|"
quality: "medium"
full_path: "V1t CTF 2025-V1t CTF 2025_misc-MOOOO.full.md"
meta_path: "V1t CTF 2025-V1t CTF 2025_misc-MOOOO.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "V1t CTF 2025/misc-MOOOO"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 7
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/paveledits/Writeups/blob/main/V1t CTF 2025/misc-MOOOO/Writeup.md"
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

# V1t CTF 2025/misc-MOOOO

# V1t CTF 2025/misc-MOOOO

Writeup for the Challenge "MOOOO" misc category in V1t CTF 2025 playing  
with THEM?!

------------------------------------------------------------------------

**Category:** misc  
**Description:** I really like **Cows **  
**Flag Format:** v1t{*}

## Challenge

I Ire given a single JPEG file named `MOOOO.jpeg` along with a short description.  
The title and description hinted at something related to the word **MOO**

------------------------------------------------------------------------

## Step 1 --- Initial Analysis

Starting with a quick metadata and structure inspection:

```zsh
file MOOOO.jpeg
exiftool MOOOO.jpeg
strings MOOOO.jpeg | less
binwalk MOOOO.jpeg
```

`exiftool` and `strings` revealed an unusual **Comment** field filled with long repeating `MOO`, `moO`, and similar patterns, clearly not human text. The content looked identical to source code in the **COW esolang**, which uses only variations of the word "moo" for instructions.

------------------------------------------------------------------------

## Step 2 --- Digging Deeper

Since the JPEG comment looked like COW code, I ran it through an online **COW interpreter** (any standard COW interpreter or online tool would do). When executed, the output was:

```
thismaybeapasswordbutwhoreallyknowsimjustmessginitisapassword
```

That output was a **steganography password**.

Next, I tried extracting hidden data from the JPEG using **steghide**:

```bash
steghide extract -sf MOOOO.jpeg -p 'thismaybeapasswordbutwhoreallyknowsimjustmessginitisapassword'
```

The extraction succeeded, producing a ZIP archive named `secret.zip`.

------------------------------------------------------------------------

## Step 3 --- Exploit / Solution

After unzipping `secret.zip`, I found two files: `extract.txt` and `TRYYY.txt`.

`extract.txt` just said:
```
TRY HARDERRR
```
which served as a hint to dig deeper.

The second file, `TRYYY.txt`, contained only spaces and tabs which is a strong indicator of **whitespace steganography**.

To confirm, I used **stegsnow**:

```bash
sudo apt install -y stegsnow
stegsnow -C TRYYY.txt
```

That command revealed the final flag:

```
v1t{D0wn_Th3_St3gN0_R4bb1t_H0l3}
```

------------------------------------------------------------------------

## Flag

```
v1t{D0wn_Th3_St3gN0_R4bb1t_H0l3}
```

------------------------------------------------------------------------

## Notes

The challenge combined **esoteric language decoding (COW)** with **classic image steganography (steghide)** and **whitespace stego (SNOW)**.
