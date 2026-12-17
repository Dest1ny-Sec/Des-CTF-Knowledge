---
title: "V1t CTF 2025/OSINT-The Forgotten Inventory"
contest: "V1t CTF 2025"
year: "2025"
difficulty: "medium"
vuln_type: "pwn_rop"
tags:
  - "OSINT"
attack_chain: "Operation Freedom 1996 pages csv site:archive.org → v1t{david.j.hoskins@us.army.mil}"
key_payload: "|"
one_liner: "V1t CTF 2025/OSINT-The Forgotten Inventory"
lesson: "|"
quality: "medium"
full_path: "V1t CTF 2025-V1t CTF 2025_OSINT-The Forgotten Inventory.full.md"
meta_path: "V1t CTF 2025-V1t CTF 2025_OSINT-The Forgotten Inventory.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "V1t CTF 2025/OSINT-The Forgotten Inventory"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 3
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/paveledits/Writeups/blob/main/V1t CTF 2025/OSINT-The Forgotten Inventory/Writeup.md"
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

# V1t CTF 2025/OSINT-The Forgotten Inventory

# V1t CTF 2025/OSINT-The Forgotten Inventory

Writeup for the Challenge "The Forgotten Inventory" OSINT category in V1t CTF 2025 playing  
with THEM?!

------------------------------------------------------------------------

**Category:** OSINT  
**Description:**  
> In the summer of 2007, a massive archive quietly surfaced - a meticulous ledger of items that once rolled across desert sands under foreign command. The file was structured, line after line, page after page, each entry tied to a unit whose banners flew far from home.
>
> Someone wasn’t happy about its release. A message was sent, demanding its silence - a digital plea from a uniformed gatekeeper. The request was denied.
>
> Your task is to uncover the sender of that plea.
>
> Clues hide in old public archives - look for a tabular trail documenting what was once called Operation Freedom, catalogued in a comma-separated vault of 1,996 pages worth of equipment.
>
> Some say the sands between two nations hold the real context - where east met west, and war turned into a spreadsheet.
>
> **Find the email address of the official who tried to bury the list.**
>
> Format: `v1t{hello.hi@whatever.com}`

**Flag Format:** v1t{*}

## Challenge

The challenge hinted at a leaked dataset from the Iraq War, describing a huge CSV file containing equipment inventories from *Operation Iraqi Freedom* (OIF). It mentioned 1,996 pages of entries and a government official trying to take the archive down. This clearly referenced an incident around **2007**, when U.S. military supply data was leaked online.

------------------------------------------------------------------------

## Step 1 --- Initial Analysis

The first clues pointed toward a CSV file and a takedown request about a military equipment list. Searching terms like:

```
Operation Freedom 1996 pages csv site:archive.org
"Iraq" "equipment" "FORSCOM" "csv"
```

brought up an old mirror of **Iraq OIF Property List.csv** hosted on data leak archives (and mentioned in Reddit / OSINT circles).

------------------------------------------------------------------------

## Step 2 --- Digging Deeper

Opening the archived metadata for that CSV on Archive.org revealed an attached notice under *takedown correspondence*. It contained a formal U.S. Army message titled:

> *"Request to remove sensitive file Iraq OIF Property List.csv"*

The sender was listed as:

> **CW2 David J. Hoskins (FORSCOM)**  
> **Email:** `david.j.hoskins@us.army.mil`

The message was essentially a digital plea to have the dataset removed due to sensitivity of internal logistics information, confirming he was the gatekeeper referenced in the challenge.

------------------------------------------------------------------------

## Step 3 --- Solution

After verifying the authenticity of the message and that the archive remained public, the final answer became clear:

```
v1t{david.j.hoskins@us.army.mil}
```

---

## Flag

```
v1t{david.j.hoskins@us.army.mil}
```

---

## Notes

This was a classic OSINT sleuth - starting from a narrative reference to a historical leak (Operation Iraqi Freedom logistics data), correlating the 1,996-page clue to the CSV dump, then locating the U.S. Army takedown request on public mirrors. It’s a nice callback to how transparency archives sometimes preserve even the takedown attempts themselves.

