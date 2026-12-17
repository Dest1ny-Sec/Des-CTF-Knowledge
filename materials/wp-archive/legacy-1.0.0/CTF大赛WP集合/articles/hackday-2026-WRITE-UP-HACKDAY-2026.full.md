---
title: "WRITE-UP-HACKDAY-2026"
contest: "hackday-2026"
year: "2026"
difficulty: "medium"
vuln_type: "crypto_blockchain"
attack_chain: "text"
key_payload: "|"
one_liner: "WRITE-UP-HACKDAY-2026"
lesson: "|"
quality: "medium"
full_path: "hackday-2026-WRITE-UP-HACKDAY-2026.full.md"
meta_path: "hackday-2026-WRITE-UP-HACKDAY-2026.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "WRITE-UP-HACKDAY-2026"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 1
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/PantaRhei/Write-up-hackday-2026/blob/main/README.md"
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

# WRITE-UP-HACKDAY-2026

# WRITE-UP-HACKDAY-2026

Collection of technical write-ups for the **HackDay 2026** CTF.

The goal of this repository is to keep clean, reproducible solutions for each challenge, with a focus on:
- precise exploitation steps,
- clear reverse-engineering / forensic methodology,
- and security takeaways for each vulnerability class.

All write-ups are in Markdown and organized by category.

## Repository Structure

```text
WRITE-UP-HACKDAY-2026/
├── forensic/
│   └── Jack_in_with_Chaptain.md
├── reverse/
│   └── Time_Rope.md
├── steganography/
│   └── deep_filter.md
├── web3/
│   └── Administration_Console.md
└── LICENSE
```

## `forensic/`

* **[Jack_in_with_Chaptain.md](forensic/Jack_in_with_Chaptain.md)**
  Network / RADIUS forensic challenge.
  Focus: Wireshark/tshark analysis, RADIUS shared secret recovery, PAP password decryption, reconstruction of legacy VPN credentials and flag format.

## `reverse/`

* **[Time_Rope.md](reverse/Time_Rope.md)**
  x86-64 reversing challenge on a small ELF binary.
  Focus: control-flow reconstruction, analysis of “button” functions, extraction of flag fragments, and SHA-256 computation of the final phrase.

## `steganography/`

* **[deep_filter.md](steganography/deep_filter.md)**
  PNG steganography challenge.
  Focus: PNG internals, IDAT decoding, filter bytes abuse (per-row filter type used as a covert channel), bit extraction and reconstruction of the hidden flag.

## `web3/`

* **[Administration_Console.md](web3/Administration_Console.md)**
  Smart contract / Web3 security challenge.
  Focus: Ethereum testnet interaction, truncated Keccak-256 (24-bit) collision attack, misuse of a `costETH` modifier, abuse of `SELFDESTRUCT` for forced ETH transfers, and ownership takeover of the admin contract.


