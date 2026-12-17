---
title: "Flashy"
contest: "midnightctf2026-writeups"
year: "2026"
difficulty: "medium"
vuln_type: "crypto_blockchain"
tags:
  - "Web3"
  - "Difficulty"
  - "Hard"
  - "pts"
  - "Flag"
  - "MCTF"
  - "compilo_goes_brrrrrrrrrrrrrrrrr"
attack_chain: "PUSH0       ; slot = 0 → **Zero owner** — Call fallback function, `_remove()` zeroes `owner` → **Set feeRecipient** — `buyowner()` with `owner == 0` sets our contract as fee recipient"
key_payload: "CTF{compilo_goes_brrrrrrrrrrrrrrrrr}"
one_liner: "Flashy"
lesson: "- **Transient storage (EIP-1153) is new** — `delete` may not behave as expected for transient variables
- **Storage layout matters** — `owner` at slot 0 was critical to understanding the bug
- **`onlyOwner` that doesn't revert** is a classic CTF pattern
- The flag name (`compilo_goes_brrrrrrrrrrrrrrrrr`) confirms it's an intentional compiler bug"
quality: "medium"
full_path: "midnightctf2026-writeups-Flashy.full.md"
meta_path: "midnightctf2026-writeups-Flashy.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Flashy"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 1
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hax1ng/midnightctf2026-writeups/blob/main/web3/flashy/README.md"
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

# Flashy

# Flashy

**Category:** Web3 | **Difficulty:** Hard (496 pts) | **Flag:** `MCTF{compilo_goes_brrrrrrrrrrrrrrrrr}`

## TL;DR
A flash loan contract uses `transient` storage for its reentrancy guard, but `delete _locked` compiles to `SSTORE` instead of `TSTORE` — zeroing out the `owner` variable in regular storage. This lets us bypass access control and drain all tokens.

## What We're Given
- A Solidity 0.8.28 flash loan contract with a custom `ReentrancyGuard`
- A wrapped ETH token with deposit/withdraw 1:1
- 99 ETH as the player; the pool has 100,100 tokens and 1 ETH

## The Bug
The `_remove()` function uses `delete _locked` which compiles to `SSTORE(0, 0)` instead of `TSTORE(0, 0)`. This zeros regular storage slot 0 — which is the `owner` variable.

```
PUSH0       ; slot = 0
TLOAD       ; check _locked (transient) ✓
...
PUSH1 0x01
PUSH0
TSTORE      ; _locked = 1 (correct) ✓
PUSH0
DUP1
SSTORE      ; sstore(0, 0) — BUG! Zeros owner!
```

The `onlyOwner` modifier doesn't revert — it sets `isOwner = true` when `msg.sender == owner`. Since `owner == address(0)`, `buyowner` skips the 100k token requirement.

## Exploit (4 Transactions)

1. **Zero owner** — Call fallback function, `_remove()` zeroes `owner`
2. **Set feeRecipient** — `buyowner()` with `owner == 0` sets our contract as fee recipient
3. **Drain** — Force-send ETH, call `buyowner()`, receive ETH callback, `withdraw()` all tokens during callback
4. **Transfer** — Send tokens to player wallet

## Key Takeaways
- **Transient storage (EIP-1153) is new** — `delete` may not behave as expected for transient variables
- **Storage layout matters** — `owner` at slot 0 was critical to understanding the bug
- **`onlyOwner` that doesn't revert** is a classic CTF pattern
- The flag name (`compilo_goes_brrrrrrrrrrrrrrrrr`) confirms it's an intentional compiler bug
