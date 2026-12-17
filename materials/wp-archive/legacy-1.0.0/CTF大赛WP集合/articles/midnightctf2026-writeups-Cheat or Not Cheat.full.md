---
title: "Cheat or Not Cheat"
contest: "midnightctf2026-writeups"
year: "2026"
difficulty: "medium"
vuln_type: "pwn"
tags:
  - "Reversing"
  - "Difficulty"
  - "Hard"
  - "Flag"
  - "MCTF"
  - "Y0u_KnOw_h0w_To_Ch34T_3nGiNe_R1GhT"
attack_chain: "thon"
key_payload: "CTF{Y0u_KnOw_h0w_To_Ch34T_3nGiNe_R1GhT}"
one_liner: "Cheat or Not Cheat"
lesson: "- **Don't trust the first entry point** — PyInstaller can bundle multiple pyc files
- **Check the Python version** — magic bytes reveal the real entry point
- **Deterministic proofs can be replicated** — re-seeding means the chain hash is reproducible
- **Fake flags are distractions** — the binary contained ~6 fake `MCTF{...}` strings"
quality: "medium"
full_path: "midnightctf2026-writeups-Cheat or Not Cheat.full.md"
meta_path: "midnightctf2026-writeups-Cheat or Not Cheat.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Cheat or Not Cheat"
category: "pwn"
subcategory: "pwn"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 1
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hax1ng/midnightctf2026-writeups/blob/main/rev/cheat-or-not-cheat/README.md"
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

# Cheat or Not Cheat

# Cheat or Not Cheat

**Category:** Reversing | **Difficulty:** Hard | **Flag:** `MCTF{Y0u_KnOw_h0w_To_Ch34T_3nGiNe_R1GhT}`

## TL;DR
A PyInstaller-packed Flappy Bird game with a server-validated flag. The key trick: the real game logic is in `game.pyc` (Python 3.13), not the decoy `obf-game.pyc` (Python 3.11). The real code has a session-based proof-of-play system with a chain hash that must be replicated to get the flag from the server.

## What We're Given
A single `game.exe` — a Windows PE64 PyInstaller-packed binary. "Reach a score of 6666."

## The Decoy vs The Real Code

**Decoy:** `obf-game.pyc` (Python 3.11 magic `a70d0d0a`) — simpler Flappy Bird that sends `requests.post(url, timeout=6)` with no body. Dead end.

**Real:** `game.pyc` (Python 3.13 magic `f30d0d0a`) — has session management, deterministic RNG, and chain hash proof validation.

## The Proof Algorithm
When level 2 is won (score >= 25), the game computes `final_proof`:

```python
random.seed(GLOBAL_SEED)
final_proof = str(GLOBAL_SEED)

# 4 initial hash rounds
for _ in range(4):
    h = random.randint(40, 320)
    final_proof = sha256(f"{final_proof}_{h}").hexdigest()

# Hash every 88th game tick
for t_tick in range(1, ticks + 1):
    if t_tick % 88 == 0:
        h = random.randint(40, 320)
        final_proof = sha256(f"{final_proof}_{h}").hexdigest()
```

Since the RNG is re-seeded before proof computation, the proof is fully deterministic given the seed and ticks value. We replicate it without playing the game.

## Key Takeaways
- **Don't trust the first entry point** — PyInstaller can bundle multiple pyc files
- **Check the Python version** — magic bytes reveal the real entry point
- **Deterministic proofs can be replicated** — re-seeding means the chain hash is reproducible
- **Fake flags are distractions** — the binary contained ~6 fake `MCTF{...}` strings
