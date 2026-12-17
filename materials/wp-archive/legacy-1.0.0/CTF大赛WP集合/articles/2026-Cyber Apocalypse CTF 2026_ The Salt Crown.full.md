---
title: "Cyber Apocalypse CTF 2026: The Salt Crown"
contest: "2026"
year: "2026"
difficulty: "medium"
vuln_type: "reverse_mobile"
attack_chain: "|"
key_payload: "|"
one_liner: "Cyber Apocalypse CTF 2026: The Salt Crown"
lesson: "|"
quality: "medium"
full_path: "2026-Cyber Apocalypse CTF 2026_ The Salt Crown.full.md"
meta_path: "2026-Cyber Apocalypse CTF 2026_ The Salt Crown.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Cyber Apocalypse CTF 2026: The Salt Crown"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/ZebaLive/ctf-writeups/blob/main/docs/2026/htb-cyber-apocalypse/README.md"
wp_author: "ZebaLive"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（ZebaLive-ctf-writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: ZebaLive-ctf-writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Cyber Apocalypse CTF 2026: The Salt Crown

---
title: "Cyber Apocalypse CTF 2026: The Salt Crown - Writeups"
description: "Writeups from Cyber Apocalypse CTF 2026: The Salt Crown, Hack The Box's flagship annual event. GamePwn, secure-coding trust boundaries, ML/tokenizer tricks, and LLM prompt-injection challenges. Team finished 341st with 40,500 points."
---

# Cyber Apocalypse CTF 2026: The Salt Crown

My writeups from **Cyber Apocalypse CTF 2026: The Salt Crown**, Hack The Box's flagship annual event.

## About

Cyber Apocalypse is one of the largest jeopardy CTFs of the year. The 2026 edition is set in the realm of Valyssar after the sovereign artifact that made royal decrees absolute shatters into fragments — recasting the succession war as one of "infrastructure, logic, and counterfeit governance." The endgame is the Salt Crown itself: a fault-tolerant constraint system built to leash authority rather than grant it, which is a fair description of the challenges too — most of them are about breaking a validation rule rather than a lock.

**Event Details:**

- **Duration:** July 24–29, 2026
- **Format:** Jeopardy-style, online, open to the public
- **Team size:** Up to 30 players
- **Scale:** 74 scenarios across 16 categories, with 12,695 players in 6,743 teams
- **Website:** [https://ctf.hackthebox.com/event/details/cyber-apocalypse-ctf-2026-the-salt-crown-3432](https://ctf.hackthebox.com/event/details/cyber-apocalypse-ctf-2026-the-salt-crown-3432)

## Challenges Solved

### AI - ML

- **[The Obligation Indexer](ai-ml/obligation-indexer/writeup.md)** (Easy) — An LLM chat that guards "read only your own account" in its system prompt but trusts its own persistent dossier. Direct requests and authority spoofing all bounce; the solve poisons the dossier with a fake "joint-registry statute" so a benign self-lookup leaks another petitioner's sealed debts — indirect prompt injection via conversational memory.
- **[Memento](ai-ml/memento/writeup.md)** (Easy) — A static site maintained by a Claude Code agent, where a rogue auto-firing skill wrote an exfiltration beacon into the agent's project memory and then deleted itself. The pages still carry the mark; the flag is split one XOR'd chunk per page and the key lives in the skill blob the cover-up commit pruned — agent supply-chain forensics, entirely offline in `.git`.
- **[Forked Tongue](ai-ml/forked-tongue/writeup.md)** (Medium) — A tiny GPT that answers ops petitions with bland status reports, shipped with a tokenizer that defines the same token ids twice. 47 forged `vocab` entries render the payload as "All systems nominal"; decoding the unchanged ids through `merges` instead exposes two C2 URLs whose `key` and `pad` XOR out to the flag — no network, no training, the model never lied.

### GamePwn

- **[The Salt Crown](gamepwn/the-salt-crown/writeup.md)** (Hard) — A Godot game whose progression lives in a native GDExtension. Cheating the boss's HP fails against a signed event transcript, so the solve fabricates the transcript in live memory from the parent process and lets the game render its own AES-GCM encrypted flag.

## Competition Stats

- **Event**: Cyber Apocalypse CTF 2026: The Salt Crown
- **Challenges Solved**: 78/136 (team)
- **Points**: 40500 (team)
- **Rank**: 341st place (team)
