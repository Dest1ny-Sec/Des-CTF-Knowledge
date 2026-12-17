---
title: "Premise"
contest: "DownUnderCTF-2025"
year: "2025"
difficulty: "medium"
vuln_type: "crypto_aes"
attack_chain: "|"
key_payload: "|"
one_liner: "Premise"
lesson: "|"
quality: "medium"
full_path: "DownUnderCTF-2025-Premise.full.md"
meta_path: "DownUnderCTF-2025-Premise.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Premise"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/DownUnderCTF/Challenges_2025_Public/blob/main/rev/godot/solve/WRITEUP.md"
wp_author: "DownUnderCTF"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（DownUnderCTF-2025）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: DownUnderCTF-2025"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Premise

Godot
============

# Premise
The goal was to show everyone how easy it is to reverse a game! There's a lot of open source tools already available, and something like https://github.com/GDRETools/gdsdecomp easily does the trick for this CTF, as long as you dump the AES key from memory.

This game contains dialogue from and is an overly overt reference to the 1953 tragicomedy "Waiting for Godot" by Samuel Beckett. The theme is post-war existentialism, where you are waiting in anticipation for something that never (or perhaps can never) arrive...

# Reversing
The hard part of this CTF is right at the start - you will need to open the game and dump the AES encryption key from memory. From there, you can open up the game in something like GDRE by supplying the correct key.

Opening up the file in GDRE shows that the player seems to need to activate the flags "lucky" and "godot".

Lucky looks like it's easy - just platform until you meet Pozzo, and talk to him.

Godot, however, looks like it's initialised... oddly. Long story short, a bit of digging will show you that Godot will spawn at the Shop (with Estragon) when you manage to reach -1 days of time.

To spawn Godot, you can open the game, set your time to 1 day (plus a minute or so) prior and wait for the time to pass. Alternatively, you could have extracted the entire game's files and opened it in Godot yourself. This way, you can just edit "lucky" and "godot" to true, and run the game in debug mode :)
