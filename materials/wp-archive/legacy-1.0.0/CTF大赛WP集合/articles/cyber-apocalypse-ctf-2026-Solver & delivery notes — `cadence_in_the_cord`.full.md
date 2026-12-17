---
title: "Solver & delivery notes — `cadence_in_the_cord`"
contest: "cyber-apocalypse-ctf-2026"
year: "2026"
difficulty: "medium"
vuln_type: "web_rce"
attack_chain: "|"
key_payload: "python3 htb/solve.py [challenge/capture.sr]` (defaults to `challenge/capture.sr`)."
one_liner: "Solver & delivery notes — `cadence_in_the_cord`"
lesson: "|"
quality: "medium"
full_path: "cyber-apocalypse-ctf-2026-Solver & delivery notes — `cadence_in_the_cord`.full.md"
meta_path: "cyber-apocalypse-ctf-2026-Solver & delivery notes — `cadence_in_the_cord`.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Solver & delivery notes — `cadence_in_the_cord`"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hackthebox/cyber-apocalypse-ctf-2026/blob/main/hardware/Cadence in the Cord/htb/NOTES.md"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（cyber-apocalypse-ctf-2026）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: cyber-apocalypse-ctf-2026"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Solver & delivery notes — `cadence_in_the_cord`

# Solver & delivery notes — `cadence_in_the_cord`

## Automated solver

- **`htb/solve.py`** recovers the hidden stream from `challenge/capture.sr` alone: reads the sigrok
  `.sr` (self-contained, no `libsigrokdecode`), decodes the UART (9600 8N1), measures the inter-byte
  gaps, derives the short/long threshold from the data (no hardcoded milliseconds), and prints the
  preamble followed by the `HTB{...}` flag. It contains no flag literal and never reads `flag.txt`.
- Run: `python3 htb/solve.py [challenge/capture.sr]` (defaults to `challenge/capture.sr`).
  `htb/solve_csv.py` is an alternate front-end that reads a PulseView CSV export.

## Firmware source + exact build command

- Source + build: **`src/BUILD.md`** — target Raspberry Pi Pico / RP2040, `arduino-cli` build/flash.
  The firmware bakes the 593-byte cover text and the per-gap timing table; it is never shipped (only the
  capture is), so a flag literal in firmware source is expected and fine.

## Automation (manual vs scripted)

- Recognising the timing side-channel is by eye — the visible cover text spells out the scheme (a hidden
  layer exists, it is in the gaps, long = 1 / short = 0, eight per character). Pulling all ~592 gaps is
  scripted; `htb/solve.py` does it fully automatically.

## Patch impact

- Static flag: baked into the capture at authoring time (encoded in the inter-byte gap durations). No
  live rotation — re-flagging means re-authoring (re-benching) the capture.

## Handout

- `release/hardware_cadence_in_the_cord.zip` (password `hackthebox`) = `capture.sr` only.
