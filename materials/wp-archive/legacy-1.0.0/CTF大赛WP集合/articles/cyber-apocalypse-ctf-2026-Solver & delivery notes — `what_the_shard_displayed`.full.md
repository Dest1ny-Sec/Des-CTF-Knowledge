---
title: "Solver & delivery notes — `what_the_shard_displayed`"
contest: "cyber-apocalypse-ctf-2026"
year: "2026"
difficulty: "medium"
vuln_type: "web_rce"
attack_chain: "|"
key_payload: "python3 htb/solve.py [challenge/capture.sr] [--outdir DIR] [--scale N]`."
one_liner: "Solver & delivery notes — `what_the_shard_displayed`"
lesson: "|"
quality: "medium"
full_path: "cyber-apocalypse-ctf-2026-Solver & delivery notes — `what_the_shard_displayed`.full.md"
meta_path: "cyber-apocalypse-ctf-2026-Solver & delivery notes — `what_the_shard_displayed`.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Solver & delivery notes — `what_the_shard_displayed`"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hackthebox/cyber-apocalypse-ctf-2026/blob/main/hardware/What the Shard Displayed/htb/NOTES.md"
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

# Solver & delivery notes — `what_the_shard_displayed`

# Solver & delivery notes — `what_the_shard_displayed`

## Automated solver — reconstruction-only (admin-confirmed)

- **`htb/solve.py`** reconstructs the OLED framebuffer(s) from `challenge/capture.sr` and writes one PNG
  per frame; the flag is read off the rendered flag frame. By design it does **no OCR and no
  string recovery** (admin-confirmed). It contains no flag literal and never reads `flag.txt`.
- Run: `python3 htb/solve.py [challenge/capture.sr] [--outdir DIR] [--scale N]`.

## Firmware source + exact build command

- Source + build: **`src/BUILD.md`** — target Raspberry Pi Pico / RP2040, `arduino-cli` build/flash.
  Hand-rolled SSD1306 driver (no Adafruit splash), horizontal addressing, chunked `0x40` data writes.
  `src/gen_frames.py` regenerates the frame headers with the flag passed as a command-line argument (no
  flag literal in source). Firmware is never shipped (only the capture is).

## Automation (manual vs scripted)

- The solver renders the frames fully automatically; reading the flag off the rendered frame is by eye —
  the admin-confirmed reconstruction-only shape (the two decoy frames double as a page/bit-order
  correctness check).

## Patch impact

- Static flag: baked into the capture at authoring time (rendered into the OLED pixel data). No live
  rotation — re-flagging means re-authoring (re-benching) the capture.

## Handout

- `release/hardware_what_the_shard_displayed.zip` (password `hackthebox`) = `capture.sr` only.
