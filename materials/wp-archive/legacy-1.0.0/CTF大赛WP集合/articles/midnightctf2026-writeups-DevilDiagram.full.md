---
title: "DevilDiagram"
contest: "midnightctf2026-writeups"
year: "2026"
difficulty: "medium"
vuln_type: "misc"
tags:
  - "Misc"
  - "Difficulty"
  - "Medium"
  - "Flag"
  - "MCTF"
  - "SUPERMIDNIGHTFLAG"
attack_chain: "**Bandpass filter** each channel to isolate the fundamental frequency from harmonics → **Demodulate** using the Hilbert transform to extract the instantaneous frequency → **Plot** the left channel's frequency as X and right channel's frequency as Y"
key_payload: "CTF{SUPERMIDNIGHTFLAG}"
one_liner: "DevilDiagram"
lesson: "- **XY plotters encode position as audio frequency** — this is a real physical phenomenon, not just a CTF trick
- **Hilbert transform** is the standard tool for extracting instantaneous frequency from a signal
- **Spectrograms are your best friend** for understanding audio challenges"
quality: "medium"
full_path: "midnightctf2026-writeups-DevilDiagram.full.md"
meta_path: "midnightctf2026-writeups-DevilDiagram.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "DevilDiagram"
category: "misc"
subcategory: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hax1ng/midnightctf2026-writeups/blob/main/misc/devil-diagram/README.md"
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

# DevilDiagram

# DevilDiagram

**Category:** Misc | **Difficulty:** Medium | **Flag:** `MCTF{SUPERMIDNIGHTFLAG}`

## TL;DR
A stereo WAV file records the sound of an XY plotter. Each channel's audio frequency encodes a plotter axis position. Demodulating the instantaneous frequency from both channels and plotting X vs Y reveals the flag drawn in a creepy dripping font.

## What We're Given
A single file `evidence_4b.wav` — a stereo 16-bit PCM WAV at 44100 Hz, ~47 seconds long. The flavor text describes an old medical XY-plotter in an abandoned asylum that was "moving on its own" and "screeching in the dark."

## Initial Recon
- `file` identifies it as a standard WAVE audio file, stereo, 16-bit, 44100 Hz
- Direct XY plotting of raw samples (left=X, right=Y) just produces noise — the audio oscillates too fast for raw samples to be coordinates
- Spectrogram analysis reveals the key: each channel has a dominant tone that sweeps in frequency over time
  - Left channel: fundamental sweeps ~500-3500 Hz (encodes X position)
  - Right channel: fundamental sweeps ~3500-4000 Hz (encodes Y position)

## The Trick
This is an **audio-encoded XY plotter** signal. Real XY plotters use stepper motors driven by audio-frequency signals — the frequency of the tone controls the motor speed and thus the pen position. The challenge literally recorded the sound the plotter makes while drawing.

To recover the drawing:
1. **Bandpass filter** each channel to isolate the fundamental frequency from harmonics
2. **Demodulate** using the Hilbert transform to extract the instantaneous frequency
3. **Plot** the left channel's frequency as X and right channel's frequency as Y
4. Use amplitude thresholding to detect **pen-up** (silence) vs **pen-down** (tone present) segments

## Key Takeaways
- **XY plotters encode position as audio frequency** — this is a real physical phenomenon, not just a CTF trick
- **Hilbert transform** is the standard tool for extracting instantaneous frequency from a signal
- **Spectrograms are your best friend** for understanding audio challenges
