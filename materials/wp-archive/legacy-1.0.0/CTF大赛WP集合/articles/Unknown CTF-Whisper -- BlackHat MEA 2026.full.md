---
title: "Whisper -- BlackHat MEA 2026"
contest: "Unknown CTF"
year: "2026"
difficulty: "medium"
vuln_type: "crypto_aes"
attack_chain: "sudo apt install -y python3 p7zip-full sqlite3 ripgrep → find . -ipath \"*/.ollama/models/manifests/*\" -type f -exec cat {} \\; | python3 -m json.tool | grep -i model"
key_payload: "|"
one_liner: "Whisper -- BlackHat MEA 2026"
lesson: "|"
quality: "medium"
full_path: "Unknown CTF-Whisper -- BlackHat MEA 2026.full.md"
meta_path: "Unknown CTF-Whisper -- BlackHat MEA 2026.meta.md"
images_removed: true
images_removed_count: 3
schema_version: "v3.1.0-GitHub-Import"
summary: "Whisper -- BlackHat MEA 2026"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 5
images_count: 3
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/secopssite/BHMEA26/blob/main/forensics/whisper.md"
wp_author: "secopssite/ShadyHackers"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（BHMEA26）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: BHMEA26"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Whisper -- BlackHat MEA 2026

<div align="center">

# Whisper -- BlackHat MEA 2026

![Difficulty](https://img.shields.io/badge/Difficulty-Easy-brightgreen?style=for-the-badge)
![Category](https://img.shields.io/badge/Category-Forensics-blue?style=for-the-badge)
![Status](https://img.shields.io/badge/Status-Solved-brightgreen?style=for-the-badge)

</div>

> Educational, authorized CTF environment (BlackHat MEA Qualification CTF 2026).

## Challenge Information

| Field | Value |
|-------|-------|
| Name | Whisper |
| Category | Forensics (DFIR) |
| Difficulty | Easy |
| Solves | ~895 |
| Solved by | teammate `R7Ahmed` |
| Flag | `BHFlagY{l0c4l_0ll4m4_llm_f4r3n51c5_2026}` |

## Overview

A Linux dev workstation tried to upload an encrypted file to a file-sharing service; the
dev claims they were "testing an AI tool." The AI tool is **Ollama** (local LLM runner).
Trace its install/usage on the triage image and recover the staged exfil data.

## Enumeration

```bash
sudo apt install -y python3 p7zip-full sqlite3 ripgrep
7z x triage.zip -o triage/ && cd triage/
find . -iname "ollama" -o -ipath "*ollama*" | head
ls -la ./home/*/.ollama/ 2>/dev/null          # models in manifests/ + blobs/
```

## Solution

### 1. Confirm the tool = Ollama, and what model ran

```bash
find . -ipath "*/.ollama/models/manifests/*" -type f -exec cat {} \; | python3 -m json.tool | grep -i model
cat ./home/*/.bash_history ./home/*/.zsh_history 2>/dev/null | grep -iE "ollama|curl|upload|encrypt"
find . -ipath "*ollama*log*" -o -iname "server.log" | xargs -r cat | tail -50
```

### 2. Recover the exfiltrated data

The encrypted file the proxy alert caught is staged on disk; the key/method is
recoverable from the workstation artifacts (history, config, the wrapper script the dev
used).

```bash
rg -n -i "encrypt|upload|share|\.enc|openssl|gpg" ./home/ ./tmp/ ./var/
openssl enc -d -aes-256-cbc -in staged.enc -out plain.bin -k <recovered_pass>   # example shape
grep -ao "BHFlagY{[^}]*}" plain.bin
```

## Flag

```
BHFlagY{l0c4l_0ll4m4_llm_f4r3n51c5_2026}
```

## Official detail (from the author writeup)

```text
History          : .ollama/history  (reveals the phrase the script consumed)
Deleted script   : cache_mgr.py     (defines the password derivation)
Derivation       : BLAKE2b
Container        : WinZip AES session.zip
Recovered record : internal_api_keys.csv -> master_vault (Base64 -> flag)
```

The Ollama model **history** reveals the phrase; the **deleted `cache_mgr.py`** (carve it
back) defines a **BLAKE2b** derivation of that phrase into a password; that password opens
the **WinZip-AES `session.zip`**, inside which `internal_api_keys.csv` holds a Base64
`master_vault` value that decodes to the flag.

## Notes / gotchas

- Linux triage + "AI tool" ⇒ `~/.ollama` (models + **history**). Recover the deleted
  `cache_mgr.py`, reproduce its **BLAKE2b** password derivation, open the **WinZip-AES**
  zip (needs `7z`/`pyzipper`), then decode the Base64 in the internal CSV.

## References

- Official author writeup + solver:
  [stack1245/BlackHat-MEA-Qualification-CTF-2026](https://github.com/stack1245/BlackHat-MEA-Qualification-CTF-2026)
  → `forensics/Whisper/` (`solve.py`, `writeup/en.md`, `analysis/original-write-up.md`).

## Tooling

7-Zip / `pyzipper` (WinZip AES), ripgrep, file-carving for the deleted script, Python
(BLAKE2b); Ollama artifacts (`~/.ollama/history`).
