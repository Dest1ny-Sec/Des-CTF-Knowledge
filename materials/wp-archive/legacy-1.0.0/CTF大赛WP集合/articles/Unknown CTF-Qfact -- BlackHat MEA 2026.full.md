---
title: "Qfact -- BlackHat MEA 2026"
contest: "Unknown CTF"
year: "2026"
difficulty: "medium"
vuln_type: "crypto_aes"
attack_chain: "sudo apt install -y python3 python3-pip p7zip-full → python3 defender-dump/quarantine.py \\"
key_payload: "python3 defender-dump/quarantine.py \\ / python3 decrypt_files.py --key <recovered_key> encrypted_docs/ -o plain/"
one_liner: "Qfact -- BlackHat MEA 2026"
lesson: "|"
quality: "medium"
full_path: "Unknown CTF-Qfact -- BlackHat MEA 2026.full.md"
meta_path: "Unknown CTF-Qfact -- BlackHat MEA 2026.meta.md"
images_removed: true
images_removed_count: 3
schema_version: "v3.1.0-GitHub-Import"
summary: "Qfact -- BlackHat MEA 2026"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 6
images_count: 3
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/secopssite/BHMEA26/blob/main/forensics/qfact.md"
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

# Qfact -- BlackHat MEA 2026

<div align="center">

# Qfact -- BlackHat MEA 2026

![Difficulty](https://img.shields.io/badge/Difficulty-Easy-brightgreen?style=for-the-badge)
![Category](https://img.shields.io/badge/Category-Forensics-blue?style=for-the-badge)
![Status](https://img.shields.io/badge/Status-Solved-brightgreen?style=for-the-badge)

</div>

> Educational, authorized CTF environment (BlackHat MEA Qualification CTF 2026).

## Challenge Information

| Field | Value |
|-------|-------|
| Name | Qfact |
| Category | Forensics (DFIR) |
| Difficulty | Easy |
| Solves | ~963 |
| Solved by | teammate `al_marouf` |
| Flag | `BHFlagY{d3f3nd3r_qu4r4nt1n3_r3c0v3ry_2026}` |

## Overview

A finance workstation was hit by ransomware; Windows Defender **quarantined** the
malicious file (it's not on disk in the clear). The "Q" = **Q**uarantine — carve the
sample out of Defender's quarantine store, reverse its encryption, decrypt the victim's
files.

## Enumeration

```bash
sudo apt install -y python3 python3-pip p7zip-full
git clone https://github.com/knez/defender-dump.git
7z x triage.zip -o triage/ && cd triage/
find . -ipath "*Windows Defender/Quarantine*" -ls   # Entries/ + ResourceData/
```

## Solution

### 1. Decrypt the Defender quarantine (static RC4 key)

Defender stores quarantined content **RC4-encrypted with a hardcoded key**
(`1E 87 78 1B 8D BA A8 44 CE 69 70 2C 0C 78 B7 86 A3 F6 23 B7 …`).

```bash
python3 defender-dump/quarantine.py \
    -q "./ProgramData/Microsoft/Windows Defender/Quarantine" -o recovered/
ls -l recovered/    # original malware + metadata (original path, detection name)
```

### 2. Reverse the sample's file encryption

```bash
file recovered/*
strings -n 6 recovered/* | grep -iE "aes|rc4|xor|key|\.enc|salt|encrypt"
# load in Ghidra/IDA -> read the key derivation + cipher (fully self-contained)
```

### 3. Decrypt the victim's files

```bash
python3 decrypt_files.py --key <recovered_key> encrypted_docs/ -o plain/
grep -rao "BHFlagY{[^}]*}" plain/     # flag is in a decrypted document
```

## Flag

```
BHFlagY{d3f3nd3r_qu4r4nt1n3_r3c0v3ry_2026}
```

## Official detail (from the author writeup)

```text
Quarantine layer : fixed Microsoft Defender RC4 key
Recovered payload: HTA
File cipher      : AES-256-CBC
AES key          : from the HTA's character-code sequence
IV               : MD5(computer_name + username)
Affected files   : 9 (decrypt -> a Base64 value -> flag)
```

So the recovered malware is an **HTA**; its char-code sequence gives the AES-256 key, host
info (`computer_name + username`, from the triage artifacts) gives the **IV = MD5(...)**,
and decrypting the 9 affected files exposes a Base64 value that decodes to the flag.

## Notes / gotchas

- Ransomware DFIR + "Defender flagged/quarantined it" ⇒ the sample lives in the Defender
  quarantine store (static RC4 key). The payload is an HTA; file cipher AES-256-CBC with
  `IV = MD5(computer_name+username)` — pull the host name/user from the triage image.

## References

- Official author writeup + solver:
  [stack1245/BlackHat-MEA-Qualification-CTF-2026](https://github.com/stack1245/BlackHat-MEA-Qualification-CTF-2026)
  → `forensics/Qfact/` (`solve.py`, `writeup/en.md`, `analysis/original-write-up.md`).

## Tooling

7-Zip, a Defender quarantine parser (knez/defender-dump), Ghidra/IDA, Python (RC4, AES-CBC, MD5).
