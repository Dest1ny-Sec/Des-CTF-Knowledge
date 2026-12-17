---
title: "Retro Recovery"
contest: "Unknown CTF"
year: "2025"
difficulty: "medium"
vuln_type: "pwn_rop"
tags:
  - "Forensics"
  - "Steganography"
attack_chain: "strings floppy.img → echo \"<base64_string>\" | base64 -d → [Introduction](#introduction)"
key_payload: "|"
one_liner: "Retro Recovery"
lesson: "](#lessons%20learned)
7. [References](#References)"
quality: "medium"
full_path: "Unknown CTF-Retro Recovery.full.md"
meta_path: "Unknown CTF-Retro Recovery.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Retro Recovery"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 2
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/JoeLipinski/CTF-Writeups/blob/main/markdown/SANS Holiday Hack Challenge '25/Retro Recovery.md"
wp_author: "JoeLipinski"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（JoeLipinski-CTF）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: JoeLipinski-CTF"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Retro Recovery

> **Platform Name**: SANs Holiday Hack Challenge '25
> **Category**: #Forensics, #Steganography
> **Author**: Joe Lipinski
---
## Table of Contents
1. [Introduction](#introduction)
2. [Setup](#Setup)
3. [Enumeration](#enumeration)
4. [Exploitation](#exploitation)
5. [Post-Exploitation/Flag](#Post-Exploitation/Flag)
6. [Lessons Learned](#lessons%20learned)
7. [References](#References)

---
## Introduction

**Objective:**
Analyze a floppy disk image from a retro system to recover a hidden message encoded in Base64.

**Description:**
Mark Divito provides a `floppy.img` file connected to an old QuickBASIC environment. The challenge involves careful handling of the image file — mounting it on macOS corrupted the data — and ultimately recovering a Base64-encoded string hidden within the image using `strings`.

---
## Setup

- **Operating System:** Kali / macOS
- **Tools Used:** #strings, #base64, #pcjs

---
## Enumeration

### Initial Examination
After downloading `floppy.img`, an initial attempt to mount it on macOS revealed several `.exe` files and QuickBASIC-related files — nothing immediately useful.

A second approach used the browser-based PC emulator at `https://www.pcjs.org/software/pcx86/sys/windows/3.10/` to run the image in a proper DOS/Windows 3.1 environment.

### Running `strings`
```bash
strings floppy.img
```

**Important note:** Mounting the image on macOS modified the file, removing some strings. The image must be analyzed on Linux or inspected directly with `strings` without mounting to preserve data integrity.

**Interesting Discoveries:**
- A Base64-encoded string near the title card area of the image

---
## Exploitation

### Decoding the Base64 String
The Base64 string found in the image was decoded:

```bash
echo "<base64_string>" | base64 -d
```

---
## Post-Exploitation/Flag

### Capturing the Flag
Decoding the Base64 string reveals the hidden message:

> [!success] Flag
> `merry christmas to all and to all a good night`

---
## Lessons Learned

- **macOS filesystem mounting can alter disk images**: macOS may write hidden files (`.DS_Store`, spotlight indexes, etc.) or modify existing data when mounting foreign filesystem images. Always analyze disk images on Linux or use read-only mount flags (`-o ro`) to preserve forensic integrity.
- **`strings` is a first-pass forensic tool**: Running `strings` on a binary or disk image quickly surfaces human-readable data that might otherwise require deeper analysis.
- **Base64 near title cards**: Retro challenges often embed secrets in the data regions of disk images. Looking near known fixed-location data (title screens, headers) is a good heuristic.
- **Browser-based emulators for retro forensics**: `pcjs.org` provides a convenient way to run old DOS and Windows environments without setting up a full VM.

---
## References
- [PCjs Machines – pcjs.org](https://www.pcjs.org/)
- [Linux `strings` man page](https://linux.die.net/man/1/strings)
- [Base64 encoding – Wikipedia](https://en.wikipedia.org/wiki/Base64)
- [MITRE ATT&CK T1027 – Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027/)

---
**Disclaimer**
This write-up is for educational purposes only. Always obtain proper authorization before testing or exploiting any system.
