---
title: "Huddle -- BlackHat MEA 2026"
contest: "Unknown CTF"
year: "2026"
difficulty: "medium"
vuln_type: "crypto_hash"
attack_chain: "text → sudo apt install -y python3 python3-pip && pip3 install requests hashpumpy"
key_payload: "curl -s http://HOST/api/me | python3 -m json.tool         # find the MAC-protected token / python3 decode_palette.py rendered.out       # custom palette -> flag bytes"
one_liner: "Huddle -- BlackHat MEA 2026"
lesson: "|"
quality: "medium"
full_path: "Unknown CTF-Huddle -- BlackHat MEA 2026.full.md"
meta_path: "Unknown CTF-Huddle -- BlackHat MEA 2026.meta.md"
images_removed: true
images_removed_count: 3
schema_version: "v3.1.0-GitHub-Import"
summary: "Huddle -- BlackHat MEA 2026"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 4
images_count: 3
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/secopssite/BHMEA26/blob/main/web/huddle.md"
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

# Huddle -- BlackHat MEA 2026

<div align="center">

# Huddle -- BlackHat MEA 2026

![Difficulty](https://img.shields.io/badge/Difficulty-Medium-orange?style=for-the-badge)
![Category](https://img.shields.io/badge/Category-Web-blue?style=for-the-badge)
![Status](https://img.shields.io/badge/Status-Solved-brightgreen?style=for-the-badge)

</div>

> Educational, authorized CTF environment (BlackHat MEA Qualification CTF 2026).

## Challenge Information

| Field | Value |
|-------|-------|
| Name | Huddle |
| Category | Web (hash length-extension / media file-read) |
| Difficulty | Medium |
| Solves | ~151 |
| Prompt | *"...Work your way into the owner's seat, then turn the workspace's own tooling into a window onto the server."* |
| Flag | per-instance — example: `BHFlagY{31919d590eb234e12dbb832889a70055}` |

## Overview

Two stages: (1) become **owner** (with video enabled) by **SHA-256 length-extension** on
the workspace MAC `SHA-256(secret ‖ message)` (12-byte secret), then (2) abuse the video
tooling — a **QuickTime `dref` external data reference** that reads a server file
(`/flag.txt`) as frame data, decoded back to bytes via a custom palette.

> Correction vs. our original guess (mass-assignment / SSRF): the real path is a MAC
> **length-extension** for the privilege bump and a **QuickTime dref** external-reference
> file read for the flag.

## Analysis

```text
MAC              : SHA-256(secret || message),  secret length = 12 bytes
Privilege bump   : length-extension -> forge "owner + video enabled" cookie/token
Media container  : QuickTime (MP4/MOV) with a `dref` external data reference
Read target      : /flag.txt (referenced as external frame data)
Decode           : custom palette maps rendered pixels back to flag bytes
```

## Enumeration

```bash
sudo apt install -y python3 python3-pip && pip3 install requests hashpumpy
curl -s http://HOST/api/me | python3 -m json.tool         # find the MAC-protected token
```

## Solution

### 1. Length-extend the MAC → owner + video

The role/features token is `SHA-256(secret ‖ message)` with the length exposed and a
12-byte secret. Append `owner + video-enabled` fields and re-sign without the secret:

```python
import hashpumpy
new_mac, new_msg = hashpumpy.hashpump(orig_mac, orig_msg,
                                      "&role=owner&video=1", 12)   # 12-byte secret
# send new_msg + new_mac back as the token
```

### 2. QuickTime `dref` external file read → /flag.txt

Craft a QuickTime file whose sample table uses a **`dref` external data reference**
pointing at `/flag.txt`, so the server reads that file as frame data when it processes
your "video message". Retrieve the produced media and map its pixels back with the
custom palette:

```bash
# upload the crafted .mov as a video message, fetch the rendered output, then:
python3 decode_palette.py rendered.out       # custom palette -> flag bytes
```

## Flag

Per-instance. Example from a solved run: `BHFlagY{31919d590eb234e12dbb832889a70055}`
(re-solve for your own instance).

## Notes / gotchas

- A MAC of the form `SHA-256(secret ‖ data)` with a known secret length is **length-
  extendable** → forge privileged tokens without the secret.
- QuickTime **`dref`** external data references are a classic server-side file-read
  primitive when the app renders user-supplied media.

## References

- Official author writeup + solver:
  [stack1245/BlackHat-MEA-Qualification-CTF-2026](https://github.com/stack1245/BlackHat-MEA-Qualification-CTF-2026)
  → `web/Huddle/` (`solve.py`, `writeup/en.md`, `analysis/original-write-up.md`).

## Tooling

hashpumpy (SHA-256 length extension), a QuickTime/MOV crafter, Python for palette decode.
