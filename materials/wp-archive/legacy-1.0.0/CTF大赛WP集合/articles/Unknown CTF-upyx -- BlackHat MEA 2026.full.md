---
title: "upyx -- BlackHat MEA 2026"
contest: "Unknown CTF"
year: "2026"
difficulty: "medium"
vuln_type: "crypto_hash"
attack_chain: "text → pip3 install pyinstxtractor frida-tools && sudo apt install -y upx-ucl"
key_payload: "python3 pyinstxtractor.py Challenge.exe / python solve.py        # instruments a temp copy of Challenge.exe and prints the flag"
one_liner: "upyx -- BlackHat MEA 2026"
lesson: "|"
quality: "medium"
full_path: "Unknown CTF-upyx -- BlackHat MEA 2026.full.md"
meta_path: "Unknown CTF-upyx -- BlackHat MEA 2026.meta.md"
images_removed: true
images_removed_count: 3
schema_version: "v3.1.0-GitHub-Import"
summary: "upyx -- BlackHat MEA 2026"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 5
images_count: 3
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/secopssite/BHMEA26/blob/main/reversing/upyx.md"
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

# upyx -- BlackHat MEA 2026

<div align="center">

# upyx -- BlackHat MEA 2026

![Difficulty](https://img.shields.io/badge/Difficulty-Hard-red?style=for-the-badge)
![Category](https://img.shields.io/badge/Category-Reversing-blue?style=for-the-badge)
![Status](https://img.shields.io/badge/Status-Solved-brightgreen?style=for-the-badge)

</div>

> Educational, authorized CTF environment (BlackHat MEA Qualification CTF 2026).

## Challenge Information

| Field | Value |
|-------|-------|
| Name | upyx |
| Category | Reversing (PyInstaller / Cython) |
| Difficulty | Hard |
| Solves | ~159 |
| Prompt | *"...follow my friend's advice, 'don't rename this file.'"* |
| Flag | `BHFlagY{cy7h0n_pyth0n_w1th_3nh4nced_upx__e8f278059549f9ded9}` (static) |

## Overview

A **UPX-packed PyInstaller (Python 3.13)** Windows app whose verifier lives in compiled
**Cython** modules and talks to itself over **named pipes**. The flag is 60 chars,
checked per 16-byte block against a 960-byte embedded constant. The clean solve is a
**Frida** instrumentation oracle: hook the Python C-API calls, recover the input
incrementally, and let the app's own verifier tell you when each group is correct.

## Key facts

```text
Packaging  : PyInstaller + Cython (enhanced.pyd = GUI, check.pyd = validator)
IPC        : Windows named pipes (\\.\pipe\supyxsvc)
Anti-tamper: filename suffix selects the seed  -> "don't rename this file"
             hashv = FNV1a_lowercased("exe") = 0x6716cd53
Recovered  : 60-character input; 960-byte embedded verifier constant
Oracle     : validator short-circuits per 16-byte block (per-position oracle)
```

## Enumeration

```bash
pip3 install pyinstxtractor frida-tools && sudo apt install -y upx-ucl
upx -d Challenge.exe -o Challenge_unpacked.exe 2>/dev/null
python3 pyinstxtractor.py Challenge.exe
#   enhanced.cp313-win_amd64.pyd (GUI)   check.cp313-win_amd64.pyd (validator)
```

Keep the file named `Challenge.exe` — the anti-tamper key is derived from the `.exe`
suffix.

## Solution

Rather than port the obfuscated arithmetic statically, build a **token oracle with
Frida** at the Python C-API boundary: feed a candidate, hook the calls that compare each
16-byte block, and use the per-block short-circuit to recover the 60 characters
incrementally, then verify the final group.

```python
# conceptually (Frida Python C-API hook):
CHARSET = "abcdefghijklmnopqrstuvwxyz0123456789_{}"
flag = ""
for pos in range(60):
    for c in CHARSET:
        submit(flag + c + filler)          # drive the real verifier
        if blocks_matched() > pos:          # hooked comparison advanced one block
            flag += c; break
# default successful output is just the flag
```

```bash
python solve.py        # instruments a temp copy of Challenge.exe and prints the flag
```

## Flag

```
BHFlagY{cy7h0n_pyth0n_w1th_3nh4nced_upx__e8f278059549f9ded9}
```

(This is a **static** flag — the word-based content is the same for everyone, unlike the
instance-backed challenges' md5 flags.)

## Notes / gotchas

- Building an oracle at a meaningful **runtime boundary** (Frida on the Python C API) is
  far more reliable than statically porting a self-modifying, VM-obfuscated verifier.
- Keep instrumentation separate from final verification to avoid false positives.
- "Don't rename this file" is literal: the seed/anti-tamper key comes from the extension.

## References

- Official author writeup + Frida solver:
  [stack1245/BlackHat-MEA-Qualification-CTF-2026](https://github.com/stack1245/BlackHat-MEA-Qualification-CTF-2026)
  → `reverse/upyx/` (`solve.py`, `writeup/en.md`, `analysis/original-write-up.md`).

## Tooling

pyinstxtractor, UPX, **Frida** (Python C-API hook), Windows Python 3.13.
