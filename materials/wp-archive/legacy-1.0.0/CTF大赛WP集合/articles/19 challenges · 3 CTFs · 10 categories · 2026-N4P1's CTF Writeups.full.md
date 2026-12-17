---
title: "N4P1's CTF Writeups"
contest: "19 challenges · 3 CTFs · 10 categories · 2026"
year: "2026"
difficulty: "medium"
vuln_type: "crypto_hash"
attack_chain: "Author:  N4P1 → Total writeups : 19"
key_payload: "python3 scripts/generate-index.py` to regenerate this index from the writeups. / CTF{...1ucK?...}"
one_liner: "N4P1's CTF Writeups"
lesson: "|"
quality: "medium"
full_path: "19 challenges · 3 CTFs · 10 categories · 2026-N4P1's CTF Writeups.full.md"
meta_path: "19 challenges · 3 CTFs · 10 categories · 2026-N4P1's CTF Writeups.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "N4P1's CTF Writeups"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 2
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/N4P1x/Writeups/blob/main/README.md"
wp_author: "N4P1x"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（N4P1x-Writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: N4P1x-Writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# N4P1's CTF Writeups

# N4P1's CTF Writeups

**19 challenges · 3 CTFs · 10 categories · 2026**

```
Author:  N4P1
Year:    2026
Format:  Markdown
```

---

## Competitions

| Competition | Format | Challenges | Categories | Top Vuln |
|------------|--------|-----------|------------|----------|
| [GPN CTF 2026](GPN-CTF-2026/) | `GPNCTF{...}` | 6 | 3 | Commitment malleability, Biased nonce (ECDSA), TOCTOU |
| [HTB ICMTC 26](HTB-ICMTC26/) | `HTB{...}` | 3 | 3 | SQLi via pg-promise bug, AS-REP Roasting, Stack BOF |
| [SecLeaf CTF 2026 Q2](SecLeaf-CTF-2026/) | `SecLeaf{...}` | 10 | 7 | Extension spoofing, Git forensics, Memory analysis |

**Total:** 19 challenges across 10 categories

---

## Master Challenge Table

### Crypto

| Challenge | Competition | Vulnerability | Flag |
|-----------|------------|--------------|------|
| [COMpetition](GPN-CTF-2026/crypto/COMpetition.md) | GPN CTF 2026 | Commitment malleability | `GPNCTF{...1ucK?...}` |
| [easy-dsa](GPN-CTF-2026/crypto/easy-dsa.md) | GPN CTF 2026 | Biased nonce (HNP in ECDSA) | `GPNCTF{...prOfESSI0N4l?}` |
| [military_grade_encryption](SecLeaf-CTF-2026/crypto/military_grade_encryption%20Writeup.md) | SecLeaf Q2 2026 | Base64 != encryption | `SecLeaf{b45364_1s_n0t_3ncrypt10n}` |

### Forensics

| Challenge | Competition | Vulnerability | Flag |
|-----------|------------|--------------|------|
| [Important.jpg](SecLeaf-CTF-2026/forensics/Important%20Writeup.md) | SecLeaf Q2 2026 | Extension spoofing | `SecLeaf{extensions_can_lie}` |
| [Forgotten_snapshot](SecLeaf-CTF-2026/forensics/Forgotten_snapshot%20Writeup.md) | SecLeaf Q2 2026 | JPEG metadata | `SecLeaf{metadata_never_lies}` |
| [MemGhost](SecLeaf-CTF-2026/forensics/MemGhost%20Writeup.md) | SecLeaf Q2 2026 | MD5 of memory dump | `SecLeaf{019fcb4b2f8de31aa74c62c1f5566f48}` |
| [needle_in_context](SecLeaf-CTF-2026/forensics/needle_in_context%20Writeup.md) | SecLeaf Q2 2026 | Hex log reconstruction | `SecLeaf{context_is_the_real_enemy}` |
| [The Invoice Incident](SecLeaf-CTF-2026/forensics/The%20Invoice%20Incident%20Writeup.md) | SecLeaf Q2 2026 | Phishing/IR analysis | `Invoice_April_2026.docm` |
| [Roasted](HTB-ICMTC26/forensics/Roasted.md) | HTB ICMTC 26 | AS-REP roasting | `HTB{...r04st1ng!!...}` |

### Git Forensics

| Challenge | Competition | Vulnerability | Flag |
|-----------|------------|--------------|------|
| [Force-push-wont-save-you](SecLeaf-CTF-2026/git-forensics/Force-push-wont-save-you%20Writeup.md) | SecLeaf Q2 2026 | `.git/info/exclude` hiding | `SecLeaf{history_was_the_trap}` |

### Misc

| Challenge | Competition | Vulnerability | Flag |
|-----------|------------|--------------|------|
| [Paradise Nut](GPN-CTF-2026/misc/Paradise%20Nut.md) | GPN CTF 2026 | C-to-bash transpiler escape | `GPNCTF{...cOnvEn1Ent...}` |
| [SuperCat](GPN-CTF-2026/misc/SuperCat.md) | GPN CTF 2026 | TOCTOU race condition | `GPNCTF{...CHAnGe_my_m1nD}` |

### Pwn

| Challenge | Competition | Vulnerability | Flag |
|-----------|------------|--------------|------|
| [Shell Shop](HTB-ICMTC26/pwn/Shell%20Shop.md) | HTB ICMTC 26 | Stack BOF (no canary, exec stack) | `HTB{...buy_4nyth1ng...}` |
| [ret2win](SecLeaf-CTF-2026/pwn/ret2win%20Writeup.md) | SecLeaf Q2 2026 | Classic ret2win | `SecLeaf{sm4sh_th3_st4ck}` |

### Reverse Engineering

| Challenge | Competition | Vulnerability | Flag |
|-----------|------------|--------------|------|
| [Königsberg](GPN-CTF-2026/reverse-engineering/K%C3%B6nigsberg.md) | GPN CTF 2026 | State-machine graph -> Hamiltonian path | `GPNCTF{...Owls_in_KöN1gs8er6...}` |
| [Spectre Side](GPN-CTF-2026/reverse-engineering/Spectre%20Side.md) | GPN CTF 2026 | Spectre v1 + hash inversion | `GPNCTF{...SpECu1471v31y...}` |
| [VaultCore](SecLeaf-CTF-2026/reverse-engineering/VaultCore%20Writeup.md) | SecLeaf Q2 2026 | Fake-packed ELF, `strings` leak | `SecLeaf{str1ngs_1s_4ll_y0u_n33d}` |

### Web

| Challenge | Competition | Vulnerability | Flag |
|-----------|------------|--------------|------|
| [Dash Rush](HTB-ICMTC26/web/Dash%20Rush.md) | HTB ICMTC 26 | CVE-2025-29744 SQLi | `HTB{...d0ubl3_th3_pr0f1t...}` |
| [Hidden_panel](SecLeaf-CTF-2026/web/Hidden_panel%20Writeup.md) | SecLeaf Q2 2026 | `robots.txt` secret | `SecLeaf{r0b0ts_sh0uldnt_t4lk}` |

---

## Stats

```
Total writeups : 19
Total CTFs     : 3
Categories     : 10 (Crypto, Forensics, Git Forensics, Misc, Pwn, RE, Web)

By competition:
  GPN CTF 2026      : 6
  HTB ICMTC 26      : 3
  SecLeaf Q2 2026   : 10

By category:
  Crypto             : 3
  Forensics          : 6
  Git Forensics      : 1
  Misc               : 2
  Pwn                : 2
  Reverse Engineering: 3
  Web                : 2

By difficulty (approx.):
  Easy   : 10  (extension spoofing, Base64, robots.txt, ret2win, strings,...)
  Medium : 6   (TOCTOU, AS-REP, SQLi, log reconstruction,...)
  Hard   : 3   (HNP, Spectre v1, Hamiltonian path in 250-node graph)
```

---

## Automated Index

Run `python3 scripts/generate-index.py` to regenerate this index from the writeups.

---

*All writeups by [@N4P1](https://github.com/n4p1x). 2026.*
