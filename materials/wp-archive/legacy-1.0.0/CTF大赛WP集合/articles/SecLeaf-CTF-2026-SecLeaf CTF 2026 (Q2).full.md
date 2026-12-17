---
title: "SecLeaf CTF 2026 (Q2)"
contest: "SecLeaf-CTF-2026"
year: "2026"
difficulty: "medium"
vuln_type: "crypto_hash"
attack_chain: "|"
key_payload: "|"
one_liner: "SecLeaf CTF 2026 (Q2)"
lesson: "|"
quality: "medium"
full_path: "SecLeaf-CTF-2026-SecLeaf CTF 2026 (Q2).full.md"
meta_path: "SecLeaf-CTF-2026-SecLeaf CTF 2026 (Q2).meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "SecLeaf CTF 2026 (Q2)"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/N4P1x/Writeups/blob/main/SecLeaf-CTF-2026/README.md"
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

# SecLeaf CTF 2026 (Q2)

# SecLeaf CTF 2026 (Q2)

**Author:** N4P1 | **Format:** `SecLeaf{...}`

## Challenges

### Forensics

| Challenge | Vulnerability | Flag |
|-----------|--------------|------|
| [Important.jpg](forensics/Important%20Writeup.md) | Extension spoofing (ZIP disguised as JPEG) | `extensions_can_lie` |
| [Forgotten_snapshot](forensics/Forgotten_snapshot%20Writeup.md) | Flag in JPEG Comment metadata | `metadata_never_lies` |
| [MemGhost](forensics/MemGhost%20Writeup.md) | Flag = MD5 of memory dump file | `019fcb4b2f8de31aa74c62c1f5566f48` |
| [needle_in_context](forensics/needle_in_context%20Writeup.md) | Hex fragments across log files | `context_is_the_real_enemy` |
| [The Invoice Incident](forensics/The%20Invoice%20Incident%20Writeup.md) | Phishing macro analysis (IR) | `Invoice_April_2026.docm` (malicious artifact) |

### Git Forensics

| Challenge | Vulnerability | Flag |
|-----------|--------------|------|
| [Force-push-wont-save-you](git-forensics/Force-push-wont-save-you%20Writeup.md) | Flag in `.git/info/exclude` | `history_was_the_trap` |

### Web

| Challenge | Vulnerability | Flag |
|-----------|--------------|------|
| [Hidden_panel](web/Hidden_panel%20Writeup.md) | Secret in `robots.txt` | `r0b0ts_sh0uldnt_t4lk` |

### Pwn

| Challenge | Vulnerability | Flag |
|-----------|--------------|------|
| [ret2win](pwn/ret2win%20Writeup.md) | Classic stack buffer overflow | `sm4sh_th3_st4ck` |

### Reverse Engineering

| Challenge | Vulnerability | Flag |
|-----------|--------------|------|
| [VaultCore](reverse-engineering/VaultCore%20Writeup.md) | Fake-packed ELF with plaintext flag in `strings` | `str1ngs_1s_4ll_y0u_n33d` |

### Crypto

| Challenge | Vulnerability | Flag |
|-----------|--------------|------|
| [military_grade_encryption](crypto/military_grade_encryption%20Writeup.md) | Base64 mistaken for encryption | `b45364_1s_n0t_3ncrypt10n` |

## Quick Stats

- **Total challenges:** 10
- **Categories:** Forensics (5), Git Forensics (1), Web (1), Pwn (1), RE (1), Crypto (1)
- **Funniest flag:** `strings is all you need`
