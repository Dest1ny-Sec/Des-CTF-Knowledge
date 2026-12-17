---
title: "GPN CTF 2026"
contest: "GPN-CTF-2026"
year: "2026"
difficulty: "medium"
vuln_type: "web_logic"
attack_chain: "|"
key_payload: "|"
one_liner: "GPN CTF 2026"
lesson: "|"
quality: "medium"
full_path: "GPN-CTF-2026-GPN CTF 2026.full.md"
meta_path: "GPN-CTF-2026-GPN CTF 2026.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "GPN CTF 2026"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/N4P1x/Writeups/blob/main/GPN-CTF-2026/README.md"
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

# GPN CTF 2026

# GPN CTF 2026

**Author:** N4P1 | **Format:** `GPNCTF{...}`

## Challenges

### Crypto

| Challenge | Vulnerability | Flag |
|-----------|--------------|------|
| [COMpetition](crypto/COMpetition.md) | Commitment malleability (no delimiters in hash) | `WA17, It's no7 jU5T 1ucK? NeV3R HA5 BE3n.` |
| [easy-dsa](crypto/easy-dsa.md) | Biased nonce in ECDSA (HNP) | `Maybe we sH0ULD HavE hirED a prOfESSI0N4l?` |

### Misc

| Challenge | Vulnerability | Flag |
|-----------|--------------|------|
| [Paradise Nut](misc/Paradise%20Nut.md) | C-to-bash transpiler sandbox escape | `li8c_GETS()_F4n5_Ke3p_on_wINninG!_I5n'T_IT_cOnvEn1Ent_th4t_REPLY_Is_N07_8l4CKListed?` |
| [SuperCat](misc/SuperCat.md) | TOCTOU race condition (Rust setuid) | `RU5t_i5_5hi7_CHAnGe_my_m1nD` |

### Reverse Engineering

| Challenge | Vulnerability | Flag |
|-----------|--------------|------|
| [Königsberg](reverse-engineering/K%C3%B6nigsberg.md) | ELF state-machine graph -> Hamiltonian path | `5AY_eUleR_THe_oWl_OwlS_in_KöN1gs8er6_10_tiM35_FaSt!` |
| [Spectre Side](reverse-engineering/Spectre%20Side.md) | Spectre v1 side-channel + hash inversion | `tHiS_MEal_iS_SpECu1471v31y_dE1icIous!!!!` |

## Quick Stats

- **Total challenges:** 6
- **Categories:** Crypto (2), Misc (2), Reverse Engineering (2)
- **Funniest flag:** `Rust is shit, change my mind`
