---
title: "CTF Writeups & Solutions"
contest: "Unknown CTF"
year: "2025"
difficulty: "medium"
vuln_type: "reverse_crypto"
attack_chain: "uv run mkdocs serve"
key_payload: "|"
one_liner: "CTF Writeups & Solutions"
lesson: "|"
quality: "medium"
full_path: "Unknown CTF-CTF Writeups & Solutions.full.md"
meta_path: "Unknown CTF-CTF Writeups & Solutions.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "CTF Writeups & Solutions"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 1
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/ZebaLive/ctf-writeups/blob/main/README.md"
wp_author: "ZebaLive"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（ZebaLive-ctf-writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: ZebaLive-ctf-writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# CTF Writeups & Solutions

# CTF Writeups & Solutions

This repository serves as my **personal archive of Capture The Flag (CTF)** challenges that I've solved across different competitions.  
It contains **detailed writeups, exploit scripts, and technical notes** documenting how each problem was approached, analyzed, and solved.

🌐 **[Browse writeups online](https://ctf.zeba.dev)**

---

## 2025 Competitions

| Competition                   | Rank         | Challenges       | Points                | Links                                                       |
| ----------------------------- | ------------ | ---------------- | --------------------- | ----------------------------------------------------------- |
| **ECSC 2025**                 | 30th         | 11 (4 personal)  | 1459                  | [Writeups](https://ctf.zeba.dev/2025/ecsc/)                 |
| **Mārtiņa-CTF 2025**          | 1st (Remote) | 44 (12 personal) | 15213 (4751 personal) | [Writeups](https://ctf.zeba.dev/2025/martina-ctf/)          |
| **openECSC 2025**             | 14th         | 21               | 3923                  | [Writeups](https://ctf.zeba.dev/2025/openecsc/)             |
| **BSides Vilnius 2026**       | 4th          | 25               | 3050                  | [Writeups](https://ctf.zeba.dev/2025/bsides-vilnius/)       |
| **HTB Cyber Apocalypse 2026** | 341st (team) | 78/136 (team)    | 40500 (team)          | [Writeups](https://ctf.zeba.dev/2026/htb-cyber-apocalypse/) |

---

## Local Development

This site is built with [MkDocs](https://www.mkdocs.org/) and the [Material theme](https://squidfunk.github.io/mkdocs-material/).

The project uses [uv](https://docs.astral.sh/uv/) for Python and dependency management. It installs the pinned Python and the locked dependencies on first run — no setup step needed.

```bash
# Serve locally
uv run mkdocs serve

# Build static site
uv run mkdocs build
```

---

## Disclaimer

All materials are provided for **educational and research purposes only**.  
Use responsibly and respect CTF competition rules.

## License

This project is licensed under the [MIT License](https://github.com/ZebaLive/ctf-writeups/blob/main/LICENSE).
