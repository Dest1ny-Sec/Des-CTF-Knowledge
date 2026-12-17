---
title: "ECSC 2025 Writeups"
contest: "2025"
year: "2025"
difficulty: "medium"
vuln_type: "pwn_rop"
attack_chain: "|"
key_payload: "|"
one_liner: "ECSC 2025 Writeups"
lesson: "|"
quality: "medium"
full_path: "2025-ECSC 2025 Writeups.full.md"
meta_path: "2025-ECSC 2025 Writeups.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "ECSC 2025 Writeups"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/ZebaLive/ctf-writeups/blob/main/docs/2025/ecsc/README.md"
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

# ECSC 2025 Writeups

---
title: "ECSC 2025 CTF Writeups - European Cybersecurity Challenge Finals"
description: "Detailed writeups from ECSC 2025 Finals in Warsaw, Poland. Solutions for web exploitation and misc challenges including PHP type juggling, SSRF, and Bluetooth HID analysis."
---

# ECSC 2025 Writeups

My writeups for challenges from the **ECSC 2025** Finals competition.

## About

The European Cybersecurity Challenge (ECSC) is the premier European cybersecurity competition for young talents. Each year, the best young hackers from across Europe compete in national qualifiers, with the top performers advancing to represent their countries in an international final. ECSC 2025 Finals brought together the most skilled cybersecurity enthusiasts from European nations to compete in a high-stakes jeopardy and attack-defense CTF in Warsaw, Poland.

**Event Details:**

- **Duration:** October 6-9, 2025
- **Location:** Warsaw, Poland
- **Format:** Jeopardy-style and Attack-Defense CTF
- **Website:** [https://ecsc25.pl/](https://ecsc25.pl/)

## Challenges Solved

### Web

- [Flag Szop](web/flag-szop/writeup.md) - PHP type juggling, SSRF via imgproxy, multipart upload exploitation

### Misc

- [Blue Mouse](misc/blue-mouse/writeup.md) - Bluetooth HID mouse packet capture analysis and visualization

## Competition Stats

- **Event**: ECSC 2025 Finals
- **Team**: Team Lithuania
- **Challenges Solved**: 11
- **Personal Challenges Solved**: 4
- **Points**: 1459
- **Rank**: 30th place



