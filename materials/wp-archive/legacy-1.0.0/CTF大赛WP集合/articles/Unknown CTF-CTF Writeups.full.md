---
title: "CTF Writeups"
contest: "Unknown CTF"
year: "2026"
difficulty: "medium"
vuln_type: "reverse_mobile"
attack_chain: "ctf-writeups/"
key_payload: "|"
one_liner: "CTF Writeups"
lesson: "|"
quality: "medium"
full_path: "Unknown CTF-CTF Writeups.full.md"
meta_path: "Unknown CTF-CTF Writeups.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "CTF Writeups"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 1
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/deriv-security/ctf-writeups/blob/main/README.md"
wp_author: "Deriv Security Team"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（deriv-security-ctf-writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: deriv-security-ctf-writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# CTF Writeups

# CTF Writeups

Collection of writeups and solutions from various Capture The Flag competitions by the Deriv Security Team.

## About Us

The Deriv Security Team is dedicated to advancing cybersecurity knowledge through active participation in Capture The Flag (CTF) competitions worldwide. Our team specializes in various security domains including web exploitation, binary exploitation, cryptography, reverse engineering, and forensics.

We believe in knowledge sharing and contributing to the security community. This repository serves as a comprehensive collection of our CTF solutions, methodologies, and insights gained from competing in various cybersecurity challenges.

**Our Mission**: To continuously improve our security skills, share knowledge with the community, and contribute to making the digital world more secure.

## Repository Structure

```
ctf-writeups/
├── 2026/
│   └── Mobile-Hacking-Conference-CTF/   # Mobile Hacking Conference CTF 2026
├── 2025/
│   ├── CyberQ-CTF/                      # CyberQ Hackathon 2025
│   ├── Dubai-Police-CTF/                # Dubai Police CTF 2025
│   └── Hack-The-Boo-2025/               # Hack The Boo 2025
└── ...
```

## 2026 Competitions

### Mobile Hacking Conference CTF 2026
**Website**: https://mhl.ctfd.io/ | **Dates**: March 3–4, 2026 | **Organizer**: Mobile Hacking Lab | **Format**: Live CTF during the Mobile Hacking Conference

A live mobile security CTF with challenges focused on Android application security. Participants used Hacking Labs with integrated Android and iOS devices to interact with challenges.

## 2025 Competitions

### CyberQ Hackathon 2025
**Website**: https://cyberq.ctf.ae/ | **Dates**: Oct 20-21, 2025 (Qualifiers), Nov 26-27, 2025 (Finals) | **Location**: Online + ADNEC, Abu Dhabi | **Prize Pool**: AED 100,000

The ultimate challenge in cybersecurity featuring next-gen cryptography, post-quantum algorithms, and AI vulnerabilities. Organized by Technology Innovation Institute (TII) & Cyber Security Council (CSC).

### Dubai Police CTF 2025
**Website**: https://dp.ctf.ae/ | **Dates**: October 2025 | **Location**: Dubai, UAE

Dubai Police Cybersecurity CTF competition featuring challenges in web exploitation, binary exploitation, cryptography, and reverse engineering.

### Hack The Boo 2025
**Website**: https://ctf.hackthebox.com/event/details/hack-the-boo-2025-competition-2842 | **Dates**: October 24-27, 2025 | **Platform**: HackTheBox

Annual Halloween-themed CTF competition featuring challenges across cryptography, binary exploitation, reverse engineering, forensics, web security, and coding challenges.

## What You'll Find Here

Each writeup in this repository includes:
- **Challenge Description**: Detailed overview of the challenge and objectives
- **Analysis**: In-depth technical analysis of vulnerabilities and attack vectors
- **Solution Approach**: Step-by-step methodology used to solve the challenge
- **Exploit Code**: Working proof-of-concept code and scripts
- **Key Learnings**: Important techniques, tools, and insights gained

## Contributing

This repository is maintained by the Deriv Security Team. We welcome feedback, suggestions, and discussions about our writeups.

## Connect With Us

- **Organization**: Deriv Security
- **Repository**: https://github.com/deriv-security/ctf-writeups
- **Website**: https://deriv.com

---

*Disclaimer: All writeups are published after CTF competitions have concluded and are intended for educational purposes only.*
