---
title: "🛡️ BRK-CYS 2026 CTF - Official Writeups"
contest: "BRK-CYS-2026"
year: "2026"
difficulty: "medium"
vuln_type: "reverse_mobile"
attack_chain: "BRK-CYS-2026-CTF-Writeups/"
key_payload: "|"
one_liner: "🛡️ BRK-CYS 2026 CTF - Official Writeups"
lesson: "|"
quality: "medium"
full_path: "BRK-CYS-2026-🛡️ BRK-CYS 2026 CTF - Official Writeups.full.md"
meta_path: "BRK-CYS-2026-🛡️ BRK-CYS 2026 CTF - Official Writeups.meta.md"
images_removed: true
images_removed_count: 4
schema_version: "v3.1.0-GitHub-Import"
summary: "🛡️ BRK-CYS 2026 CTF - Official Writeups"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 1
images_count: 4
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/farouqshaheen/BRK-CYS-2026-CTF-Writeups/blob/main/README.md"
wp_author: "farouqshaheen"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（BRK-CYS-2026）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: BRK-CYS-2026"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# 🛡️ BRK-CYS 2026 CTF - Official Writeups

<div align="center">

# 🛡️ BRK-CYS 2026 CTF - Official Writeups

**Advanced Web Exploitation & Real-World Vulnerability Research**

[![Author](https://img.shields.io/badge/Author-Farouq_Shaheen-blue?style=for-the-badge&logo=github)](https://github.com/farouqshaheen)
[![Team](https://img.shields.io/badge/Team-Breakers_Team-red?style=for-the-badge&logo=shield)](https://github.com/farouqshaheen)
[![Event](https://img.shields.io/badge/Event-BRK--CYS_2026_CTF-purple?style=for-the-badge&logo=hackthebox)](https://github.com/farouqshaheen)
[![Status](https://img.shields.io/badge/Status-Active-success?style=for-the-badge)](#)

</div>

---

## 👤 About the Author

**Farouq Shaheen** is the Cyber Security Team Leader of **Breakers Team**. The challenges presented in this repository are crafted to push the boundaries of standard CTF difficulty, focusing heavily on deceptive security mechanisms, logic flaws, and advanced web exploitation techniques.

---

## 🧠 Repository Overview

This repository serves as the official documentation and writeup collection for the challenges authored by Farouq Shaheen for the BRK-CYS 2026 CTF. The core philosophy behind these challenges is to simulate real-world scenarios where attackers must navigate through layers of deception.

Key areas of focus include:
- **Advanced Web Exploitation:** Moving beyond basic payloads to exploit complex logic flaws (SQLi, SSTI).
- **Deceptive Security Mechanisms:** Bypassing Web Application Firewalls (WAFs) that actively mislead attackers with fake flags and tampered outputs.
- **Out-of-Band Data Exfiltration:** Utilizing unconventional channels, such as HTTP Headers, to extract sensitive information when traditional responses are silenced.

Each directory contains a comprehensive writeup detailing the vulnerability analysis, the exploitation methodology, and the final solution.

---

## 📂 Repository Structure

The repository is organized by challenge, with each folder containing the specific writeup and related assets.

```bash
BRK-CYS-2026-CTF-Writeups/
│
├── The Invisible Leak/         # SQL Injection & Header Exfiltration
├── phantom-protocol/           # SSTI & WAF Deception
└── README.md                   # Main Documentation
```

---

## 🧩 Challenge Index

The following table outlines the currently available challenges, their categories, and the core concepts required to solve them.

| Challenge Name | Category | Difficulty | Core Concepts |
| :--- | :---: | :---: | :--- |
| **[The Invisible Leak](./The%20Invisible%20Leak/)** | Web Exploitation | 🟡 Medium | SQLi, HTTP Header Exfiltration, Logic Flaws, Automation Blockers |
| **[The Phantom Protocol](./phantom-protocol/)** | Web Exploitation | 🟠 Medium-Hard | SSTI, WAF Evasion, Output Tampering, Base64 Payloads |

---

## 🚀 Technologies & Tools

The challenges and their respective solutions heavily rely on the following technologies and analytical tools:

- **Languages & Frameworks:** Python, Flask
- **Protocols:** Deep HTTP Protocol Analysis
- **Databases:** SQL & Database Management
- **Tools:** Burp Suite, Postman
- **Techniques:** Base64 Encoding, Encryption Analysis

---

## ⚠️ Difficulty & Design Philosophy

All challenges within this repository are intentionally designed to be resistant to basic automated scanning and brute-force attacks. They require a deep, logical understanding of web protocols.

> "In the world of cybersecurity, what you see on your screen is just the surface. The truth always lies behind the protocols." — Farouq Shaheen

Participants must be prepared to encounter **Red Herrings** (deliberate distractions) and must focus on understanding the underlying logic of the application rather than relying solely on automated tools.

---

## ⚡ Future Work

The repository will be continuously updated with new content:
- Addition of complex Web and Pwn challenges.
- Expansion into Network and Forensic categories.
- Potential inclusion of detailed video walkthroughs for intricate exploitation scenarios.

---

## ⭐ Support

If you find these writeups insightful or helpful for your cybersecurity journey, please consider giving this repository a ⭐ on GitHub!
