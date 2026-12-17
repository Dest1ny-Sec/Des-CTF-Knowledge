---
title: "Visual Networking"
contest: "Unknown CTF"
year: "2025"
difficulty: "medium"
vuln_type: "pwn_rop"
tags:
  - "Web"
  - "Networking"
attack_chain: "https://www.whatismybrowser.com/guides/the-latest-user-agent/chrome → [Introduction](#introduction) → [Enumeration](#enumeration)"
key_payload: "|"
one_liner: "Visual Networking"
lesson: "](#lessons%20learned)
7. [References](#References)"
quality: "medium"
full_path: "Unknown CTF-Visual Networking.full.md"
meta_path: "Unknown CTF-Visual Networking.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Visual Networking"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 1
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/JoeLipinski/CTF-Writeups/blob/main/markdown/SANS Holiday Hack Challenge '25/Visual Networking.md"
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

# Visual Networking

> **Platform Name**: SANs Holiday Hack Challenge '25
> **Category**: #Web, #Networking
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
Complete a visual networking challenge by inspecting and manipulating browser-level HTTP request properties, including User-Agent strings.

**Description:**
The challenge involves a web-based interface that requires knowledge of browser fingerprinting and HTTP headers. Screenshots guide the process of identifying the correct User-Agent string to satisfy the challenge's conditions.

---
## Setup

- **Operating System:** Kali
- **Tools Used:** #Browser, #BurpSuite

---
## Enumeration

### Reviewing the Challenge Interface
The challenge presents a series of visual prompts captured in screenshots:

- `SansHoliday25VisualNetworking1.png` — Initial challenge view
- `SansHoliday25VisualNetworking2.png` — Intermediate step
- `SansHoliday25VisualNetworking3.png` — User-Agent requirement revealed

### Identifying the Required User-Agent
The challenge requires submitting a request with a specific, up-to-date Chrome User-Agent string. The reference used was:

```
https://www.whatismybrowser.com/guides/the-latest-user-agent/chrome
```

---
## Exploitation

### Crafting the Request
Using the current Chrome User-Agent string from the reference above, the request was crafted and submitted to satisfy the challenge condition. The remaining steps are captured in:

- `SansHoliday25VisualNetworking4.png`
- `SansHoliday25VisualNetworking5.png`

---
## Post-Exploitation/Flag

### Capturing the Flag
The flag was obtained after submitting the request with the correct User-Agent string.

---
## Lessons Learned

- **User-Agent strings are trivially spoofable**: Web applications that gate access based on User-Agent checks provide no real security — any client can send an arbitrary string.
- **Browser fingerprinting**: Sites can attempt to fingerprint clients via User-Agent, Accept headers, and other HTTP metadata. Understanding what these headers contain is useful for both offensive and defensive work.
- **`whatismybrowser.com`**: A quick reference for finding current, valid User-Agent strings when you need to impersonate a specific browser version.

---
## References
- [What is My Browser – Latest Chrome User-Agent](https://www.whatismybrowser.com/guides/the-latest-user-agent/chrome)
- [MDN – User-Agent header](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/User-Agent)
- [MITRE ATT&CK T1071.001 – Web Protocols](https://attack.mitre.org/techniques/T1071/001/)

---
**Disclaimer**
This write-up is for educational purposes only. Always obtain proper authorization before testing or exploiting any system.
