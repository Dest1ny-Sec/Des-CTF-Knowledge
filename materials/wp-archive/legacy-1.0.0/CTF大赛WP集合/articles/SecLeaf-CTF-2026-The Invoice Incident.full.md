---
title: "The Invoice Incident"
contest: "SecLeaf-CTF-2026"
year: "2026"
difficulty: "medium"
vuln_type: "pwn"
attack_chain: "|"
key_payload: "|"
one_liner: "The Invoice Incident"
lesson: "|"
quality: "medium"
full_path: "SecLeaf-CTF-2026-The Invoice Incident.full.md"
meta_path: "SecLeaf-CTF-2026-The Invoice Incident.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "The Invoice Incident"
category: "pwn"
subcategory: "pwn"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/N4P1x/Writeups/blob/main/SecLeaf-CTF-2026/forensics/The Invoice Incident Writeup.md"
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

# The Invoice Incident

**Incident Write-up: The Invoice Incident**

**Author:** N4P1  
**Date:** 2026-05-23  
**Challenge:** The Invoice Incident

### Executive Summary

On May 2, 2026, at approximately 09:14 AM, a finance employee (`finance.aarti`) received a malicious email containing a weaponized Microsoft Word document. The attachment `Invoice_April_2026.docm` exploited macro functionality to execute a PowerShell payload, leading to the compromise of the endpoint `FIN-WS23`.

The attack followed a classic phishing + macro + PowerShell chain. All evidence points to `Invoice_April_2026.docm` as the sole initial access vector responsible for the incident.

---

### Timeline of Events

- **09:14:03** – Malicious email received via MAIL-GW  
  - Sender: `billing@micr0soft-support.com` (typosquatted domain)  
  - Recipient: `finance.aarti`  
  - Subject: `Pending Invoice Notice`  
  - Attachment: `Invoice_April_2026.docm`

- **09:16:11** – `WINWORD.EXE` opens `Invoice_April_2026.docm` on host `FIN-WS23`

- **09:16:18** – Macro execution spawns `powershell.exe` with encoded command `-enc SQBFAFgA` (Base64 for `IEX`)

- **09:16:24** – PowerShell establishes network connection to `198.51.100.24:80` and downloads the next stage (`a.ps1`)

---

### Detailed Analysis

#### 1. Email Analysis (mail_gateway.log)
All preceding emails were legitimate "Routine Update" messages with no attachments. The only anomalous email was the one at 09:14:03 containing the `.docm` file from an external suspicious address.

#### 2. Endpoint Activity (endpoint_events.log)
- Normal user activity (Outlook, Excel, Chrome, etc.) was observed across multiple hosts.
- The first suspicious activity occurred on `FIN-WS23` under user `finance.aarti` immediately after opening the invoice document.
- Clear parent-child relationship: `WINWORD.EXE` → `powershell.exe`

#### 3. Malicious Behavior (easy_logs.csv)
The easy logs provide the clearest picture:
- Explicit log entry at 09:14:03 confirming receipt of the malicious attachment.
- 09:16:11: `Opened Invoice_April_2026.docm`
- 09:16:18: `powershell.exe` spawned by WINWORD.EXE with encoded IEX command
- 09:16:24: PowerShell downloading payload from external IP

#### Indicators of Compromise (IoCs)

| Type           | Indicator                              | Description                     |
|----------------|----------------------------------------|---------------------------------|
| Filename       | `Invoice_April_2026.docm`              | Malicious attachment            |
| Sender         | `billing@micr0soft-support.com`        | Phishing email address          |
| Process        | `WINWORD.EXE` → `powershell.exe`       | Macro execution chain           |
| Command        | `-enc SQBFAFgA`                        | Encoded `IEX`                   |
| C2 IP          | `198.51.100.24`                        | Stage 1 download server         |

---

### Conclusion

The compromise was caused by a macro-enabled Word document (`Invoice_April_2026.docm`) delivered via a targeted phishing email. The victim opened the attachment, enabling the embedded macro which executed a PowerShell downloader.

**Final Flag:** `Invoice_April_2026.docm`

---

**Recommendations:**
- Disable macros by default or implement strict macro signing policies
- Enhance email filtering for typosquatted domains
- Enable AMSI and PowerShell logging
- User awareness training on urgent invoice phishing

---

**Written by:** N4P1

