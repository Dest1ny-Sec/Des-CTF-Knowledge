---
title: "Watchtower Of Mists"
contest: "2025"
year: "2025"
difficulty: "medium"
vuln_type: "forensic_pcap"
tags:
  - "Forensics"
attack_chain: "**What LangFlow version was in use?** → **What CVE was assigned to this LangFlow vulnerability?** → **Which API endpoint was exploited to execute commands?**"
key_payload: "|"
one_liner: "Watchtower Of Mists"
lesson: "|"
quality: "medium"
full_path: "2025-Watchtower Of Mists.full.md"
meta_path: "2025-Watchtower Of Mists.meta.md"
images_removed: true
images_removed_count: 1
schema_version: "v3.1.0-GitHub-Import"
summary: "Watchtower Of Mists"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 1
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/deriv-security/ctf-writeups/blob/main/2025/Hack-The-Boo-2025/forensics/Watchtower Of Mists/README.md"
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

# Watchtower Of Mists

# Watchtower Of Mists

**Category**: Forensics  
**Difficulty**: Medium  
**Points**: 300

## Challenge Description

The tower's lens, once clear for stargazing, was now veiled in thick mist. Merrin, a determined forensic investigator, climbed the spiraling stairs of Egrath's Hollow. She found her notes strangely rearranged, marked with unknown signs. The telescope had been deliberately turned downward, focused on the burial grounds. The tower had been occupied after a targeted attack. Not a speck of dust lay on the glass, something unseen had been watching. What it witnessed changed everything. Can you help Merrin piece together what happened in the Watchtower of Mists?

## Challenge Files

- `capture.pcap` - Network capture file for analysis

## Questions and Answers

![Challenge Answers](Screenshot%202025-10-24%20at%2011.03.01%20PM.png)

Based on analysis of the provided `capture.pcap` file, the following information was extracted:

1. **What LangFlow version was in use?**  
   → `1.2.0`

2. **What CVE was assigned to this LangFlow vulnerability?**  
   → `CVE-2025-3248`

3. **Which API endpoint was exploited to execute commands?**  
   → `/api/v1/validate/code`

4. **What was the attacker's IP address?**  
   → `188.114.96.12`

5. **What port was used by the reverse shell (persistence)?**  
   → `7852`

6. **What was the system machine hostname?**  
   → `aisrv01`

7. **What was the Postgres password used by LangFlow?**  
   → `LnGFlWPassword2025`

## Analysis Approach

This forensics challenge required analyzing network traffic in the PCAP file to identify:
- Indicators of compromise (IOCs)
- Attack vectors and exploited vulnerabilities
- Attacker infrastructure (IP addresses, ports)
- Compromised credentials and system information

The analysis focused on examining HTTP/HTTPS requests, identifying exploitation patterns, and extracting relevant forensic artifacts from the captured network traffic.
