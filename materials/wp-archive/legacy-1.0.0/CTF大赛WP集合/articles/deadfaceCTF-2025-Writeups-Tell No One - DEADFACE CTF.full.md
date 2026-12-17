---
title: "Tell No One - DEADFACE CTF"
contest: "deadfaceCTF-2025-Writeups"
year: "2025"
difficulty: "medium"
vuln_type: "forensic_pcap"
tags:
  - "Forensics"
  - "Traffic"
  - "Analysis"
attack_chain: "tshark -r cap-1753106207.pcap -q -z http,tree → tshark -r cap-1753106207.pcap -q -z follow,http,ascii,0 → **Initial Traffic Analysis**"
key_payload: "|"
one_liner: "Tell No One - DEADFACE CTF"
lesson: "|"
quality: "medium"
full_path: "deadfaceCTF-2025-Writeups-Tell No One - DEADFACE CTF.full.md"
meta_path: "deadfaceCTF-2025-Writeups-Tell No One - DEADFACE CTF.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Tell No One - DEADFACE CTF"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 3
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/t4mpr/ctf-writeups/blob/main/deadfaceCTF-2025-Writeups/StolenSecrets/tell_no_one.md"
wp_author: "t4mpr"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（t4mpr-ctf-writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: t4mpr-ctf-writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Tell No One - DEADFACE CTF

# Tell No One - DEADFACE CTF

**Category:** Forensics / Traffic Analysis
**Points:** 100
**Flag:** `deadface{l3ts_get_Th3s3_fiL3$}`

## Challenge Description

DEADFACE stole a sensitive document from the MyShare application! Find the document and present the flag shown within.

Submit the flag as deadface{flag}.

NOTE: deadface{h1dd3n_c0mm$!!} is NOT the flag. It's a leftover remnant that was supposed to have been removed.

## Solution

### Tools Used
- tshark
- Wireshark (optional)

### Analysis

The challenge provides a PCAP file (`cap-1753106207.pcap`) containing network traffic from the MyShare web application compromise.

1. **Initial Traffic Analysis**

First, I examined the HTTP traffic in the PCAP:

```bash
tshark -r cap-1753106207.pcap -q -z http,tree
```

This revealed 2615 HTTP request packets, with a mix of GET and POST requests.

2. **Following HTTP Streams**

I started examining HTTP streams to understand the attacker's activity:

```bash
tshark -r cap-1753106207.pcap -q -z follow,http,ascii,0
```

3. **Discovery of the Flag**

In the very first HTTP stream (stream 0), I found the flag hidden in a custom HTTP header:

```http
POST / HTTP/1.1
Host: files.techglobalresearch.com
User-Agent: curl/8.14.1
Accept: */*
FLAG: deadface{l3ts_get_Th3s3_fiL3$}
Content-Length: 437
Content-Type: application/x-www-form-urlencoded
```

The attacker included the flag as a custom HTTP header in their initial POST request to the application. The POST body contained a base64-encoded taunt message from the attacker "mirveal":

> I've gained full access to your network. Every file, every credential, every system — under my control. You didn't notice because I didn't want you to.
>
> This wasn't luck. It was precision. Your defenses were inadequate, and I've proven it.
>
> This attack is brought to you by mirveal. Thanks for the secrets!

### Key Findings

- The flag was embedded in the initial POST request as a custom HTTP header
- The attacker used `curl/8.14.1` as their user agent
- The attack targeted `files.techglobalresearch.com`
- The "sensitive document" was essentially the network traffic itself containing the flag

### Flag

`deadface{l3ts_get_Th3s3_fiL3$}`
