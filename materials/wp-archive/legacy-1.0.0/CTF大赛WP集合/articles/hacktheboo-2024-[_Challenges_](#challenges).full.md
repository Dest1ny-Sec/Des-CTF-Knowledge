---
title: "[__Challenges__](#challenges)"
contest: "hacktheboo-2024"
year: "2024"
difficulty: "medium"
vuln_type: "crypto_rsa"
attack_chain: "|"
key_payload: "|"
one_liner: "[__Challenges__](#challenges)"
lesson: "|"
quality: "medium"
full_path: "hacktheboo-2024-[_Challenges_](#challenges).full.md"
meta_path: "hacktheboo-2024-[_Challenges_](#challenges).meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "[__Challenges__](#challenges)"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hackthebox/hacktheboo-2024/blob/main/README.md"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（hacktheboo-2024）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: hacktheboo-2024"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# [__Challenges__](#challenges)

<p align='center'>
  <img src='assets/logo_htb.png' alt="HTB">
</p>

# [__Challenges__](#challenges)
| Category | Name | <div style="width:760px">Objective</div> | Difficulty [⭐⭐⭐⭐⭐] |
|---------------|------------------------------------------------------------------------------------------|-------------------------------------------------------------------|-------------------------|
| **Crypto** | [brevi moduli](crypto/%5BVery%20Easy%5D%20brevi%20moduli) | Factor small RSA moduli | ⭐ |
| **Crypto** | [sekur julius](crypto/%5BVery%20Easy%5D%20sekur%20julius) | Decrypt twisted version of Caesar cipher | ⭐ |
| **Crypto** | [sugar free candies](crypto/%5BVery%20Easy%5D%20sugar%20free%20candies) | Solve system of 3 variables given 4 equations | ⭐ |
| **Crypto** | [binary basis](crypto/%5BEasy%5D%20binary%20basis) | Distinguish 128-bit primes from binary representation and RSA decrypt | ⭐⭐ |
| **Crypto** | [hybrid unifier](crypto/%5BEasy%5D%20hybrid%20unifier) | Establish a secure session with server using hybrid cryptography | ⭐⭐ |
| **Web** | [waywitch](web/%5BVery%20Easy%5d]%20Waywitch) | Client side JWT signing | ⭐ |
| **Web** | [phantom script](web/%5BVery%20Easy%5d]%20Phantom%20Script) | Standard XSS | ⭐ |
| **Web** | [unholy union](web/%5BVery%20Easy%5d]%20Unholy%20Union) | Union SQL Injection | ⭐ |
| **Web** | [void whispers](web/%5BEasy%5d]%20Void%20Whispers) | Blind Command Injection | ⭐⭐ |
| **Forensics** | [Forbidden Manuscript](forensics/%5BVery%20Easy%5D%20Forbidden%20Manuscript) | Enumerate HTTP stream and hex decode the flag | ⭐ |
| **Forensics** | [Sp00ky Theme](forensics/%5BVery%20Easy%5D%20Sp00ky%20Theme) | Malicious Plasma 6 plasmoid (widget) that executes rogue commands. | ⭐ |
| **Forensics** | [The Shortcut Haunting](forensics/%5BVery%20Easy%5D%20The%20Shortcut%20Haunting) | Find the payload embedded in an lnk file and decoding it using base64. | ⭐ |
| **Forensics** | [Foggy Intrusion](forensics/%5BEasy%5D%20Foggy%20Intrusion) | Analyze a pcap file containing some HTTP traffic that involves a PHP attack (CVE based) in order to obtain the flag. | ⭐⭐ |
| **Forensics** | [Ghostly Persistence](forensics/%5BEasy%5D%20Ghostly%20Persistence) | Analyze multiple evtx files searching for powershell executed code in order to obtain the flag. | ⭐⭐ |
| **Rev** | [CryptOfTheUndead](rev/%5BVery%20Easy%5D%20CryptOfTheUndead) | Reversing Encryption Algorithm | ⭐ |
| **Rev** | [Graverobber](rev/%5BVery%20Easy%5D%20Graverobber) | Using strace + scripting | ⭐ |
| **Rev** | [SpookyPass](rev/%5BVery%20Easy%5D%20SpookyPass) | Standard strings challenge | ⭐ |
| **Rev** | [LinkHands](rev/%5BEasy%5D%20LinkHands) | Linking two linked lists | ⭐⭐ |
| **Rev** | [Terrorfryer](rev/%5BEasy%5D%20Terrorfryer) | Leaking PRNG shuffling | ⭐⭐ |
| **Pwn** | [El Teteo](pwn/%5BVery%20Easy%5D%20El%20Teteo) | Shellcode execution | ⭐ |
| **Pwn** | [Mathematricks](pwn/%5BVery%20Easy%5D%20Mathematricks) | Integer overflow | ⭐ |
| **Pwn** | [Que onda](pwn/%5BVery%20Easy%5D%20Que%20onda) | Basic instructions | ⭐ |
| **Pwn** | [El Mundo](pwn/%5BEasy%5D%20El%20Mundo) | Standard ret2win challenge | ⭐⭐ |
| **Pwn** | [El Pipo](pwn/%5BEasy%5D%20El%20Pipo) | Basic Buffer Overflow | ⭐⭐ |
| **Coding** | [addition](coding/%5BVery%20Easy%5D%20addition) | Given two numbers, return the sum. | ⭐ |
| **Coding** | [oddly_even](coding/%5BVery%20Easy%5D%20oddly_even) | Given a number, print "even" if it is even and "odd" if it is odd. | ⭐ |
| **Coding** | [reversal](coding/%5BVery%20Easy%5D%20reversal) | Given a string, return the reverse of the string. | ⭐ |
| **Coding** | [minimax](coding/%5BEasy%5D%20minimax) | Find the Smallest and Largest Number | ⭐⭐ |
| **Coding** | [replacement](coding/%5BEasy%5D%20replacement) | Given a string, a letter in the string and a random letter, replace all instances of the first letter with the latter. | ⭐⭐ |
