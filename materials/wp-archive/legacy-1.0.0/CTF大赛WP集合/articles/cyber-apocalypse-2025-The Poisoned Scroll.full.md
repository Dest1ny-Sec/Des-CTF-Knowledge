---
title: "The Poisoned Scroll"
contest: "cyber-apocalypse-2025"
year: "2025"
difficulty: "medium"
vuln_type: "web_rce"
tags:
  - "Medium"
attack_chain: "HTB{malware_name} → Investigate the malware used by APT29 in these attacks. → Confirm the malware variant based on available information."
key_payload: "|"
one_liner: "The Poisoned Scroll"
lesson: "|"
quality: "medium"
full_path: "cyber-apocalypse-2025-The Poisoned Scroll.full.md"
meta_path: "cyber-apocalypse-2025-The Poisoned Scroll.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "The Poisoned Scroll"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 1
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hackthebox/cyber-apocalypse-2025/blob/main/OSINT/The Poisoned Scroll/README.md"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（cyber-apocalypse-2025）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: cyber-apocalypse-2025"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# The Poisoned Scroll

# The Poisoned Scroll

**Date:** 18 of March 2025 
**Prepared By:** Joaquin Iglesias  
**Challenge Author(s):** Joaquin Iglesias  
**Difficulty:** Medium  
**Classification:** Official  

## Synopsis
In her crystal-lit sanctum, Nyla examines reports of a series of magical attacks against the ruling council of Germinia, Eldoria's eastern ally. The attacks all bear the signature of the Shadow Ravens, a notorious cabal of dark mages known for their espionage across the realms. Her fingers trace connections between affected scrolls and contaminated artifacts, seeking the specific enchantment weapon deployed against the Germinian leaders. The runes along her sleeves pulse rhythmically as she sifts through intercepted messages and magical residue analyses from the attack sites. Her network of information crystals glows brighter as patterns emerge in the magical attacks—each victim touched by the same corrupting spell, though disguised under different manifestations. Finally, the name of the specific dark enchantment materializes in glowing script above her central crystal. Another dangerous threat identified by Eldoria's master information seeker, who knows that even the most sophisticated magical weapons leave distinctive traces for those who know how to read the patterns of corruption.

## Description
Threat intelligence reports suggest that APT29 has been using a sophisticated malware variant in their campaigns against German political parties. Your mission is to:
1. Investigate the malware used by APT29 in these attacks.
2. Confirm the malware variant based on available information.

This challenge tests your research and OSINT pivoting skills—if you dig into the right sources, you’ll uncover the malware behind the attack.

## Skills Required:
Internet Search & OSINT Pivoting  
Investigating Threat Intelligence Reports  
Malware Attribution  
Threat Intelligence Analysis  

## Skills Learned:
How to identify and attribute malware used by APT groups  
How to extract intelligence from publicly available reports  
How to correlate OSINT data to pinpoint malicious activities  

## Enumeration
### Step 1: Investigate APT29’s Recent Campaign
APT29 is known for its cyber espionage operations. A recent report mentions their attack on German political parties. Search for reports and blog posts that describe these activities.

**Key Finding:** A Google Cloud blog post from February 2024 provides insight into the malware used.

### Step 2: Identify the Malware
The blog post from Google Cloud provides key details on the malware used by APT29 in these attacks. Read through the article to find the name of the malware deployed in the German political party attack.

## Flag Extraction
Once you identify the malware variant, submit the flag in the following format:
```
HTB{malware_name}
```
