---
title: "Until Time"
contest: "midnightctf2026-writeups"
year: "2026"
difficulty: "medium"
vuln_type: "crypto_hash"
tags:
  - "Forensics"
  - "Difficulty"
  - "Hard"
  - "Flag"
  - "MCTF"
attack_chain: "thon → echo \"198.51.100.16:S-1-5-21-1882759333-3627485906-1302042717-1108;NODE18\\$;node18;Timeroasting\" | sha256sum"
key_payload: "CTF{0c36d68f917bff1b834d84d63d49177a886692ed78985268cbff8857b41b6f86}"
one_liner: "Until Time"
lesson: "- **Timeroasting** abuses MS-SNTP to extract password-equivalent hashes for computer accounts without authentication
- Computer account passwords often match their hostname (lowercase, no `$`)
- MS-SNTP MACs crack ~10x faster than Kerberos TGS-REP hashes since it's just MD5(MD4(password) || salt)
- The challenge title \"Until Time\" was a hint pointing to time-based (NTP) attacks"
quality: "medium"
full_path: "midnightctf2026-writeups-Until Time.full.md"
meta_path: "midnightctf2026-writeups-Until Time.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Until Time"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 2
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hax1ng/midnightctf2026-writeups/blob/main/forensics/until-time/README.md"
wp_author: "hax1ng"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（midnightctf2026-writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: midnightctf2026-writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Until Time

# Until Time

**Category:** Forensics | **Difficulty:** Hard | **Flag:** `MCTF{0c36d68f917bff1b834d84d63d49177a886692ed78985268cbff8857b41b6f86}`

## TL;DR
Analyze a network capture to reconstruct a Timeroasting attack against an Active Directory domain. The attacker enumerated accounts via RID brute force, then used MS-SNTP Timeroasting to crack a machine account password, leading to DCSync.

## What We're Given
A single PCAP file containing network traffic from a fully compromised AD domain. The challenge description tells us a DCSync was detected at 23:59 from a Tier 0 account. We need to identify the attacker's IP, the compromised account's SID/name/password, and the attack name.

## The Attack Chain

### Step 1: RID Brute Force via LSARPC
The attacker authenticates as Guest and repeatedly calls `lsa_LookupSids` with sequential RIDs from 1000-1150. This reveals domain accounts including NODE18$ (RID 1108).

### Step 2: Timeroasting (MS-SNTP)
After enumeration, the attacker sends 151 NTP client requests to the DC, each with a different Key ID corresponding to a discovered RID. The DC authenticates NTP responses using a MAC computed with the computer account's NT hash: `MAC = MD5(NT_Hash || NTP_response_body)`.

The DC responds for computer accounts only:
- RID 1001 (NODE13$) — MAC: `b2b55b6a8ebb307daf2bab056c063e65`
- RID 1108 (NODE18$) — MAC: `d7d0422d66705c6189c1d20aed76baa4`

### Step 3: Cracking the NTP MAC
For computer accounts, the password often matches the hostname (lowercase, without `$`):

```python
import hashlib
ntp_body = bytes.fromhex("1c0111e9...")  # 48 bytes from NTP response
password = "node18"
nt_hash = hashlib.new('md4', password.encode('utf-16-le')).digest()
mac = hashlib.md5(nt_hash + ntp_body).hexdigest()
# Matches d7d0422d66705c6189c1d20aed76baa4!
```

**NODE18$ password: `node18`**

### Step 4: DCSync
With compromised credentials, the attacker authenticates as T0M_emma.laurent (a Tier 0 account) and performs DCSync via DRSUAPI (`DsGetNCChanges`), extracting all domain secrets.

## Building the Flag

```bash
echo "198.51.100.16:S-1-5-21-1882759333-3627485906-1302042717-1108;NODE18\$;node18;Timeroasting" | sha256sum
# 0c36d68f917bff1b834d84d63d49177a886692ed78985268cbff8857b41b6f86
```

## Key Takeaways
- **Timeroasting** abuses MS-SNTP to extract password-equivalent hashes for computer accounts without authentication
- Computer account passwords often match their hostname (lowercase, no `$`)
- MS-SNTP MACs crack ~10x faster than Kerberos TGS-REP hashes since it's just MD5(MD4(password) || salt)
- The challenge title "Until Time" was a hint pointing to time-based (NTP) attacks
