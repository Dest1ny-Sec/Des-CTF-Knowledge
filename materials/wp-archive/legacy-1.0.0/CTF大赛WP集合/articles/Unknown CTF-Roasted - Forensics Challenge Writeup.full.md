---
title: "Roasted - Forensics Challenge Writeup"
contest: "Unknown CTF"
year: "2026"
difficulty: "medium"
vuln_type: "crypto_hash"
tags:
  - "Forensics"
  - "Network"
  - "Analysis"
attack_chain: "tshark -r capture.pcap -q -z io,phs → Domain: ad.forenpack.htb → Network Recon (LDAP/DNS)"
key_payload: "|"
one_liner: "Roasted - Forensics Challenge Writeup"
lesson: "|"
quality: "medium"
full_path: "Unknown CTF-Roasted - Forensics Challenge Writeup.full.md"
meta_path: "Unknown CTF-Roasted - Forensics Challenge Writeup.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Roasted - Forensics Challenge Writeup"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 5
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/N4P1x/Writeups/blob/main/HTB-ICMTC26/forensics/Roasted.md"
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

# Roasted - Forensics Challenge Writeup

# Roasted - Forensics Challenge Writeup

**Author:** N4P1  
**Date:** June 12, 2026  
**Challenge:** Roasted  
**Category:** Forensics / Network Analysis  

---

## Challenge Description

We captured network traffic from a malicious actor running a noisy tool inside the network. The goal is to determine what they stole and how it can be used.

**Provided:**
- `capture.pcap` - Network traffic capture
- Kerberos AS-REP hash: `$krb5asrep$23$aduser1@AD.FORENPACK.HTB:983ca6b9996edd3d151614bb3582880c$7d9ddff80b91823e2a776f6329042465ad4f8a545d610ef97cdbac2c3f5265e00ff43c15300481d93a752c8bd1e183a21656b7d788e7303e67e1befb00c875bc7354dd5c3143f44065c71cb76dab65a90047edc8bc36900450ab8867af577ca5c`
- Credentials: `aduser1:misskatie216`
- Challenge server: `nc 154.57.164.77 30647`
- Flag location: SMB share

---

## Analysis

### 1. PCAP Analysis

First, I examined the captured network traffic:

```bash
tshark -r capture.pcap -q -z io,phs
```

**Protocol Hierarchy:**
- Ethernet/IP/TCP (primary)
- LDAP (port 389) - Active Directory enumeration
- Kerberos (port 88) - Authentication traffic
- DNS - Service discovery
- SMB (port 445) - Initial connection attempt

### 2. LDAP Enumeration

The attacker performed LDAP queries against the domain controller:

```
Domain: ad.forenpack.htb
DC: WIN-FLV7AUKV7S3.ad.forenpack.htb (192.168.1.18)
```

The LDAP root DSE query revealed:
- Supported SASL mechanisms: GSSAPI, GSS-SPNEGO, EXTERNAL, DIGEST-MD5
- Naming contexts: DC=ad,DC=forenpack,DC=htb
- Schema and configuration partitions

### 3. Kerberos AS-REP Roasting

**Frames 264 & 266** show the critical Kerberos exchange:

**AS-REQ (Frame 264):**
- Client: `aduser1@ad.forenpack.htb`
- Service: `krbtgt/ad.forenpack.htb`
- Encryption type requested: `RC4-HMAC (23)` - **Vulnerable to AS-REP roasting**
- No pre-authentication required (user has `DONT_REQ_PREAUTH` set)

**AS-REP (Frame 266):**
- Server returns ticket encrypted with user's RC4 key
- Encrypted part contains the session key
- **This is the AS-REP hash provided in the challenge**

The hash format `$krb5asrep$23$...` confirms:
- `23` = RC4-HMAC encryption type
- The hash can be cracked offline to recover the user's password

### 4. Password Cracking

The provided hash corresponds to the password: **`misskatie216`**

This confirms the AS-REP roasting attack was successful - the attacker captured the AS-REP and cracked it offline.

### 5. SMB Access & Flag Retrieval

Using the cracked credentials, I connected to the challenge server on port 30647:

```bash
# List shares
smbclient -L //154.57.164.77 -p 30647 -U "aduser1%misskatie216" -W "AD.FORENPACK.HTB"

# Available shares:
# flag (Disk)
# IPC$ (IPC)

# Access flag share
smbclient //154.57.164.77/flag -p 30647 -U "aduser1%misskatie216" -W "AD.FORENPACK.HTB" -c "get flag.txt"
```

**Flag retrieved:** `HTB{4uth_s3rver_r3sp0nce_r04st1ng!!_ab4562583ac4c8b9a5c2416f0127b2e7}`

---

## Attack Chain Summary

```
1. Network Recon (LDAP/DNS)
       ↓
2. Identify user with DONT_REQ_PREAUTH (aduser1)
       ↓
3. Send AS-REQ without pre-authentication
       ↓
4. Receive AS-REP encrypted with RC4 (etype 23)
       ↓
5. Offline crack AS-REP hash → password: misskatie216
       ↓
6. Authenticate via SMB with cracked credentials
       ↓
7. Access 'flag' share → Retrieve flag.txt
```

---

## Key Indicators of Compromise (IoCs)

| Indicator | Value |
|-----------|-------|
| Target Domain | `ad.forenpack.htb` |
| Domain Controller | `WIN-FLV7AUKV7S3.ad.forenpack.htb` |
| Compromised User | `aduser1` |
| Attack Technique | Kerberos AS-REP Roasting (T1208) |
| Encryption Downgrade | RC4-HMAC (etype 23) |
| Cracked Password | `misskatie216` |
| Exfiltration Method | SMB share access |

---

## Mitigation

1. **Enable Pre-Authentication** for all users (remove `DONT_REQ_PREAUTH`)
2. **Disable RC4** encryption - enforce AES only
3. **Monitor** for AS-REQ without pre-auth (Event ID 4768)
4. **Use Protected Users group** for sensitive accounts
5. **Implement Kerberos Armoring** (FAST)

---

## Flag

```
HTB{4uth_s3rver_r3sp0nce_r04st1ng!!_ab4562583ac4c8b9a5c2416f0127b2e7}
```

---

*Writeup by N4P1*