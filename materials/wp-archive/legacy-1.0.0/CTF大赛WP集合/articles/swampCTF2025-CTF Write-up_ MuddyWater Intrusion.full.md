---
title: "CTF Write-up: MuddyWater Intrusion"
contest: "swampCTF2025"
year: "2025"
difficulty: "medium"
vuln_type: "forensic_pcap"
attack_chain: "plaintext → plaintext"
key_payload: "CTF{<username>:<password>}"
one_liner: "CTF Write-up: MuddyWater Intrusion"
lesson: "|"
quality: "medium"
full_path: "swampCTF2025-CTF Write-up_ MuddyWater Intrusion.full.md"
meta_path: "swampCTF2025-CTF Write-up_ MuddyWater Intrusion.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "CTF Write-up: MuddyWater Intrusion"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 4
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/MaaSecLab/CTF-Writeups/blob/main/swampCTF2025/FORENSICS/MuddyWater/README.md"
wp_author: "MaaSecLab"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（MaaSecLab-CTF-Writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: MaaSecLab-CTF-Writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# CTF Write-up: MuddyWater Intrusion

# CTF Write-up: MuddyWater Intrusion  

## Challenge Description  
> *We caught a threat actor, called MuddyWater, brute-forcing a login for our Domain Controller. We have a packet capture of the intrusion. Can you figure out which account they logged into and what the password is?*  

> **Flag format:** `swampCTF{<username>:<password>}`  

### Provided Files  
- `muddywater.pcap`  

---

## Solution  

### 1. Analyzing the Packet Capture  
Since we have a **PCAP** file, we inspect it using **Wireshark**. We identify multiple authentication attempts using the **NTLMSSP protocol**.  

To filter for **successful authentication attempts**, we use the following Wireshark filter:  
```plaintext
smb2.cmd == 1 && smb2.nt_status == 0x00000000
```  
- `smb2.cmd == 1` → Filters **Session Setup Requests**  
- `smb2.nt_status == 0x00000000` → Filters **Successful Logins**  

This reveals **one successful authentication attempt**.  

### 2. Extracting NTLM Hash Data  
Following the related packet stream, we retrieve the necessary information for password cracking:  

- **Account:** `hackbackzip`  
- **Domain:** `DESKTOP-0TNOE4V`  
- **NTLM Response:** `eb1b0afc1eef819c1dccd514c962320101010000000000006f233d3d9f9edb01755959535466696d0000000002001e004400450053004b0054004f0050002d00300054004e004f0045003400560001001e004400450053004b0054004f0050002d00300054004e004f0045003400560004001e004400450053004b0054004f0050002d00300054004e004f0045003400560003001e004400450053004b0054004f0050002d00300054004e004f00450034005600070008006f233d3d9f9edb010900280063006900660073002f004400450053004b0054004f0050002d00300054004e004f004500340056000000000000000000`  
- **NTLM Server Challenge:** `d102444d56e078f4`  
- **NTProofStr:** `eb1b0afc1eef819c1dccd514c9623201`  

### 3. Formatting for Hashcat  
To crack the NTLM hash, we format it as follows:  

```plaintext
hackbackzip::DESKTOP-0TNOE4V:d102444d56e078f4:eb1b0afc1eef819c1dccd514c9623201:01010000000000006f233d3d9f9edb01755959535466696d0000000002001e004400450053004b0054004f0050002d00300054004e004f0045003400560001001e004400450053004b0054004f0050002d00300054004e004f0045003400560004001e004400450053004b0054004f0050002d00300054004e004f0045003400560003001e004400450053004b0054004f0050002d00300054004e004f00450034005600070008006f233d3d9f9edb010900280063006900660073002f004400450053004b0054004f0050002d00300054004e004f004500340056000000000000000000
```  

### 4. Cracking the Password  
We use **Hashcat** with mode `5600` (NTLMv2-SSP Hash) and the **rockyou.txt** wordlist:  

```bash
hashcat -m 5600 hash.txt /usr/share/wordlists/rockyou.txt
```  

This reveals the cracked password:  

- **Password:** `pikeplace`  

### 5. Submitting the Flag  
The final flag is:  

```plaintext
swampCTF{hackbackzip:pikeplace}
```

---

## Tools Used  
- **Wireshark** (Packet Analysis)  
- **Hashcat** (Password Cracking)  
- **rockyou.txt** (Wordlist for cracking)  


---

🏆 **Flag:** `swampCTF{hackbackzip:pikeplace}`  
