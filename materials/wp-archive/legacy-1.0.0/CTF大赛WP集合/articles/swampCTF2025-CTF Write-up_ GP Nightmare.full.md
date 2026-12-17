---
title: "CTF Write-up: GP Nightmare"
contest: "swampCTF2025"
year: "2025"
difficulty: "medium"
vuln_type: "crypto_aes"
attack_chain: "xml → gpp-decrypt \"dAw7VQvfj9rs53A8t4PudTVf85Ca5cmC1Xjx6TpI/cS8WD4D8DXbKiWIZslihdJw3Rf+ijboX7FgLW7pF0K6x7dfhQ8gxLq34ENGjN8eTOI=\""
key_payload: "CTF{4v3r463_w1nd0w5_53cur17y}"
one_liner: "CTF Write-up: GP Nightmare"
lesson: "|"
quality: "medium"
full_path: "swampCTF2025-CTF Write-up_ GP Nightmare.full.md"
meta_path: "swampCTF2025-CTF Write-up_ GP Nightmare.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "CTF Write-up: GP Nightmare"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 3
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/MaaSecLab/CTF-Writeups/blob/main/swampCTF2025/FORENSICS/Preferential_Treatment/README.md"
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

# CTF Write-up: GP Nightmare

# CTF Write-up: GP Nightmare  

## Challenge Description  
> *We have an old Windows Server 2008 instance that we lost the password for. Can you see if you can find one in this packet capture?*  

### Provided Files  
- `gpnightmare.pcap`  

---

## Solution  

### 1. Loading the PCAP File  
We start by opening the packet capture (`gpnightmare.pcap`) in **Wireshark**.  

### 2. Analyzing TCP Streams  
To look for valuable information, we follow the **TCP stream** by navigating to:  
**Wireshark → Right-click a TCP packet → Follow → TCP Stream**  

As we inspect the data, we come across an **XML structure** containing **user account information**:  

```xml
<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EC16-4b4c-9934-544FC6D24D26}">
    <User clsid="{DF5F1855-52E5-4d24-8B1A-D9BDE98BA1D1}" name="swampctf.com\Administrator" image="2"
          changed="2018-07-18 20:46:06" uid="{EF57DA28-5F69-4530-A59E-AAB58578219D}">
        <Properties action="U" newName="" fullName="" description=""
                    cpassword="dAw7VQvfj9rs53A8t4PudTVf85Ca5cmC1Xjx6TpI/cS8WD4D8DXbKiWIZslihdJw3Rf+ijboX7FgLW7pF0K6x7dfhQ8gxLq34ENGjN8eTOI="
                    changeLogon="0" noChange="1" neverExpires="1" acctDisabled="0" userName="swampctf.com\Administrator"/>
    </User>
</Groups>
```

We notice that the **"cpassword" field** contains an encrypted password.

---

### 3. Understanding Group Policy Password Storage  
Windows Server 2008 **stores passwords in Group Policy Preferences (GPP)** using **AES encryption**.  
We research how these passwords are encrypted and find the **public AES decryption key** used by Microsoft:  

🔗 **Reference:** [Microsoft Documentation on GPP Passwords](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gppref/2c15cbf0-f086-4c74-8b70-1f2fa45dd4be)

---

### 4. Decrypting the Password  
We use the **AES decryption key** to recover the original password:  

```bash
gpp-decrypt "dAw7VQvfj9rs53A8t4PudTVf85Ca5cmC1Xjx6TpI/cS8WD4D8DXbKiWIZslihdJw3Rf+ijboX7FgLW7pF0K6x7dfhQ8gxLq34ENGjN8eTOI="
```

This reveals the **decrypted password** and gives us the **final flag**:  

```plaintext
swampCTF{4v3r463_w1nd0w5_53cur17y}
```

---

## Tools Used  
- **Wireshark** (Packet analysis)  
- **Microsoft Documentation** (Understanding Windows Server 2008 encryption)  

---

🏆 **Flag:** `swampCTF{4v3r463_w1nd0w5_53cur17y}`  
