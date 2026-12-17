---
title: "Dosis Network Down"
contest: "Unknown CTF"
year: "2025"
difficulty: "medium"
vuln_type: "web_rce"
tags:
  - "Cloud"
  - "Azure"
  - "Networking"
attack_chain: "az group list -o table → az network nsg list -o table → [Introduction](#introduction)"
key_payload: "|"
one_liner: "Dosis Network Down"
lesson: "](#lessons%20learned)
6. [References](#References)"
quality: "medium"
full_path: "Unknown CTF-Dosis Network Down.full.md"
meta_path: "Unknown CTF-Dosis Network Down.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Dosis Network Down"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 5
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/JoeLipinski/CTF-Writeups/blob/main/markdown/SANS Holiday Hack Challenge '25/Dosis Network Down.md"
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

# Dosis Network Down

> **Platform Name**: SANs Holiday Hack Challenge '25
> **Category**: #Cloud, #Azure, #Networking
> **Author**: Joe Lipinski
---
## Table of Contents
1. [Introduction](#introduction)
2. [Setup](#Setup)
3. [Enumeration](#enumeration)
4. [Post-Exploitation/Flag](#Post-Exploitation/Flag)
5. [Lessons Learned](#lessons%20learned)
6. [References](#References)

---
## Introduction

**Objective:**
Enumerate Azure Network Security Groups (NSGs) to identify a suspicious inbound rule that exposes a sensitive port to the public internet.

**Description:**
Using Azure CLI, enumerate resource groups, list all NSGs, and review their security rules to find a misconfigured rule that allows unrestricted inbound access to a sensitive service port from the entire internet (`0.0.0.0/0`).

---
## Setup

- **Operating System:** Kali
- **Tools Used:** #AzureCLI

---
## Enumeration

### List Resource Groups
```bash
az group list -o table
```

**Findings:**
- `theneighborhood-rg1` — eastus
- `theneighborhood-rg2` — westus

### List Network Security Groups
```bash
az network nsg list -o table
```

**Findings:**
- `nsg-web-eastus` — theneighborhood-rg1
- `nsg-db-eastus` — theneighborhood-rg1
- `nsg-dev-eastus` — theneighborhood-rg2
- `nsg-mgmt-eastus` — theneighborhood-rg2
- `nsg-production-eastus` — theneighborhood-rg1

### Inspect NSG Rules
Review each NSG for suspicious rules. The production NSG stands out:

```bash
az network nsg show --name nsg-production-eastus --resource-group theneighborhood-rg1
```

**Finding:** `Allow-RDP-From-Internet` — allows port `3389/tcp` inbound from `0.0.0.0/0` (any source). This is a critical misconfiguration — RDP exposed to the public internet.

### Confirm the Suspicious Rule
```bash
az network nsg rule show --name Allow-RDP-From-Internet --nsg-name nsg-production-eastus --resource-group theneighborhood-rg1
```

```json
{
  "name": "Allow-RDP-From-Internet",
  "properties": {
    "access": "Allow",
    "destinationPortRange": "3389",
    "direction": "Inbound",
    "priority": 120,
    "protocol": "Tcp",
    "sourceAddressPrefix": "0.0.0.0/0"
  }
}
```

---
## Post-Exploitation/Flag

### Capturing the Flag
The suspicious rule is the flag:

> [!success] Flag
> NSG rule `Allow-RDP-From-Internet` on `nsg-production-eastus` — RDP (port 3389) exposed to `0.0.0.0/0`

---
## Lessons Learned

- **RDP should never be open to `0.0.0.0/0`**: Exposing port 3389 to the entire internet invites brute-force and credential-stuffing attacks. RDP should be locked to specific IPs, routed through Azure Bastion, or protected by a VPN.
- **NSG audit as a routine security check**: Reviewing all NSG rules across all resource groups is a standard cloud security assessment step. Look for `sourceAddressPrefix: "*"` or `"0.0.0.0/0"` on sensitive ports (22, 3389, 1433, 3306, etc.).
- **`az network nsg list` + `az network nsg show`**: These two commands are the fastest path to a full NSG audit. Combine with `-o table` and JMESPath `--query` filters to speed up review.
- **Priority ordering matters**: NSG rules are evaluated in priority order (lower number = higher priority). A permissive rule at priority 120 beats a deny-all at priority 4096.

---
## References
- [Azure NSG overview – Microsoft Docs](https://learn.microsoft.com/en-us/azure/virtual-network/network-security-groups-overview)
- [Azure Bastion – Microsoft Docs](https://learn.microsoft.com/en-us/azure/bastion/bastion-overview)
- [CIS Azure Benchmark – NSG controls](https://www.cisecurity.org/benchmark/azure)
- [MITRE ATT&CK T1021.001 – Remote Desktop Protocol](https://attack.mitre.org/techniques/T1021/001/)

---
**Disclaimer**
This write-up is for educational purposes only. Always obtain proper authorization before testing or exploiting any system.
