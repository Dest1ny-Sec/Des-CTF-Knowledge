---
title: "CTF Write-up: Reverse Proxy Bypass"
contest: "swampCTF2025"
year: "2025"
difficulty: "medium"
vuln_type: "web_rce"
attack_chain: "http → json"
key_payload: "CTF{1nt3r0p3r4b1l1ty_p4r4m_p0llut10n_x7q9z3882e}"
one_liner: "CTF Write-up: Reverse Proxy Bypass"
lesson: "|"
quality: "medium"
full_path: "swampCTF2025-CTF Write-up_ Reverse Proxy Bypass.full.md"
meta_path: "swampCTF2025-CTF Write-up_ Reverse Proxy Bypass.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "CTF Write-up: Reverse Proxy Bypass"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 4
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/MaaSecLab/CTF-Writeups/blob/main/swampCTF2025/WEB/Contamination/README.md"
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

# CTF Write-up: Reverse Proxy Bypass


# CTF Write-up: Reverse Proxy Bypass  

## Challenge Description  
> *I have created a safe reverse proxy that only forwards requests to retrieve debug information from the backend. What could go wrong?*  

### Target  
- **Website**  

### Files Provided  
- **contamination.zip**  
  - `Proxy/server.rb`  
  - `Backend/backend.py`  

---

## Solution  

### 1. Analyzing the Backend  
Looking at **backend.py**, we found the following routes:  
- **`getFlag`** – *Seems to retrieve the flag if an exception occurs.*  
- **`getInfo`** – *Returns non-useful debug information.*  

The **proxy (server.rb)** prevents direct access to `getFlag`, only allowing requests to `getInfo`.

---

### 2. Bypassing the Proxy  
We experimented with the API requests and found a **bypass technique** using **parameter pollution**:  

```http
http://chals.swampctf.com:41234/api?&action=getFlag&action=getInfo
```  

This bypasses the **proxy verification** and allows us to access the `getFlag` action.

---

### 3. Triggering an Exception in Python  
When sending **normal JSON**, we got:  
```json
{
  "message": "Parsed JSON successfully"
}
```  
This confirmed we were accessing `getFlag`, but we still needed to **crash the Python JSON parser** while keeping the **Ruby one intact**.

---

### 4. Finding the Exploit  
Through experimenting, we discovered that the following **malformed JSON** caused a crash in **Python’s JSON parser**, but **not in Ruby**:  

```json
{
  "key": "\x80"
}
```

This caused an **exception in Python**, revealing the **flag**.

---

## Flag  
```plaintext
swampCTF{1nt3r0p3r4b1l1ty_p4r4m_p0llut10n_x7q9z3882e}
```

---

## Tools & Techniques Used  
- **Source Code Review** – Understanding the **backend.py** and **server.rb** logic.  
- **Parameter Pollution** – Exploiting how **multiple parameters are handled** in URLs.  
- **JSON Parsing Quirks** – Using **non-UTF8 characters (`\x80`)** to crash Python’s JSON parser.  


---

🏆 **Final Flag:** `swampCTF{1nt3r0p3r4b1l1ty_p4r4m_p0llut10n_x7q9z3882e}`
