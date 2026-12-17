---
title: "CTF Write-up: Planetary Storage"
contest: "swampCTF2025"
year: "2025"
difficulty: "medium"
vuln_type: "pwn"
tags:
  - "Easy"
  - "Medium"
attack_chain: "strings *.ldb → json"
key_payload: "CTF{1pf5-b453d-d474b453}"
one_liner: "CTF Write-up: Planetary Storage"
lesson: "|"
quality: "medium"
full_path: "swampCTF2025-CTF Write-up_ Planetary Storage.full.md"
meta_path: "swampCTF2025-CTF Write-up_ Planetary Storage.meta.md"
images_removed: true
images_removed_count: 1
schema_version: "v3.1.0-GitHub-Import"
summary: "CTF Write-up: Planetary Storage"
category: "pwn"
subcategory: "pwn"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 4
images_count: 1
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/MaaSecLab/CTF-Writeups/blob/main/swampCTF2025/FORENSICS/Planetary_Storage/README.md"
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

# CTF Write-up: Planetary Storage

# CTF Write-up: Planetary Storage  

## Challenge Description  
> *My friend found this strange file while perusing his computer, but we can't read it. Can you figure out what it is and get the information from it?*  

> **Difficulty:** Easy/Medium  
> **The flag is in the standard format.**  

### Provided Files  
- `PlanetaryStorage.zip` → Contains **Database Lock Files**  

![Lock files](files.png "Database Lock Files")

---

## Solution  

### 1. Inspecting the Files  
Upon extracting the ZIP file, we find **.ldb** files, which are commonly used as **LevelDB database lock files**.  

### 2. Extracting Readable Data  
We run the `strings` command to search for readable text inside the `.ldb` files:  

```bash
strings *.ldb
```  

We observe **JSON structures** containing **Base64-encoded payloads**, such as:  

```json
"payload":"eyJrZXkiOiJcIjNhNDdiYmZiLTgyMmMtNDU1Mi04N2VjLTUyNTA4ZDk0OGJkOFwiIiwib3AiOiJQVVQiLCJ2YWx1ZSI6ImV5SmtZWFJoSWpwYklsUm9hWE1pTENKcGN5SXNJbUVpTENKeVpXUWlMQ0pvWlhKeWFXNW5JU0pkTENKcFpDSTZJbHdpTTJFME4ySmlabUl0T0RJeVl5MDBOVFV5TFRnM1pXTXROVEkxTURoa09UUTRZbVE0WENJaWZRPT0ifQ=="
```  

### 3. Decoding Base64 Data  
We **decode the "payload" field** using `base64`:  

```bash
echo "eyJrZXkiOiJcIjNhNDdiYmZiLTgyMmMtNDU1Mi04N2VjLTUyNTA4ZDk0OGJkOFwiIiwib3AiOiJQVVQiLCJ2YWx1ZSI6ImV5SmtZWFJoSWpwYklsUm9hWE1pTENKcGN5SXNJbUVpTENKeVpXUWlMQ0pvWlhKeWFXNW5JU0pkTENKcFpDSTZJbHdpTTJFME4ySmlabUl0T0RJeVl5MDBOVFV5TFRnM1pXTXROVEkxTURoa09UUTRZbVE0WENJaWZRPT0ifQ==" | base64 -d
```  

This reveals another **JSON structure** with a second **Base64-encoded "value" field**.  

### 4. Recursive Decoding  
We repeat the **Base64 decoding** process on the `"value"` field, using the same command.  

- Some decoded values contained **red herrings** (`"This is a red herring!"`).  
- Eventually, we uncover the **final flag**:  

```plaintext
swampCTF{1pf5-b453d-d474b453}
```

---

## Tools Used  
- **strings** (Extract readable text from binary files)  
- **base64** (Decode Base64-encoded data)  


---

🏆 **Flag:** `swampCTF{1pf5-b453d-d474b453}`  

