---
title: "CTF Write-up: Translation"
contest: "swampCTF2025"
year: "2025"
difficulty: "medium"
vuln_type: "misc_esolang"
attack_chain: "plaintext"
key_payload: "CTF{Whit30ut_W0rk5_W0nd3r5}"
one_liner: "CTF Write-up: Translation"
lesson: "|"
quality: "medium"
full_path: "swampCTF2025-CTF Write-up_ Translation.full.md"
meta_path: "swampCTF2025-CTF Write-up_ Translation.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "CTF Write-up: Translation"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 1
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/MaaSecLab/CTF-Writeups/blob/main/swampCTF2025/MISC/Lost_In_Translation/README.md"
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

# CTF Write-up: Translation


# CTF Write-up: Translation  

## Challenge Description  
> *We found this program which we know has a flag somewhere, but nothing we've tried has been able to extract it. Can you figure it out?*  

### Running the Program  
The provided JavaScript program can be run using **NodeJS** (recommended version: 18.17.1 or higher).  

### Provided Files  
- `Translation.zip` containing:  
  - `challenge.js`  
  - `package.json`  
  - `package-lock.json`  

---

## Solution  

### 1. Analyzing the Code  


At first glance, the code seems normal, but **there are unusual whitespace patterns**, particularly in the indentation and spacing of certain lines. This suggests **the presence of hidden data using a whitespace-based cipher**.

---

### 2. Detecting a Whitespace Cipher  
Since the code structure looked suspicious, we suspected it might use the **Whitespace esoteric programming language** or a similar encoding technique.  

To confirm this, we used **dCode’s Whitespace decoder**:  

🔗 **Tool:** [dCode Whitespace Decoder](https://www.dcode.fr/whitespace-language)

By pasting the entire file into the decoder, we extracted the hidden message embedded in the whitespace characters.

---

### 3. Extracting the Flag  
Decoding the whitespace content revealed the flag:  

```plaintext
swampCTF{Whit30ut_W0rk5_W0nd3r5}
```

---

## Tools Used  
- **Whitespace Decoder (dCode)** – Extracting hidden characters  
- **Node.js** – Running and inspecting the script  
- **Text Editors (VSCode, Sublime Text)** – Viewing invisible whitespace  

---

🏆 **Flag:** `swampCTF{Whit30ut_W0rk5_W0nd3r5}`  
