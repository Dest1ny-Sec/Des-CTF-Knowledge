---
title: "🧩 CTF Challenge Writeup"
contest: "Platform_ picoCTF 2025 (picoMini by CMU-Africa)  "
year: "2025"
difficulty: "medium"
vuln_type: "pwn"
tags:
  - "Web"
  - "Exploitation"
attack_chain: "yaml → echo \"cGljb0NURntjMDBrMWVfbTBuc3Rlcl9sMHZlc19jMDBraWVzX0IzQUQ5NEMyfQ%3D%3D\" | base64 -d"
key_payload: "CTF{c00k1e_m0nster_l0ves_c00kies_B3AD94C2}"
one_liner: "🧩 CTF Challenge Writeup"
lesson: "|"
quality: "medium"
full_path: "Platform_ picoCTF 2025 (picoMini by CMU-Africa)  -🧩 CTF Challenge Writeup.full.md"
meta_path: "Platform_ picoCTF 2025 (picoMini by CMU-Africa)  -🧩 CTF Challenge Writeup.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "🧩 CTF Challenge Writeup"
category: "pwn"
subcategory: "pwn"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 4
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/amyy45/CTF-Writeups/blob/main/CTFs/Web Exploitation/cookie_monster.md"
wp_author: "amyy45"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（amyy45-ctf）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: amyy45-ctf"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# 🧩 CTF Challenge Writeup

# 🧩 CTF Challenge Writeup  
**Challenge Name:** Cookie Monster Secret Recipe  
**Category:** Web Exploitation  
**Difficulty:** Easy  
**Platform:** picoCTF 2025 (picoMini by CMU-Africa)  
**Author:** BRHANE GIDAY and PRINCE NIYONSHUTI N.  
**Date:** 19-01-26  

---

## 🔍 1. Challenge Description
The challenge presents a simple web page themed around the Cookie Monster.  
According to the description, the Cookie Monster has hidden his **top-secret cookie recipe** somewhere on the website.

A provided hint mentions that **web browsers have tools that allow inspection of things not directly visible**, strongly suggesting client-side analysis rather than server-side exploitation.

The objective is to locate the hidden secret (flag).

---

## 🧠 2. Initial Thoughts / Approach
Given:
- **Web Exploitation** category
- **Easy** difficulty
- Explicit hint about browser tools

The likely attack surface includes:
- Cookies
- Local Storage / Session Storage
- Client-side JavaScript or HTML comments

The challenge name strongly hints that the secret is stored in **cookies**.

---

## 🛠️ 3. Steps to Solve

### 3.1 Open the Challenge Instance
The provided link launches a web application instance in the browser.
### 3.2 Open Browser Developer Tools
Using the browser’s developer tools:
- Chrome / Edge: `F12` or `Ctrl + Shift + I`
- Firefox: `F12`

Navigate to the **Application** (Chrome) or **Storage** (Firefox) tab.
### 3.3 Inspect Cookies
Under the **Cookies** section for the challenge domain, a suspicious cookie value was found.

The cookie value appeared encoded and looked similar to Base64, but also contained URL-encoded characters:

```yaml
Gljb0NURntjMDBrMWVfbTBuc3Rlcl9sMHZlc19jMDBraWVzX0IzQUQ5NEMyfQ%3D%3D
```
### 3.4 Decode the Cookie Value
First, the value was Base64-decoded directly:
```bash
echo "cGljb0NURntjMDBrMWVfbTBuc3Rlcl9sMHZlc19jMDBraWVzX0IzQUQ5NEMyfQ%3D%3D" | base64 -d
```
Output:
```bash
picoCTF{c00k1e_m0nster_l0ves_c00kies_B3AD94C2}
base64: invalid input
```
The warning occurs because:
- %3D%3D is URL-encoded ==
- Base64 decoding still succeeds for the valid portion

For a clean decode, URL-decoding first removes the warning:
```bash
echo "cGljb0NURntjMDBrMWVfbTBuc3Rlcl9sMHZlc19jMDBraWVzX0IzQUQ5NEMyfQ==" | base64 -d

---
## 🧩  4. Final Flag 
```bash
picoCTF{c00k1e_m0nster_l0ves_c00kies_B3AD94C2}
```

---
## 📚 5. Key Learnings
- Sensitive data stored in cookies is not secure
- Cookies may be URL-encoded and Base64-encoded
- Browser developer tools are essential for web security testing
- Client-side storage should never be trusted for secrets
- Encoding ≠ encryption

---
## 🚀 6. Improvements for Next Time
- Always inspect cookies early in web challenges
- Remember to URL-decode before Base64-decoding
- Check Local Storage and Session Storage alongside cookies
- Do not overcomplicate easy web challenges
- Build a quick checklist for client-side inspection

---
## 🔗 7. References
- OWASP: Web Storage Security Risks
- MDN Web Docs: HTTP Cookies
- picoCTF Web Exploitation Challenges
- PayloadsAllTheThings – Client-Side Web Attacks