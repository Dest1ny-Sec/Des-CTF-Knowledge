---
title: "🧩 CTF Challenge Writeup"
contest: "Platform_ picoCTF 2022  "
year: "2022"
difficulty: "medium"
vuln_type: "web_rce"
tags:
  - "Web"
  - "Exploitation"
attack_chain: "js → css"
key_payload: "CTF{1nclu51v17y_1of2_
- From *script.js*: f7w_2of2_b8f4b022}"
one_liner: "🧩 CTF Challenge Writeup"
lesson: "|"
quality: "medium"
full_path: "Platform_ picoCTF 2022  -🧩 CTF Challenge Writeup.full.md"
meta_path: "Platform_ picoCTF 2022  -🧩 CTF Challenge Writeup.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "🧩 CTF Challenge Writeup"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 3
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/amyy45/CTF-Writeups/blob/main/CTFs/Web Exploitation/Includes.md"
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
**Challenge Name:** Includes  
**Category:** Web Exploitation  
**Difficulty:** Easy  
**Platform:** picoCTF 2022  
**Author:** LT 'SYREAL' JONES  
**Date:** 30-01-26  

---

## 🔍 1. Challenge Description

The challenge presents a simple webpage with the following prompt:

> *“Can you get the flag? Go to this website and see what you can discover.”*

The page displays a short article titled **“On Includes”** along with a button labeled **“Say hello”**.  
No visible flag is shown on the rendered page.

The challenge name **Includes** hints that the solution involves examining **included files** such as external JavaScript or CSS resources.

---

## 🧠 2. Initial Thoughts / Approach

Given:
- **Web Exploitation** category  
- **Easy** difficulty  
- The title **Includes**

Key observations:
- Modern web pages often load external JavaScript and CSS files
- These files are fully accessible to the client
- Flags are commonly hidden in comments inside included resources

The intended approach is therefore to **inspect externally included files** using browser developer tools.

---

## 🛠️ 3. Steps to Solve

### 3.1 Launch the Challenge Instance
Click the provided **website** link to open the webpage.

The page contains:
- Informational text about include directives
- A source reference to Wikipedia
- A button labeled **“Say hello”**

No suspicious content is visible initially.

### 3.2 Inspect Included Files
Open **Developer Tools** (`Ctrl + Shift + I`) and navigate to the **Sources** tab.

The following files are loaded:
- `(index)`
- `script.js`
- `style.css`

Both external files are inspected for hidden content.

### 3.3 Inspect JavaScript File
Opening `script.js` reveals the following code:

```js
function greetings()
{
    alert("This code is in a separate file!");
}

// f7w_2of2_b8f4b022}
```
This appears to be part of the flag, but not the complete value.

### 3.4 Inspect CSS File
Next, style.css is examined. Near the top of the file, a comment is found:
```css
/* picoCTF{1nclu51v17y_1of2_ */
```

This confirms:
- The flag is split across multiple included files
- Both parts must be combined to reconstruct the full flag

### 3.5 Reconstruct the Flag
Combining the fragments from both files:
- From *style.css*: picoCTF{1nclu51v17y_1of2_
- From *script.js*: f7w_2of2_b8f4b022}
Results in the complete flag.

---
## 🧩  4. Final Flag 
```bash
picoCTF{1nclu51v17y_1of2_f7w_2of2_b8f4b022}
```

---
## 📚 5. Key Learnings
- External JavaScript and CSS files are fully visible to users
- Sensitive data should never be stored client-side
- Flags can be split across multiple included resources
- Comments in source files are easily overlooked but critical
- Inspecting all loaded files is essential in web challenges

---
## 🚀 6. Improvements for Next Time
- Always inspect all included files early
- Check both JavaScript and CSS for hidden comments
- Look for partial flags that require reconstruction
- Treat client-side resources as attacker-controlled
- Follow challenge titles closely for hints

---
## 🔗 7. References
- MDN Web Docs – <script> tag
- MDN Web Docs – <link> and CSS files
- OWASP Top 10 – Sensitive Data Exposure
- picoCTF Web Exploitation Challenges