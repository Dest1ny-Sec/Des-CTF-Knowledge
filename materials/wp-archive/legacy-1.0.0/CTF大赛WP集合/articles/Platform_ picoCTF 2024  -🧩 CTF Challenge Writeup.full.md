---
title: "🧩 CTF Challenge Writeup"
contest: "Platform_ picoCTF 2024  "
year: "2024"
difficulty: "medium"
vuln_type: "reverse_obfuscation"
tags:
  - "Web"
  - "Exploitation"
attack_chain: "html → js"
key_payload: "CTF{p@g3_turn3r_0c0d211f}"
one_liner: "🧩 CTF Challenge Writeup"
lesson: "|"
quality: "medium"
full_path: "Platform_ picoCTF 2024  -🧩 CTF Challenge Writeup.full.md"
meta_path: "Platform_ picoCTF 2024  -🧩 CTF Challenge Writeup.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "🧩 CTF Challenge Writeup"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 4
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/amyy45/CTF-Writeups/blob/main/CTFs/Web Exploitation/Bookmarklet.md"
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
**Challenge Name:** Bookmarklet  
**Category:** Web Exploitation  
**Difficulty:** Easy  
**Platform:** picoCTF 2024  
**Author:** Jeffery John  
**Date:** 28-01-26  

---

## 🔍 1. Challenge Description

The challenge presents a simple web page with the following description:

> *“Why search for the flag when I can make a bookmarklet to print it for me?”*  

The page provides a link to browse a website and asks the user to **find the flag**.  
A visible hint suggests the use of a **bookmarklet**, which is a browser bookmark that executes JavaScript code in the context of the currently open page.

This immediately implies that:
- The flag is already present **client-side**
- The solution does **not** require server-side exploitation
- JavaScript execution in the browser is the intended attack vector

---

## 🧠 2. Initial Thoughts / Approach

Given:
- **Web Exploitation** category  
- **Easy** difficulty  
- Explicit mention of a **bookmarklet**

Key observations:
- Bookmarklets execute JavaScript with access to the page’s DOM
- Any sensitive data stored in JavaScript variables or HTML can be accessed
- Client-side obfuscation does **not** provide real security

The goal is therefore to **inspect the page source**, locate the bookmarklet code, and execute it correctly to reveal the flag.

---

## 🛠️ 3. Steps to Solve

### 3.1 Launch the Challenge Instance
Click the **“Browse here”** link to open the challenge webpage.
### 3.2 Inspect the Page Source
Open **Developer Tools** (`Ctrl + Shift + I`) and inspect the HTML.

Inside the page, a `<textarea>` element with the ID `bookmarkletCode` is found:

```html
<textarea id="bookmarkletCode" readonly>
javascript:(function() {
  var encryptedFlag = "àÒÆÞ!È¬ëÛÉÖ  ÔÛåÛÑ¢Ô  Ô Ç¡ ¥Îí";
  var key = "picoctf";
  var decryptedFlag = "";
  for (var i = 0; i < encryptedFlag.length; i++) {
    decryptedFlag += String.fromCharCode(
      (encryptedFlag.charCodeAt(i)
      - key.charCodeAt(i % key.length)
      + 256) % 256
    );
  }
  alert(decryptedFlag);
})();
</textarea>
```
This confirms:
- The flag is encrypted client-side
- A simple repeating-key cipher is used
- The key is clearly visible: picoctf
### 3.3 Initial Decryption Attempt
Running the decryption logic manually or copying the encrypted string into the console results in garbled output due to character encoding corruption.

This occurs because:
- The encrypted string contains raw byte values
- Copy-pasting visually alters the byte sequence
- The decryption logic remains correct, but the input is no longer valid
### 3.4 Correct Execution Method (Core Exploit)
Instead of copying the encrypted string manually, the bookmarklet code must be extracted directly from the DOM to preserve the original byte values.

In the browser console, the following commands are executed:
```js
let code = document.getElementById("bookmarkletCode").value;
eval(code.replace(/^javascript:/, ""));
```
This:
- Reads the original bookmarklet code from the page
- Removes the javascript: prefix
- Executes the code exactly as intended
### 3.5 Flag Reveal
Executing the code triggers an alert displaying the decrypted flag:
```text
picoCTF{p@g3_turn3r_0c0d211f}
```

---
## 🧩  4. Final Flag 
```bash
picoCTF{p@g3_turn3r_0c0d211f}
```

---
## 📚 5. Key Learnings
- Bookmarklets execute JavaScript with full access to the page context
- Client-side encryption provides no real protection if keys are exposed
- Copy-pasting obfuscated strings can corrupt byte-level data
- Always extract sensitive client-side data programmatically
- DOM inspection is a critical skill for web exploitation challenges

---
## 🚀 6. Improvements for Next Time
- Avoid manually copying encrypted or obfuscated data
- Prefer DOM-based extraction (element.value, innerText)
- Be cautious of encoding issues when working with JavaScript strings
- Treat client-side logic as fully attacker-controlled
- Recognize when execution is more important than analysis

---
## 🔗 7. References
- OWASP Top 10 – Sensitive Data Exposure
- MDN Web Docs – Bookmarklets
- MDN Web Docs – JavaScript eval()
- picoCTF Web Exploitation Challenges