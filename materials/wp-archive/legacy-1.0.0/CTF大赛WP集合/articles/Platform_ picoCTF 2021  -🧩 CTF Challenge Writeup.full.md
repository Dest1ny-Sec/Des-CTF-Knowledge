---
title: "🧩 CTF Challenge Writeup"
contest: "Platform_ picoCTF 2021  "
year: "2021"
difficulty: "medium"
vuln_type: "web_rce"
tags:
  - "Web"
  - "Exploitation"
attack_chain: "html → curl -I http://wily-courier.picoctf.net:63304/"
key_payload: "curl
Open a terminal and run: / CTF{r3j3ct_th3_du4l1ty_8b13f07}"
one_liner: "🧩 CTF Challenge Writeup"
lesson: "|"
quality: "medium"
full_path: "Platform_ picoCTF 2021  -🧩 CTF Challenge Writeup.full.md"
meta_path: "Platform_ picoCTF 2021  -🧩 CTF Challenge Writeup.meta.md"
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
wp_url: "https://github.com/amyy45/CTF-Writeups/blob/main/CTFs/Web Exploitation/get_aHead.md"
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
**Challenge Name:** GET aHEAD  
**Category:** Web Exploitation  
**Difficulty:** Easy  
**Platform:** picoCTF 2021  
**Author:** MADSTACKS  
**Date:** 20-02-26  

---

## 🔍 1. Challenge Description

The challenge presents a website with the following description:

> *"Find the flag being held on this server to get ahead of the competition"*

A single webpage is provided with two buttons — **"Choose Red"** (GET) and **"Choose Blue"** (POST).  
The challenge name **GET aHEAD** strongly hints at using the **HEAD** HTTP method, which is neither GET nor POST.

---

## 🧠 2. Initial Thoughts / Approach

Given:
- **Web Exploitation** category  
- **Easy** difficulty  
- The title pun: **GET aHEAD** → `HEAD` HTTP method

Key observations:
- The page source (visible in DevTools) shows two forms — one using `method="GET"` and one using `method="POST"`
- HTTP has more methods beyond GET and POST — `HEAD` returns only response **headers**, no body
- The flag is likely embedded in the HTTP response **headers** when a HEAD request is made
- No brute force or injection required — just the right HTTP method

The intended approach is to **send a HEAD request** to the server and inspect the response headers.

---

## 🛠️ 3. Steps to Solve

### 3.1 Inspect the Page Source
Opening DevTools (F12) and inspecting the HTML reveals two forms:

```html
<!-- Red panel -->
<form action="index.php" method="GET">
  <input type="submit" value="Choose Red">
</form>

<!-- Blue panel -->
<form action="index.php" method="POST">
  <input type="submit" value="Choose Blue">
</form>
```

This confirms that GET and POST are both covered — but **HEAD** is not used by either button.

### 3.2 Send a HEAD Request Using curl
Open a terminal and run:

```bash
curl -I http://wily-courier.picoctf.net:63304/
```

The `-I` flag tells curl to send a **HEAD** request, which fetches only the HTTP response headers.

### 3.3 Read the Response Headers
The terminal output looks like this:

```txt
HTTP/1.1 200 OK
Date: Fri, 20 Feb 2026 10:45:01 GMT
Server: Apache/2.4.38 (Debian)
X-Powered-By: PHP/7.2.34
flag: picoCTF{r3j3ct_th3_du4l1ty_8b13f07}
Content-Type: text/html; charset=UTF-8
```

The flag is right there in the **`flag:`** response header! ✅

---

## 🧩 4. Final Flag

```
picoCTF{r3j3ct_th3_du4l1ty_8b13f07}
```

---

## 📚 5. Key Learnings

- HTTP has many methods beyond GET and POST — including **HEAD, PUT, DELETE, OPTIONS, PATCH**
- The **HEAD** method returns only response headers, with no response body — useful for checking metadata
- Servers can embed sensitive information inside **custom HTTP response headers**
- Challenge names and wordplay are valuable hints — "GET aHEAD" = use HEAD method
- Browser DevTools and `curl` are essential tools for web exploitation challenges
- Security through obscurity (hiding flags in headers) is not a reliable defense

---

## 🚀 6. Improvements for Next Time

- Always pay attention to the **challenge name** — it often hints at the solution
- Check HTTP response headers early when exploring web challenges
- Use `curl -I` or `curl -v` to quickly inspect headers without a browser
- Explore all HTTP methods (GET, POST, HEAD, OPTIONS, PUT, DELETE) when a web challenge seems stuck
- Use browser DevTools → Network tab → inspect response headers for every request

---

## 🔗 7. References

- [MDN Web Docs – HTTP Methods](https://developer.mozilla.org/en-US/docs/Web/HTTP/Methods)
- [MDN Web Docs – HEAD Method](https://developer.mozilla.org/en-US/docs/Web/HTTP/Methods/HEAD)
- [curl Documentation – `-I` flag](https://curl.se/docs/manpage.html)
- [OWASP – Information Exposure Through HTTP Headers](https://owasp.org/www-community/attacks/HTTP_Response_Splitting)
- [picoCTF Web Exploitation Challenges](https://picoctf.org)