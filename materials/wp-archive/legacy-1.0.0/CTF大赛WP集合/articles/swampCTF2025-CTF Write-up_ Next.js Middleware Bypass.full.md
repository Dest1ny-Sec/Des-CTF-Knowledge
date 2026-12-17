---
title: "CTF Write-up: Next.js Middleware Bypass"
contest: "swampCTF2025"
year: "2025"
difficulty: "medium"
vuln_type: "web_rce"
attack_chain: "plaintext → http"
key_payload: "CTF{b3w4r3_th3_m1ddl3w4r3}"
one_liner: "CTF Write-up: Next.js Middleware Bypass"
lesson: "|"
quality: "medium"
full_path: "swampCTF2025-CTF Write-up_ Next.js Middleware Bypass.full.md"
meta_path: "swampCTF2025-CTF Write-up_ Next.js Middleware Bypass.meta.md"
images_removed: true
images_removed_count: 1
schema_version: "v3.1.0-GitHub-Import"
summary: "CTF Write-up: Next.js Middleware Bypass"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 5
images_count: 1
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/MaaSecLab/CTF-Writeups/blob/main/swampCTF2025/WEB/SlowAPI/README.md"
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

# CTF Write-up: Next.js Middleware Bypass


# CTF Write-up: Next.js Middleware Bypass  

## Challenge Description  
> *The Gator Research Institute asked me to develop an app for them. I've been hearing a lot of hullabaloo recently about Next.js, so I decided to make my app inspired by their code. Can you see if you can access the flag?*  
> *Authentication hasn't been implemented yet, so you'll need to find a way around it.*  

### Target  
- **Website**  

---

## Solution  

### 1. Exploring the Website  
The website contains **three pages**:  
- **Home**  
- **Login**  
- **Secret Flag**  

On the **Secret Flag Page**, we find this **hint**:  
> *"Hint: Only swamp creatures can access this page. Maybe there's a way to convince the API that you're a server-side middleware process..."*  

This suggests a **Middleware Authorization Bypass vulnerability**.

---

### 2. Analyzing Network Requests  
Checking the **developer console**, we see this **error message**:  
```plaintext
GET http://backend:8000/api/protected/flag net::ERR_NAME_NOT_RESOLVED
```  
This means the webpage is trying to connect to a local `backend:8000` server, but our browser **cannot resolve it**.

---

### 3. Intercepting the Request with Burp Suite  
Using **Burp Suite**, we capture the **GET request** to `/api/protected/flag`. 
![Request](request.png) 
The server attempts a request to `backend:8000`, which **does not work for us**.  

We modify the **Host Header** to redirect the request to the actual challenge server:  
```http
Host: chals.swampctf.com:43611
```  

After doing this, we get the following response:  
```json
{
  "message": "Unauthorized. Only swamp creatures allowed!"
}
```  
This confirms that the request is reaching the **correct backend**, but **authorization is still blocking us**.

---

### 4. Exploiting Middleware Authorization Bypass  
Based on the **hint**, we suspect that **Next.js middleware** is verifying whether the request is coming from a server process.  
A **bypass technique** is adding the `X-Middleware-Subrequest` header.  

We modify the request by adding:  
```http
X-Middleware-Subrequest: random
```  
After sending the request, **authorization is bypassed**, and we receive the **flag**.

---

## Flag  
```plaintext
swampCTF{b3w4r3_th3_m1ddl3w4r3}
```

---

## Tools & Techniques Used  
- **Developer Console** – Identified network errors and backend connection issues.  
- **Burp Suite** – Intercepted and modified API requests.  


---

🏆 **Final Flag:** `swampCTF{b3w4r3_th3_m1ddl3w4r3}`
