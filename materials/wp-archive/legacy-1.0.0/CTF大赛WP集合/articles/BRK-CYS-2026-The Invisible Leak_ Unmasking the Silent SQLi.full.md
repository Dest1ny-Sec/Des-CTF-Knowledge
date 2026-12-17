---
title: "The Invisible Leak: Unmasking the Silent SQLi"
contest: "BRK-CYS-2026"
year: "2026"
difficulty: "medium"
vuln_type: "web_sqli"
tags:
  - "Web"
  - "Exploitation"
  - "SQL"
  - "Injection"
attack_chain: "thon → thon → **The Decoy Table:** A `secrets` table contained a fake flag: `BRKCYS{Not_That_Easy_Try_Headers}`."
key_payload: "|"
one_liner: "The Invisible Leak: Unmasking the Silent SQLi"
lesson: "|"
quality: "medium"
full_path: "BRK-CYS-2026-The Invisible Leak_ Unmasking the Silent SQLi.full.md"
meta_path: "BRK-CYS-2026-The Invisible Leak_ Unmasking the Silent SQLi.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "The Invisible Leak: Unmasking the Silent SQLi"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 3
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/farouqshaheen/BRK-CYS-2026-CTF-Writeups/blob/main/The Invisible Leak/README.md"
wp_author: "farouqshaheen"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（BRK-CYS-2026）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: BRK-CYS-2026"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# The Invisible Leak: Unmasking the Silent SQLi

# The Invisible Leak: Unmasking the Silent SQLi

## 🧠 Challenge Information

*   **Category:** Web Exploitation / SQL Injection
*   **Difficulty:** Medium
*   **Author:** Farouq Shaheen
*   **Event:** BRK-CYS 2026 CTF

## 📖 Description

This README provides a detailed walkthrough of "**The Invisible Leak: Unmasking the Silent SQLi**" challenge from BRK-CYS 2026 CTF. It covers the reconnaissance, vulnerability analysis, exploitation steps, and the ultimate solution to retrieve the flag hidden within HTTP headers.

> "In the world of cybersecurity, what you see on your screen is just the surface. The truth always lies behind the protocols." — Farouq Shaheen

The challenge presents a website protected by encryption that prevents traditional error responses. While the system appears unfazed by standard attacks, a logic flaw in the gateway protocol leads to the leakage of system keys in places only visible to those who understand browser-server communication.

**Flag Format:** `BRKCYS{...}`

## 🕵️ Reconnaissance: Whispers in the Dark

The initial encounter revealed a Flask-based web application with a `/gate` endpoint. This endpoint accepts a JSON payload, suggesting a potential injection point. 

Upon inspecting the `app.py` source code, a classic SQL Injection vulnerability was identified in the `gate` function:

```python
query = f"SELECT log_msg FROM system_logs WHERE log_msg = \'{user_input}\'"
```

User input is directly concatenated into the SQL query without sanitization, allowing for manipulation of the database query.

## 💡 Vulnerability Analysis: The Illusion of Silence

The challenge employed several layers of deception to mislead attackers:

1.  **The Decoy Table:** A `secrets` table contained a fake flag: `BRKCYS{Not_That_Easy_Try_Headers}`.
2.  **The Automation Blocker:** The system monitored for keywords like `sleep`, `benchmark`, `substr`, `ascii`, `hex`, etc. Detecting these would trigger a `SECURITY_CRITICAL: Automated Tool Detected!` error.
3.  **The Unified Response:** The application always returned a generic JSON response: `{"status": "done", "msg": "System Response: [NULL]"}`, regardless of the query's success or failure.

The breakthrough came from analyzing the flag delivery mechanism in `app.py`:

```python
if len(results) > 1:
    res.headers['X-System-Critical-Key'] = 'BRKCYS{Header_Exploitation_Master_2026}'
    res.headers['Server-Internal-Status'] = 'Admin-Authenticated'
```

The true flag is hidden in the **HTTP Response Headers**, and it only appears if the SQL query returns more than one row.

## 💥 Exploitation: Triggering the Multi-Row Response

The `system_logs` table contains two default entries. By forcing the query to return all rows, we can satisfy the condition `len(results) > 1`.

### Steps to obtain the flag:

1.  **Identify the Injection Point:** The `payload` parameter in the `/gate` endpoint.
2.  **Craft the Payload:** Use `' OR 1=1 --` to force the query to return multiple rows.
3.  **Send the Request:** Make a POST request to `/gate` with the following JSON body:
    ```json
    {
      "payload": "' OR 1=1 --"
    }
    ```
4.  **Inspect HTTP Headers:** Look for the `X-System-Critical-Key` header in the response.

## 🏁 Solution: The Header’s Revelation

The vulnerability is a straightforward SQL Injection, but the challenge lies in identifying the unconventional data exfiltration channel (HTTP Headers).

**The actual flag is:** `BRKCYS{Header_Exploitation_Master_2026}`

## 💡 Key Concepts

*   **SQL Injection (SQLi):** Manipulating database queries through unsanitized user input.
*   **Blind SQL Injection:** Exploiting a database when the application doesn't return data or errors in the response body.
*   **HTTP Headers for Data Exfiltration:** Using non-standard HTTP headers to leak sensitive information.
*   **Red Herrings:** Deliberate distractions like decoy tables and fake flags.

## 💣 Takeaway

> True insight often lies not in what is explicitly shown, but in what is subtly hinted at or hidden. The most silent systems can be bypassed by understanding their underlying logic and leveraging unconventional channels. Remember: sometimes, the flag is in the headers.

## 📚 References

*   [1] SQL Injection (SQLi) - PortSwigger. [https://portswigger.net/web-security/sql-injection](https://portswigger.net/web-security/sql-injection)
*   [2] The Invisible Leak: Unmasking the Silent SQLi - Medium. [https://medium.com/@farouqshaheen2020/the-invisible-leak-unmasking-the-silent-sqli-78e94e197b46](https://medium.com/@farouqshaheen2020/the-invisible-leak-unmasking-the-silent-sqli-78e94e197b46)
