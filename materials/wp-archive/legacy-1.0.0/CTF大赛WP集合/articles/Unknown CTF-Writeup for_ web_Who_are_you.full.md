---
title: "Writeup for: web_Who_are_you?"
contest: "Unknown CTF"
year: "2018"
difficulty: "medium"
vuln_type: "web"
attack_chain: "http → http"
key_payload: "|"
one_liner: "Writeup for: web_Who_are_you?"
lesson: "|"
quality: "medium"
full_path: "Unknown CTF-Writeup for_ web_Who_are_you.full.md"
meta_path: "Unknown CTF-Writeup for_ web_Who_are_you.meta.md"
images_removed: true
images_removed_count: 7
schema_version: "v3.1.0-GitHub-Import"
summary: "Writeup for: web_Who_are_you?"
category: "web"
subcategory: "web"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 6
images_count: 7
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/V3innn/ctf-writeups/blob/main/picoCTF/web/Who_are_you/README.md"
wp_author: "V3innn"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（V3innn-ctf）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: V3innn-ctf"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Writeup for: web_Who_are_you?

# Writeup for: web_Who_are_you?

This is an easy web explotation challenge

## First look at the site's page
![Alt Text](img/first_site's_pic.png)

We see that it wants to use the "official PicoBrowser", so will use Burp Suite to modiy the User-Agent to: 
  ```http
  User-Agent: PicoBrowser
```

- Then, it needed information from pico's site, with a little search we found that we can add add the Referer header
to do it for us
 ```http
 Referer: mercury.picoctf.net:1270
 ```
 ![Alt Text](img/second_phase.png)

Next, it mentioned that the site only worked from 2018 and earlier, so how will do this???
Again the same thing, searching and searching...
So we added the Date header
```http
Date: Mon, 21 Feb 2018 12:34:56 GMT
  ```
  ![Alt Text](img/third_phase.png)

Following that, it expressed distrust, so we included DNT (Do Not Track header): 
  ```http
  DNT: 1
  ```
  ![Alt Text](img/fourth_phase.png)

Subsequently, it stated that it only accepts requests from Sweden. We searched on Google to find some public Swedish IPs and added the X-Forwarded-For header, to achieve this 
  ```http
  X-Forwarded-For: 102.177.146.0
  ```
  ![Alt Text](img/fifth_phase.png)

Lastly, it noted that we are in Sweden but don't speak Swedish, so we changed the Accept-Language to: 
  ```http
  Accept-Language: sv-sv,en;q=0.5
  ```

## And finally, we obtained the flag! :)

![Alt Text](img/final_step_and_got_the_flag.png)
![Alt Text](img/flag_into_browser1.png)

