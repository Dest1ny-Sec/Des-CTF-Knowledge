---
title: "Password is \"userpass\""
contest: "Huntress CTF 2024"
year: "2024"
difficulty: "medium"
vuln_type: "pwn"
attack_chain: "Connect with: → /home/finder/flag.txt"
key_payload: "flag{63a10f0440218364424b20f9ddf6ad39}"
one_liner: "Password is \"userpass\""
lesson: "|"
quality: "medium"
full_path: "Huntress CTF 2024-Password is _userpass.full.md"
meta_path: "Huntress CTF 2024-Password is _userpass.meta.md"
images_removed: true
images_removed_count: 4
schema_version: "v3.1.0-GitHub-Import"
summary: "Password is \"userpass\""
category: "pwn"
subcategory: "pwn"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 10
images_count: 4
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/sp34rh34d/CTF-writeups/blob/main/Huntress CTF 2024/Finders Fee/readme.md"
wp_author: "sp34rh34d"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（sp34rh34d-CTF-writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: sp34rh34d-CTF-writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Password is "userpass"

## Name: Finder Fee
#### Author: @JohnHammond
#### Category: Warmups
#### Difficulty: N/D
#### Description: You gotta make sure the people who find stuff for you are rewarded well! Escalate your privileges and uncover the flag.txt in the finder user's home directory.

## Procedure
We have a remote intance, and the chall gives us the creds for ssh 
```
Connect with:

# Password is "userpass"
ssh -p 30919 user@challenge.ctf.games
```
the flag.txt file is storage at ```/home/finder/flag.txt```, we need to find the way to escalate privileges and read the flag. I have started to enumerate the machine looking for an interesting binary file that allows us to do the privalege escalation. use the command ```find / -perm /4000 -type f 2>/dev/null```

![image](https://github.com/user-attachments/assets/cbd82819-629d-4116-863e-4604802421a1)

After check every single bin in the list, no luck :(

I have checked the file ```/etc/group``` and i saw the group ```finder```.

![image](https://github.com/user-attachments/assets/05eb2b47-62e1-4e37-9dd2-1f79f12025f0)

I did enumeration again but looking for any finder binary with command ```find / -group finder 2>/dev/null```

![image](https://github.com/user-attachments/assets/e8937dfa-0b21-42c2-aa99-3498301de356)

interesting binary file ```/usr/bin/find``` and the flag is under finder user, so this is our binary, find binary allows us to run any command as arg, so we can try to read the flag content using ```/usr/bin/find```, run the following command ```find /home/finder -name flag.txt -exec cat {} \; 2>/dev/null```

![image](https://github.com/user-attachments/assets/1e32e387-f5f9-4aa3-8477-d71bdb1c808d)

flag ```flag{63a10f0440218364424b20f9ddf6ad39}```
