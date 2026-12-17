---
title: "Rewritten History"
contest: "2025"
year: "2025"
difficulty: "medium"
vuln_type: "web_rce"
attack_chain: "thon → thon → The developer made commit `b979fe3` that added the flag"
key_payload: "|"
one_liner: "Rewritten History"
lesson: "This challenge teaches an important security lesson: **Git never truly forgets**. Even when history is rewritten through:"
quality: "medium"
full_path: "2025-Rewritten History.full.md"
meta_path: "2025-Rewritten History.meta.md"
images_removed: true
images_removed_count: 5
schema_version: "v3.1.0-GitHub-Import"
summary: "Rewritten History"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 2
images_count: 5
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/ZebaLive/ctf-writeups/blob/main/docs/2025/martina-ctf/misc/rewritten-history/writeup.md"
wp_author: "ZebaLive"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（ZebaLive-ctf-writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: ZebaLive-ctf-writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Rewritten History

---
title: "Rewritten History - Mārtiņa-CTF 2025 Misc Challenge Writeup"
description: "Mārtiņa-CTF 2025 Rewritten History challenge writeup. Exploit Git history manipulation and analyze commit history to recover hidden flag."
ctf: "Mārtiņa-CTF 2025"
date: "2025"
category: misc
points: 256
flag_format: "MCTF25{...}"
author: "zeba"
tags:
  - Mārtiņa-CTF 2025
  - Misc
  - Git
  - Forensics
---
# Rewritten History

## Challenge Description

You can get the flag for free on this challenge!

Project is licenced under GNU LGPLv3, so source code must be provided :)

## Artifacts

- [`server.zip`](challenge/server.zip) - Contains a Python web server and Git repository

## Solution Overview

A simple Python web server with a `/api/flag` endpoint that serves the flag from an environment variable. The twist: the flag was hardcoded in an old Git commit that was later removed through history rewriting. Using `git reflog`, I recovered the original commit containing XOR-encoded flag data, decoded it, and extracted the flag.

## Solution

When I extracted the challenge files, I found a `server.zip` archive. After unzipping it, I saw a directory structure with a Git repository.

### Initial Exploration

First, I extracted the archive and looked at what we had:

![Initial exploration](images/step1.png)

I found:

- A `.git/` directory (this is key!)
- `main.py` - A Python HTTP server
- `static/` - Static web files

**Immediate thought**: The challenge name is "Rewritten History" and there's a Git repo. This has to be about Git history manipulation.

Let me look at the main code:

```python
import http.server
import os

PORT = 80
FLAG = os.environ.get("FLAG")

# ... server code ...

class Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/api/"):
            # ...
            if api_route == "flag":
                if not FLAG:
                    self.send_response(500)
                    self.end_headers()
                    self.wfile.write(b'{"error": "FLAG not set"}')
                    return

                self.send_response(200)
                self.send_header("Content-type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"flag": "' + FLAG.encode() + b'"}')
                return
```

So there's a `/api/flag` endpoint that returns the flag from an environment variable. But we don't have access to that environment variable—we only have the source code.

**Key insight**: The challenge says "you can get the flag for free" and mentions that source code must be provided. Plus the name is "Rewritten History"... this has to mean the flag was in the Git history somewhere but got removed.

### Checking the Git Log

Let's see what commits are in the repository:

![Git log output](images/step2.png)

**Interesting!** There's a commit titled "added flag to task" (40e377c). But when I looked at this commit with `git show 40e377c`, it only changed the current code to use `os.environ.get("FLAG")` instead of a hardcoded value. No actual flag there.

**This confirmed my suspicion**: The commit message says "added flag" but the current version doesn't have a hardcoded flag. This means the history was rewritten!

### The Breakthrough: Git Reflog

In Git, even when you rewrite history (through rebasing, amending, or resetting), the original commits aren't immediately deleted. They remain accessible through the **reflog** (reference log).

I ran:

![Git reflog output](images/step3.png)

**BINGO!** Look at entries HEAD@{2} and HEAD@{3}:

- `HEAD@{3}`: `b979fe3` - "added flag to task"
- `HEAD@{2}`: `reset: moving to HEAD~1`
- `HEAD@{1}`: `40e377c` - "added flag to task" (different commit hash!)

This shows exactly what happened:

1. The developer made commit `b979fe3` that added the flag
2. They realized they committed sensitive data (the flag!)
3. They used `git reset HEAD~1` to undo that commit
4. They created a new commit `40e377c` with the same message but without the hardcoded flag

The original commit `b979fe3` is still accessible through the reflog!

### Extracting the Flag

Now I just needed to look at what was in that original commit:

![Git show output](images/step4.png)

The commit showed this code:

```python
PORT = 8000
FLAG = [b for b in b"`strings`_proofed_xxp"]
FLAG_XOR = [45, 48, 32, 52, 91, 91, 28, 20, 9, 43, 47, 25, 1, 95, 17, 22, 59, 107, 20, 20, 13]
for i in range(len(FLAG_XOR)):
    FLAG[i] = FLAG_XOR[i % len(FLAG_XOR)] ^ FLAG[i]

print("FLAG:", bytes(FLAG).decode())
```

Perfect! The flag was stored as a byte array and then XOR-encoded. The developer probably thought removing this commit would hide the flag, but the reflog preserved it.

All I had to do was run the decoding logic:

![Flag decoding output](images/step5.png)

**Flag captured!**

## Flag

**Flag**: `MCTF25{git_kn0ws_4ll}`

## Key Takeaways

This challenge teaches an important security lesson: **Git never truly forgets**. Even when history is rewritten through:

- `git commit --amend`
- `git rebase`
- `git reset`

The original commits remain in the reflog (usually for 30-90 days by default). If you accidentally commit sensitive data like passwords, API keys, or flags:

1. **Don't just rewrite history** - the data is still there in the reflog
2. **Use `git filter-branch` or `BFG Repo-Cleaner`** to properly remove sensitive data
3. **Rotate the compromised secrets** - assume they've been exposed
4. **For public repos, consider the data permanently compromised** once pushed

---

[← Back to Mārtiņa-CTF 2025](../../README.md)
