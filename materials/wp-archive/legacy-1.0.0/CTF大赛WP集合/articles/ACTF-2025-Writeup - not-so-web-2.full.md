---
title: "Writeup - not-so-web-2"
contest: "ACTF-2025"
year: "2025"
difficulty: "medium"
vuln_type: "pwn_heap"
attack_chain: "try: → if payload:"
key_payload: "|"
one_liner: "Writeup - not-so-web-2"
lesson: "|"
quality: "medium"
full_path: "ACTF-2025-Writeup - not-so-web-2.full.md"
meta_path: "ACTF-2025-Writeup - not-so-web-2.meta.md"
images_removed: true
images_removed_count: 1
schema_version: "v3.1.0-GitHub-Import"
summary: "Writeup - not-so-web-2"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 2
images_count: 1
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/team-s2/ACTF-2025/blob/main/web/not-so-web-2/WRITEUP.md"
wp_author: "team-s2"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（ACTF-2025）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: ACTF-2025"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Writeup - not-so-web-2

# Writeup - not-so-web-2

## Unintended Solution

As discussed in challenge-1, the cookie verification part in this challenge shoud be robust and safe. However, I just made a really stupid mistake that turn this cookie to a joke.

```py
    try:
        PKCS1_v1_5.new(public_key).verify(msg_hash, sig)
        valid = True
        # valid = PKCS1_v1_5.new(public_key).verify(msg_hash, sig)
    except (ValueError, TypeError):
        valid = False
```

That is, once your signature does not raise any exception, you get a `valid = True`.
Goddamn I should be more careful when using AI to help write crypto stuffs T.T

> the interesting part is that, if you don't audit the code carefully, you may miss this obvious error.

After the logging as admin, the SSTI part is a little different compared to the first challenge, along with some simple checks.

```py
    if payload:
        for char in payload:
            if char in "'_#&;":
                abort(403)
                return
```

Searching online or use tool like [fenjing](https://github.com/Marven11/Fenjing/tree/main) to achieve RCE.

## Intended Solution

Assume that the cookie is correctly designed, player should get confused when auditing the code. So, where is the bug?

The answer is about the HTTPS (yeah, why first challenge use HTTP but this one use HTTPS?).

For example, use HTTP to access the site will get something like:

![https](./https-http.png)

OK wait, nginx/1.11.13, what an ancient version.

Then you may already know what's wrong here, the vulnerable part is about the nginx not about the application. The ultimate nightmare: [heartbleeding CVE-2014-0160](https://www.heartbleed.com/).

For example, using PoC like this [one](https://github.com/vulhub/vulhub/tree/master/openssl/CVE-2014-0160), you can get out-of-bounds heap read to leak server data. While the intended solution is exploiting this vulnerability to leak the real admin password.