---
title: "SecLeaf Q2 CTF 2026 — Web Challenge Write-up"
contest: "SecLeaf-CTF-2026"
year: "2026"
difficulty: "medium"
vuln_type: "pwn_rop"
attack_chain: "curl -I https://s3.secleaf.tech/ → aws s3 ls s3://s3.secleaf.tech --no-sign-request"
key_payload: "curl -I https://s3.secleaf.tech/"
one_liner: "SecLeaf Q2 CTF 2026 — Web Challenge Write-up"
lesson: "`robots.txt` is publicly accessible by design. Never store secrets, tokens, or developer notes in it. The flag name says it all — **robots shouldn't talk**."
quality: "medium"
full_path: "SecLeaf-CTF-2026-SecLeaf Q2 CTF 2026 — Web Challenge Write-up.full.md"
meta_path: "SecLeaf-CTF-2026-SecLeaf Q2 CTF 2026 — Web Challenge Write-up.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "SecLeaf Q2 CTF 2026 — Web Challenge Write-up"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 6
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/N4P1x/Writeups/blob/main/SecLeaf-CTF-2026/web/Hidden_panel Writeup.md"
wp_author: "N4P1x"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（N4P1x-Writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: N4P1x-Writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# SecLeaf Q2 CTF 2026 — Web Challenge Write-up



---

# SecLeaf Q2 CTF 2026 — Web Challenge Write-up

**Author:** N4P1

## Challenge

> We discovered a partially exposed internal web portal during reconnaissance. Developers claimed sensitive endpoints were "properly hidden." Can you discover what was left behind?

**URL:** `https://s3.secleaf.tech/` **Flag format:** `SecLeaf{}`

---

## Reconnaissance

The challenge hinted at a web portal with hidden endpoints. First step was basic HTTP recon:

```bash
curl -I https://s3.secleaf.tech/
```

The response confirmed the site was live (HTTP 200), served HTML, and was behind Cloudflare. Notably, despite the `s3.` subdomain suggesting an AWS S3 bucket, checking confirmed it was not:

```bash
aws s3 ls s3://s3.secleaf.tech --no-sign-request
# ERROR: NoSuchBucket
```

---

## Checking robots.txt

A standard recon step is checking `robots.txt`, which instructs web crawlers which paths to avoid — but developers sometimes expose sensitive information here:

```bash
curl https://s3.secleaf.tech/robots.txt
```

The file revealed three disallowed paths:

```
Disallow: /admin/
Disallow: /backup/
Disallow: /panel-final/
```

And a developer comment left behind by mistake:

```
# temporary developer note:
# SecLeaf{r0b0ts_sh0uldnt_t4lk}
```

---

## Flag

```
SecLeaf{r0b0ts_sh0uldnt_t4lk}
```

---

## Lesson Learned

`robots.txt` is publicly accessible by design. Never store secrets, tokens, or developer notes in it. The flag name says it all — **robots shouldn't talk**.

---

