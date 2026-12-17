---
title: "True CTF Love"
contest: "CIT-CTF-2025"
year: "2025"
difficulty: "medium"
vuln_type: "crypto_hash"
attack_chain: "b=V293LCB3aGF0IGEgYmVhdXRpZnVsIGxpdHRsZSBwb2VtLiBJIGFsbW9zdCBzaGVkI → Wow, what a beautiful little poem. I almost shed a tear reading that. Hopefully you learned more about email headers. But seriously, it gets me wondering... do you love CTFs as much as they do?"
key_payload: "|"
one_liner: "True CTF Love"
lesson: "|"
quality: "medium"
full_path: "CIT-CTF-2025-True CTF Love.full.md"
meta_path: "CIT-CTF-2025-True CTF Love.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "True CTF Love"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 2
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/ctf-cit/CIT-CTF-2025/blob/main/forensics/true_ctf_love/true_ctf_love.md"
wp_author: "ctf-cit"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（CIT-CTF-2025）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: CIT-CTF-2025"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# True CTF Love

# True CTF Love

I got this strange email from another CTF participant not too long ago. I am just not sure what they mean by this...

Do you love CTFs as much as they do?

**SHA256:** `07cb654ce87444f158a52228848eb4eb501738913dfca44a2f227fb73ee9ed4b`

### Solution

Upon opening the challenge `.eml` file, the flag is hidden in the DKIM-Signature portion of the email header, Base64 encoded to match the actual DKIM-Signature of the email.

```
b=V293LCB3aGF0IGEgYmVhdXRpZnVsIGxpdHRsZSBwb2VtLiBJIGFsbW9zdCBzaGVkI
	 GEgdGVhciByZWFkaW5nIHRoYXQuIEhvcGVmdWxseSB5b3UgbGVhcm5lZCBtb3JlIGFi
	 b3V0IGVtYWlsIGhlYWRlcnMuIEJ1dCBzZXJpb3VzbHksIGl0IGdldHMgbWUgd29uZGV
	 yaW5nLi4uIGRvIHlvdSBsb3ZlIENURnMgYXMgbXVjaCBhcyB0aGV5IGRvPwoKQ0lUe2
	 lfbDB2M19jdGYkX3QwMH0=
```

Once it is Base64 decoded, you get this:

```
Wow, what a beautiful little poem. I almost shed a tear reading that. Hopefully you learned more about email headers. But seriously, it gets me wondering... do you love CTFs as much as they do?

CIT{i_l0v3_ctf$_t00}
```

## Flag

> `CIT{i_l0v3_ctf$_t00}`