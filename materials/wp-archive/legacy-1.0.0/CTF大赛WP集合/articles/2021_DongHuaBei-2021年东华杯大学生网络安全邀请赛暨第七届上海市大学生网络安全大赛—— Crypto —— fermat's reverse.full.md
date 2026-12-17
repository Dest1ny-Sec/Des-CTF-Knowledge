---
title: "2021年东华杯大学生网络安全邀请赛暨第七届上海市大学生网络安全大赛—— Crypto —— fermat's reverse"
contest: "2021_DongHuaBei"
year: "2021"
difficulty: "medium"
vuln_type: "crypto"
attack_chain: "thon"
key_payload: "flag{1d2f28834ecbd1983b62d30f4723476e}"
one_liner: "2021年东华杯大学生网络安全邀请赛暨第七届上海市大学生网络安全大赛—— Crypto —— fermat's reverse"
lesson: "|"
quality: "medium"
full_path: "2021_DongHuaBei-2021年东华杯大学生网络安全邀请赛暨第七届上海市大学生网络安全大赛—— Crypto —— fermat's reverse.full.md"
meta_path: "2021_DongHuaBei-2021年东华杯大学生网络安全邀请赛暨第七届上海市大学生网络安全大赛—— Crypto —— fermat's reverse.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "2021年东华杯大学生网络安全邀请赛暨第七届上海市大学生网络安全大赛—— Crypto —— fermat's reverse"
category: "crypto"
subcategory: "crypto"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 1
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/DayDayDayDreaming/CTF-detailed-writeups/blob/main/crypto/2021_DongHuaBei/RSA_Number_Theory__fermat/writeup.md"
wp_author: "DayDayDayDreaming"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（DayDayDayDreaming）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: DayDayDayDreaming"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# 2021年东华杯大学生网络安全邀请赛暨第七届上海市大学生网络安全大赛—— Crypto —— fermat's reverse

# 2021年东华杯大学生网络安全邀请赛暨第七届上海市大学生网络安全大赛—— Crypto —— fermat's reverse
题目见`task.py`，数据见`cipher.txt`

* 题目描述：题目给出$(1010p+1011)^q\ mod\ n$，分解$n$。

* 题解：依题意记$c \equiv (1010p+1011)^q\ mod\ n$。则有$c \equiv 1011^q\ mod\ p \equiv 1011^n \ mod\ p$ 因此有$$ p | (1011^n - c)$$，然后gcd得到p


```python
n=

hint=

pow(1011,n,n) > hint

import gmpy2
gmpy2.gcd(pow(1011, n, n) - hint, n)

p = gmpy2.gcd(pow(1011, n, n) - hint, n)
q = n // p
c=

phi = (p-1)*(q-1)
d = gmpy2.invert(65537, phi)
m = pow(c, d, n)
from Crypto.Util.number import long_to_bytes
long_to_bytes(m)
# b'flag{1d2f28834ecbd1983b62d30f4723476e}'
```