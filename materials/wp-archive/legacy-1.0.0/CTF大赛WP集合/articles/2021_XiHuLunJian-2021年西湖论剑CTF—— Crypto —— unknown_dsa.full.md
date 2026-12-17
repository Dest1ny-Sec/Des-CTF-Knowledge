---
title: "2021年西湖论剑CTF—— Crypto —— unknown_dsa"
contest: "2021_XiHuLunJian"
year: "2021"
difficulty: "medium"
vuln_type: "crypto"
attack_chain: "首先使用连分数的方法找出三组pell方程可能的解，并使用中国剩余定理进行尝试，如果发现中国剩余定理得出的结果能开7次方根的，就表示找到符合条件的解，从而恢复出m1和m2。 → 然后根据$p*q, (p-1)//q, t$恢复出$g,p,q$ → 使用dsa的公共随机数攻击求得随机数$k$，其中$$k=((s1-s2)*(hm1-hm2)^{-1})^{-1}\\ mod\\ q$$然后就可以求出x1,x2"
key_payload: "|"
one_liner: "2021年西湖论剑CTF—— Crypto —— unknown_dsa"
lesson: "|"
quality: "medium"
full_path: "2021_XiHuLunJian-2021年西湖论剑CTF—— Crypto —— unknown_dsa.full.md"
meta_path: "2021_XiHuLunJian-2021年西湖论剑CTF—— Crypto —— unknown_dsa.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "2021年西湖论剑CTF—— Crypto —— unknown_dsa"
category: "crypto"
subcategory: "crypto"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/DayDayDayDreaming/CTF-detailed-writeups/blob/main/crypto/2021_XiHuLunJian/Number_Theory__unknown_dsa/writeup.md"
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

# 2021年西湖论剑CTF—— Crypto —— unknown_dsa

# 2021年西湖论剑CTF—— Crypto —— unknown_dsa

题目见`unknown_dsa.py`

1. 首先使用连分数的方法找出三组pell方程可能的解，并使用中国剩余定理进行尝试，如果发现中国剩余定理得出的结果能开7次方根的，就表示找到符合条件的解，从而恢复出m1和m2。
2. 然后根据$p*q, (p-1)//q, t$恢复出$g,p,q$
3. 两种方法
   1. 使用dsa的公共随机数攻击求得随机数$k$，其中$$k=((s1-s2)*(hm1-hm2)^{-1})^{-1}\ mod\ q$$然后就可以求出x1,x2
   2. 列出关于k, x1, x2在模q意义下的线性方程组，并求解。 $$
   \left[ \begin{matrix}s1 & -r1 & 0\\ s2 & -r1 & 0 \\ s3 & 0 & -r2 \end{matrix}\right]
   \left[ \begin{matrix}k \\ x1 \\ x2 \end{matrix}\right]    =  
   \left[ \begin{matrix}hm1 \\ hm2 \\ hm1 \end{matrix}\right]
   $$

* 参考资料： https://blog.csdn.net/Fred_Bohr_Locke/article/details/121454059
