---
title: "2021年广东省强网杯团体赛—— Crypto —— Different_RSA"
contest: "2021_GD_QWB"
year: "2021"
difficulty: "medium"
vuln_type: "crypto_rsa"
attack_chain: "|"
key_payload: "|"
one_liner: "2021年广东省强网杯团体赛—— Crypto —— Different_RSA"
lesson: "|"
quality: "medium"
full_path: "2021_GD_QWB-2021年广东省强网杯团体赛—— Crypto —— Different_RSA.full.md"
meta_path: "2021_GD_QWB-2021年广东省强网杯团体赛—— Crypto —— Different_RSA.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "2021年广东省强网杯团体赛—— Crypto —— Different_RSA"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/DayDayDayDreaming/CTF-detailed-writeups/blob/main/crypto/2021_GD_QWB/Number_theory_RSA__Different_RSA/writeup.md"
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

# 2021年广东省强网杯团体赛—— Crypto —— Different_RSA

# 2021年广东省强网杯团体赛—— Crypto —— Different_RSA
题目见`task.py`和`Reference.zip`

* 题目描述见参考wp或者自己看`task.py`这里不赘述。

* 题解

题目分为两个步骤，第一步是解方程$$\frac{b}{a}+\frac{a}{b}-\frac{1}{ab} = k$$$k$从1到1000，然后可以推导得到对于每个$k$,有$$a^2-kab+b^2=1.$$对于每一组满足条件的$(a,b)$，按大小排序后是一个广义斐波拉契数列，其中$p=k,q=-1$。**最难的是发现这一点，自己从公式推导比较困难。** 参考wp的做法是找出$k$比较小的时候的几组解，然后找规律发现是广义斐波拉契数列。

第二步得到hint后解压压缩包，密码`2581424b7ae1a576831e63ebf774f201`。里面是一篇paper，按照paper的Section 5进行实现从而分解RSA的$n$就可以得到flag，用到的方法是：**连分数+ Coppersmith**

参考wp: https://zhuanlan.zhihu.com/p/421202600

