---
title: "2021年西湖论剑CTF—— Crypto —— hardRSA"
contest: "2022_starCTF"
year: "2022"
difficulty: "medium"
vuln_type: "crypto_rsa"
attack_chain: "|"
key_payload: "|"
one_liner: "2021年西湖论剑CTF—— Crypto —— hardRSA"
lesson: "|"
quality: "medium"
full_path: "2022_starCTF-2021年西湖论剑CTF—— Crypto —— hardRSA.full.md"
meta_path: "2022_starCTF-2021年西湖论剑CTF—— Crypto —— hardRSA.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "2021年西湖论剑CTF—— Crypto —— hardRSA"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/DayDayDayDreaming/CTF-detailed-writeups/blob/main/crypto/2022_starCTF/minVector_Lattice__InverseProblem2/writeup.md"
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

# 2021年西湖论剑CTF—— Crypto —— hardRSA

# 2021年西湖论剑CTF—— Crypto —— hardRSA

题目见`problem.py`

题目生成了一个$(B||A)\cdot(z||x)^T$的结果$z$，$A$和$B$是矩阵，$z$是flag向量，$x$是额外的向量。得到的结果记为$y$。

根据题目产生的系数矩阵很明显是两个子矩阵的SVD形式构成。矩阵的拼接对于奇异值影响不大，因此可以通过直接SVD分解$\begin{bmatrix}B & A\end{bmatrix}$来计算出flag长度$n$。

然后我们的目标是计算向量$e = y-Ax-Bz$使得$|y-Ax-Bz|_2$，其中$y,A,B$已知。相当于就是最小二乘法的一个变种。

根据官方wp，我们有：若$z$已知，则由连续情形下的最小二乘解法我们有$$(A^T A)x \approx A^T(y-Bz)$$ 即$$x \approx (A^T A)^{-1}A^T(y-Bz)$$只对矩阵$A$进行了求逆。代入原问题，我们有$$y-Ax \\= y-A(A^T A)^{-1}A^T(y-Bz)\\ = Bz+e$$ 即$$[I-A(A^T A)^{-1}A^T]y\\=[I-A(A^T A)^{-1}A^T]Bz+e.$$记$$Ky=[I-A(A^T A)^{-1}A^T]y,\\KB=[I-A(A^T A)^{-1}A^T]B$$ 则有$$Ky=KB z + e$$ 因此变为了LWE问题求解。使用babai算法求解最邻近格向量从而求出$z$。

- 官方wp：https://github.com/sixstars/starctf2022/tree/main/crypto-InverseProblem2