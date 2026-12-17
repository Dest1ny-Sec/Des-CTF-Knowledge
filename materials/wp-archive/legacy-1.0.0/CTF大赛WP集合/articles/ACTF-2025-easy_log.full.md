---
title: "easy_log"
contest: "ACTF-2025"
year: "2025"
difficulty: "medium"
vuln_type: "crypto"
attack_chain: "thon"
key_payload: "|"
one_liner: "easy_log"
lesson: "|"
quality: "medium"
full_path: "ACTF-2025-easy_log.full.md"
meta_path: "ACTF-2025-easy_log.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "easy_log"
category: "crypto"
subcategory: "crypto"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 1
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/team-s2/ACTF-2025/blob/main/crypto/easy_log/README.md"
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

# easy_log

# easy_log

## Background

The idea is from [斐波那契数列 - OI Wiki](https://oi-wiki.org/math/combinatorics/fibonacci/), how can we construct a fib-group mod n.

## Analysis

```python
Point = namedtuple("Point", "x y")
O = "Origin"

def point_addition(P, Q, n):
	if P == O:
		return Q
	if Q == O:
		return P
	x = (P.x * Q.y + P.y * Q.x - P.x * Q.x) % n
	y = (P.x * Q.x + P.y * Q.y) % n
	return Point(x, y)
	
def double_and_add(k, P, n):
	Q = P
	R = O
	while(k > 0):
		if k & 1:
			R = point_addition(R, Q, n)
		k >>= 1
		Q = point_addition(Q, Q, n)
	return R
```

The add operation is

$$x'=x_{0}y_{1}+x_{1}y_{0}-x_{0}x_{1}$$

$$y'=x_{0}x_{1}+y_{0}y_{1}$$

If you write it in matrix form, it becomes:

$$
\left(
\begin{matrix}
y-x & x \\ 
x & y
\end{matrix}
\right)
$$

Then you can just use this matrix to solve this problem, or you can analysis more.

G2 is in the fibonacci sequence, and flag2 * G2 is also the element of fib-group, if you search the Internet you will find the pisano periods, and you can calculate the order of this fib-group.

However, G1 is not a fibonacci sequence according to Cassini's identity. You can just use Cassini's identity, constructing $y^{2}-xy-x^{2}$, which is also a group.

Part 1 is an easy dlp, you can quickly solve it, Part 2 asks you to find a smooth p, and solve it like part 1.