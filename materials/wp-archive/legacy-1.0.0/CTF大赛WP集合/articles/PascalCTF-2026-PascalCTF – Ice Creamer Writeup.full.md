---
title: "PascalCTF – Ice Creamer Writeup"
contest: "PascalCTF-2026"
year: "2026"
difficulty: "medium"
vuln_type: "crypto"
attack_chain: "thon → Connect to the remote service. → Parse the equations into matrix form A x = b."
key_payload: "CTF{\" + inner + \"}"
one_liner: "PascalCTF – Ice Creamer Writeup"
lesson: "|"
quality: "medium"
full_path: "PascalCTF-2026-PascalCTF – Ice Creamer Writeup.full.md"
meta_path: "PascalCTF-2026-PascalCTF – Ice Creamer Writeup.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "PascalCTF – Ice Creamer Writeup"
category: "crypto"
subcategory: "crypto"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 1
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/MaaSecLab/CTF-Writeups/blob/main/PascalCTF-2026/CRYPTO/Ice Creamer/IceCreamer.md"
wp_author: "MaaSecLab"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（MaaSecLab-CTF-Writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: MaaSecLab-CTF-Writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# PascalCTF – Ice Creamer Writeup

# PascalCTF – Ice Creamer Writeup

## Challenge Description

The service prints a square linear system of equations where each unknown corresponds to the ASCII value of a character in the flag:

x_0 = ord(flag[0])
x_1 = ord(flag[1])
...
x_{n-1} = ord(flag[n-1])

The server outputs exactly n equations with n unknowns, each being a random integer linear combination of the variables.

Goal: Recover all x_i, convert them back to characters, and print the flag

---

## Solution Strategy

1. Connect to the remote service.
2. Parse the equations into matrix form A x = b.
3. Solve the system using Gaussian elimination with exact rational arithmetic.
4. Convert the resulting integers into ASCII characters.
5. Print the reconstructed flag.

Python’s fractions.Fraction is used to avoid floating-point errors.

---

## Solver Script

```python
#!/usr/bin/env python3
import re
from fractions import Fraction
import socket

HOST = "cramer.ctf.pascalctf.it"
PORT = 5002

term_re = re.compile(r'([+-]?\d+)\*x_(\d+)')

def recv_all(sock: socket.socket) -> str:
    sock.settimeout(5)
    data = b""
    while True:
        try:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        except socket.timeout:
            break
    return data.decode(errors="replace")

def parse_system(text: str):
    """
    Returns (A, b) where A is n x n list of Fractions and b is n list of Fractions.
    """
    lines = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if "Solve the system" in line:
            break
        if "= " in line and "*x_" in line:
            lines.append(line)

    if not lines:
        raise ValueError("No equations found in output.")

    # Determine n from max x_i index
    max_idx = -1
    for ln in lines:
        for _, idx in term_re.findall(ln):
            max_idx = max(max_idx, int(idx))
    n = max_idx + 1

    A = [[Fraction(0) for _ in range(n)] for __ in range(n)]
    b = [Fraction(0) for _ in range(n)]

    if len(lines) != n:
        # Should be square in this challenge, but keep it explicit.
        raise ValueError(f"Expected {n} equations, got {len(lines)}.")

    for row, ln in enumerate(lines):
        left, right = ln.split("=")
        right = right.strip()
        b[row] = Fraction(int(right))

        for coeff, idx in term_re.findall(left):
            c = int(coeff)
            j = int(idx)
            A[row][j] += Fraction(c)

    return A, b

def gauss_solve(A, b):
    """
    Solve A x = b with exact Fractions. A is n x n, b is n.
    Returns x list of Fractions.
    """
    n = len(A)
    # Augment matrix
    M = [A[i][:] + [b[i]] for i in range(n)]

    # Forward elimination
    for col in range(n):
        # Find pivot
        pivot = None
        for r in range(col, n):
            if M[r][col] != 0:
                pivot = r
                break
        if pivot is None:
            raise ValueError("Singular matrix / no unique solution (unexpected).")

        # Swap pivot row into place
        if pivot != col:
            M[col], M[pivot] = M[pivot], M[col]

        # Normalize pivot row
        pv = M[col][col]
        for c in range(col, n+1):
            M[col][c] /= pv

        # Eliminate below
        for r in range(col+1, n):
            factor = M[r][col]
            if factor == 0:
                continue
            for c in range(col, n+1):
                M[r][c] -= factor * M[col][c]

    # Back substitution
    x = [Fraction(0) for _ in range(n)]
    for r in range(n-1, -1, -1):
        x[r] = M[r][n] - sum(M[r][c] * x[c] for c in range(r+1, n))
        # M[r][r] should be 1 after normalization
    return x

def main():
    with socket.create_connection((HOST, PORT), timeout=5) as sock:
        text = recv_all(sock)

    A, b = parse_system(text)
    sol = gauss_solve(A, b)

    # Convert to chars
    vals = []
    for i, v in enumerate(sol):
        if v.denominator != 1:
            raise ValueError(f"x_{i} is not an integer: {v}")
        vals.append(int(v))

    inner = "".join(chr(v) for v in vals)
    print("pascalCTF{" + inner + "}")

if __name__ == "__main__":
    main()
```

## Conclusion

This challenge reduces to solving a linear system over the rationals and decoding the result as ASCII characters.
Using Gaussian elimination with Fraction ensures correctness and reliability.
