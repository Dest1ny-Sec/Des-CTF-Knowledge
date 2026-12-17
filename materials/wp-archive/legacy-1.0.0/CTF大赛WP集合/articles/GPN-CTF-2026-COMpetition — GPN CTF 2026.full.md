---
title: "COMpetition — GPN CTF 2026"
contest: "GPN-CTF-2026"
year: "2026"
difficulty: "medium"
vuln_type: "crypto_hash"
attack_chain: "This week's special: A chance to compete against our esteemed guest, the rock-paper-scissors grand master. → thon → **We** send a commitment (hex-encoded SHA256 hash)."
key_payload: "CTF{WA17, It's no7 jU5T 1ucK? NeV3R HA5 BE3n.}"
one_liner: "COMpetition — GPN CTF 2026"
lesson: "|"
quality: "medium"
full_path: "GPN-CTF-2026-COMpetition — GPN CTF 2026.full.md"
meta_path: "GPN-CTF-2026-COMpetition — GPN CTF 2026.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "COMpetition — GPN CTF 2026"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 6
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/N4P1x/Writeups/blob/main/GPN-CTF-2026/crypto/COMpetition.md"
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

# COMpetition — GPN CTF 2026

# COMpetition — GPN CTF 2026

**Challenge:** COMpetition (Misc/Crypto)  
**Author:** N4P1  
**Flag:** `GPNCTF{WA17, It's no7 jU5T 1ucK? NeV3R HA5 BE3n.}`  

## Description

```
This week's special: A chance to compete against our esteemed guest, the rock-paper-scissors grand master.
If you manage to beat them 100 out of 100 times we will reward you with a flag specially made for you.

ncat --ssl fermented-banana-with-pickled-hollandaise-mozl.gpn24.ctf.kitctf.de 443
```

## Source Code Analysis

We are given `main.py`:

```python
from hashlib import sha256
from os import environ
from secrets import choice

NUM_ROUNDS = 100

def verify(commitment: bytes, message: bytes, unveil_info: tuple[bytes, bytes]) -> bool:
    r1, r2 = unveil_info
    return commitment == sha256(r1 + message + r2).digest()

def main():
    print("I want to play a game...")
    already_seen = {}
    for _ in range(NUM_ROUNDS):
        com = bytes.fromhex(input("Commitment (hex): "))
        my_choice = choice(["rock", "paper", "scissors"])
        print(f"I choose {my_choice}.")
        your_choice = input("What did you choose? ")
        if your_choice not in {"rock", "paper", "scissors"}:
            print("*Your opponent just staress at you, seeming very confused*")
            return
        unveil_info = tuple(bytes.fromhex(x) for x in input("Proof (hex): ").split())
        if not verify(com, your_choice.encode("ascii"), unveil_info):
            print("Hey, no cheating! Do that again and I will eat all your flags")
            return
        elif my_choice == your_choice:
            print("Sorry, that was a draw. No flag for you")
            return
        elif (my_choice, your_choice) in {
            ("rock", "scissors"),
            ("scissors", "paper"),
            ("paper", "rock"),
        }:
            print("Sorry, you lose. No flag for you")
            return
        elif com in already_seen and already_seen[com] != your_choice:
            print("Something fishy is going on here. What are you doing?")
            return
        already_seen[com] = your_choice
    print(f"How can that be? Well, a deal is a deal. Here is your flag: {environ['FLAG']}")
```

The protocol works in four steps per round:

1. **We** send a commitment (hex-encoded SHA256 hash).
2. **Server** chooses `rock`, `paper`, or `scissors` at random and reveals it.
3. **We** send our claimed move.
4. **We** send proof `(r1, r2)` as two hex strings. The server checks `sha256(r1 + our_move + r2) == commitment`.

We need to win 100 consecutive rounds.

## The Vulnerability

The commitment is computed as:

```
commitment = sha256(r1 + message + r2)
```

There are **no delimiters** between `r1`, `message`, and `r2`. Since we control both `r1` and `r2`, we can craft a single byte string that parses into `(r1, message, r2)` in three different ways — one for each possible move.

### Ambiguous Segmentation

Let `A` and `B` be arbitrary random bytes. Define:

```
S = A + "rock" + "paper" + "scissors" + B
com = sha256(S)
```

This single commitment can be opened to any of the three moves:

| Claim | `r1` | `message` | `r2` | Concatenation |
|---|---|---|---|---|
| `rock` | `A` | `rock` | `paper` + `scissors` + `B` | `A + "rock" + "paper" + "scissors" + B = S` |
| `paper` | `A` + `rock` | `paper` | `scissors` + `B` | `A + "rock" + "paper" + "scissors" + B = S` |
| `scissors` | `A` + `rock` + `paper` | `scissors` | `B` | `A + "rock" + "paper" + "scissors" + B = S` |

Because each decomposition reconstructs the same `S`, `sha256(S)` is identical in all three cases.

## The Exploit

For each round:

1. Generate fresh random `A`, `B`.
2. Compute `S = A + b"rock" + b"paper" + b"scissors" + B` and `com = sha256(S).digest()`.
3. Send `com.hex()` as commitment.
4. Read the server's choice.
5. Pick the winning response (`rock` beats `scissors`, `scissors` beats `paper`, `paper` beats `rock`).
6. Compute `(r1, r2)` from the table above based on our claimed move.
7. Send our move, then `r1.hex() + " " + r2.hex()` as proof.

Repeat 100 times.

### Implementation

```python
from hashlib import sha256
from secrets import token_bytes
import subprocess
import re
import time

beats = {"rock": "paper", "paper": "scissors", "scissors": "rock"}

proc = subprocess.Popen(
    ["ncat", "--ssl",
     "fermented-banana-with-pickled-hollandaise-mozl.gpn24.ctf.kitctf.de", "443"],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE,
)

def send(line: str):
    proc.stdin.write((line + "\n").encode())
    proc.stdin.flush()

def recv_until(prompt: bytes, timeout=30) -> bytes:
    data = b""
    start = time.time()
    while time.time() - start < timeout:
        chunk = proc.stdout.read1(4096)
        if chunk:
            data += chunk
            if prompt in data:
                return data
        time.sleep(0.05)
    return data

# Get initial prompt
recv_until(b"Commitment (hex): ")

for round_num in range(100):
    A = token_bytes(8)
    B = token_bytes(8)
    S = A + b"rock" + b"paper" + b"scissors" + B
    com = sha256(S).digest()

    send(com.hex())
    resp = recv_until(b"What did you choose? ").decode()
    server_choice = re.search(r"I choose (\w+)", resp).group(1)
    my_choice = beats[server_choice]

    send(my_choice)

    if my_choice == "rock":
        r1, r2 = A, b"paper" + b"scissors" + B
    elif my_choice == "paper":
        r1, r2 = A + b"rock", b"scissors" + B
    else:
        r1, r2 = A + b"rock" + b"paper", B

    send(f"{r1.hex()} {r2.hex()}")

# Read the flag
remaining = b""
try:
    while chunk := proc.stdout.read1(4096):
        remaining += chunk
except:
    pass
print(remaining.decode())
```

## The Flag

```
How can that be? Well, a deal is a deal. Here is your flag: GPNCTF{WA17, It's no7 jU5T 1ucK? NeV3R HA5 BE3n.}
```

**Flag:** `GPNCTF{WA17, It's no7 jU5T 1ucK? NeV3R HA5 BE3n.}`

## Mitigation

To fix this vulnerability, the scheme should bind the components unambiguously — for example:

- Use `sha256(r1 + delimiter + message + delimiter + r2)` with a separator that cannot appear in any component, or
- Use `sha256(r1 + len(message) + message + r2)` with a fixed-length encoding, or
- Use a proper commitment scheme like HMAC: `sha256(message, r)`.
