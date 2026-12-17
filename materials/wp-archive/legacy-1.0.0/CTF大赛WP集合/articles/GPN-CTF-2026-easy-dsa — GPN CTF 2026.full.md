---
title: "easy-dsa — GPN CTF 2026"
contest: "GPN-CTF-2026"
year: "2026"
difficulty: "medium"
vuln_type: "crypto_hash"
attack_chain: "thon → thon → Sign 15 different recipes (`\"00\"` through `\"0e\"`)"
key_payload: "CTF{Maybe we sH0ULD HavE hirED a prOfESSI0N4l?}"
one_liner: "easy-dsa — GPN CTF 2026"
lesson: "|"
quality: "medium"
full_path: "GPN-CTF-2026-easy-dsa — GPN CTF 2026.full.md"
meta_path: "GPN-CTF-2026-easy-dsa — GPN CTF 2026.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "easy-dsa — GPN CTF 2026"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 9
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/N4P1x/Writeups/blob/main/GPN-CTF-2026/crypto/easy-dsa.md"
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

# easy-dsa — GPN CTF 2026

# easy-dsa — GPN CTF 2026

**Author:** N4P1

**Challenge:** Sign recipes to prove your worth; get a flag if you can provide a valid signature for a recipe the server hasn't seen before.

**Files provided:** `main.py`

---

## 1. Challenge Overview

The server runs an ECDSA signing oracle on the P-521 curve. You can:

- Get the public key
- Sign any hex-encoded recipe (returns `(r, s)`)
- Submit a recipe + signature for verification; if valid and fresh, you get the flag

The goal is to forge a valid signature for a message that was never signed by the oracle.

---

## 2. Vulnerability Analysis

### 2.1 The ECDSA Implementation

Looking at `main.py`, the signing process is:

```python
def sign(sk, message):
    n = int(sk._curve.order)
    e = hash_message(message)            # SHA256 → int
    z = e & ~(1 << n.bit_length())       # truncation (no-op here)
    k = secure_random(sk, message)       # ← the bug
    P = k * sk._curve.G
    r = P.x % n
    s = k⁻¹ · (z + r·d) mod n
    return (r, s)
```

### 2.2 The Biased Nonce (`secure_random`)

The nonce `k` is derived here:

```python
def secure_random(sk, message):
    key_id = uuid3(ns, sk.export_key("PEM")).bytes   # 16 bytes
    msg_id = uuid3(ns, message).bytes                 # 16 bytes
    rg = sha256(key_id)
    rg.update(msg_id)
    return int.from_bytes(rg.digest()) % (order-1) + 1
```

SHA256 produces exactly **256 bits**. The P-521 curve order is **521 bits**, so the modulo operation is a no-op. This means:

```
k ∈ [1, 2²⁵⁶]    (only 256 bits)
n ≈ 2⁵²¹          (order is 521 bits)
```

The nonce is biased by **265 bits** — its 265 most significant bits are always zero. This is a classic **biased nonce attack** on ECDSA.

### 2.3 Why This Matters

From each signature we have:

```
kᵢ = aᵢ + bᵢ · d  (mod n),   0 < kᵢ < 2²⁵⁶
```

where `aᵢ = zᵢ · sᵢ⁻¹` and `bᵢ = rᵢ · sᵢ⁻¹` are known, and `d` is the secret key.  
This is the **Hidden Number Problem (HNP)** — recover `d` given many `(aᵢ, bᵢ)` pairs where the "error" `kᵢ` is small.

---

## 3. Exploit

### 3.1 Collect Signatures (1 connection)

The server generates a **fresh key per connection**, so everything must happen in one session.  
I open an interactive `ncat --ssl` subprocess and:

1. Get the public key
2. Sign 15 different recipes (`"00"` through `"0e"`)
3. Parse `(rᵢ, sᵢ)` and compute `(aᵢ, bᵢ)` for each

### 3.2 Lattice Construction

The HNP lattice is built with **balanced column scaling** to make LLL find the target vector:

```
L = [ n·S    0     ...  0         0       0     ]
    [  0    n·S   ...  0         0       0     ]
    [  ⋮                        ⋮       ⋮     ]
    [  0     0     ... n·S       0       0     ]
    [ b₀·S   b₁·S  ... b₁₄·S     1       0     ]
    [ -a₀·S  -a₁·S ... -a₁₄·S    0      B·S    ]
```

where `S = 2²⁶⁵` and `B = 2²⁵⁶`.

A lattice point `(−l₀, …, −l₁₄, d, −1)` produces the vector:

```
(S·k₀, …, S·k₁₄, d, −B·S)
```

All components are now **≈ 2⁵²¹** — perfectly balanced.  
The target is far shorter than the expected shortest vector, so LLL finds it trivially.

### 3.3 Recover the Key

After LLL reduction, I search for the row where the last entry is `±B·S`.  
The second-to-last entry is `d` (up to sign). I verify it against all 15 signatures.

### 3.4 Forge & Submit

With `d` recovered, I reconstruct the private key and sign a fresh recipe (`"aa"`), computing the exact same deterministic nonce via `uuid3` + SHA256.  
In the same connection, I submit:

```
flag please
aa
<r_hex>
<s_hex>
```

The server verifies the signature against the **same public key** and returns the flag.

---

## 4. Exploit Code

```python
#!/usr/bin/env python3
import subprocess
import time
import re
import select
import os
from hashlib import sha256
from Crypto.PublicKey import ECC
from fpylll import IntegerMatrix, LLL
from uuid import UUID, uuid3

HOST = "deep-fried-chocolate-on-dehydrated-thyme-1emk.gpn24.ctf.kitctf.de"

class Ncat:
    def __init__(self):
        self.proc = subprocess.Popen(
            ['ncat', '--ssl', HOST, '443'],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        time.sleep(3)
        if self.proc.poll() is not None:
            raise ConnectionError(f"ncat died: {self.proc.stderr.read()[:200]}")

    def readline_timeout(self, timeout=10):
        buf = b""
        deadline = time.time() + timeout
        while time.time() < deadline:
            r, _, _ = select.select([self.proc.stdout], [], [], max(0.1, deadline - time.time()))
            if r:
                ch = os.read(self.proc.stdout.fileno(), 1)
                if not ch:
                    return None
                buf += ch
                if ch == b'\n':
                    return buf.decode()
            if self.proc.poll() is not None:
                return None
        return None

    def read_all_lines(self, timeout=5):
        lines = []
        while True:
            r, _, _ = select.select([self.proc.stdout], [], [], timeout)
            if not r:
                break
            line = self.readline_timeout(timeout=1)
            if line is None:
                break
            lines.append(line.rstrip('\n'))
        return lines

    def send(self, cmd):
        self.proc.stdin.write((cmd + '\n').encode())
        self.proc.stdin.flush()

    def close(self):
        self.proc.terminate()


def main():
    c = Ncat()
    time.sleep(1)
    c.read_all_lines(timeout=2)  # banner

    # Phase 1: get pubkey
    c.send("get pkey")
    time.sleep(1)
    pkey_lines = c.read_all_lines(timeout=2)

    x = y = None
    for line in pkey_lines:
        s = line.lstrip('> ').strip()
        if s.startswith('x:'):
            x = int(s.split(':')[1].strip())
        elif s.startswith('y:'):
            y = int(s.split(':')[1].strip())

    pubkey = ECC.construct(curve="P-521", point_x=x, point_y=y)
    n = int(pubkey._curve.order)

    # Phase 2: sign 15 recipes
    recipes, sigs = [], []
    for i in range(15):
        rh = format(i, '02x')
        c.send(f"sign {rh}")
        time.sleep(0.5)
        resp = c.read_all_lines(timeout=2)
        s1 = s2 = None
        for line in resp:
            st = line.lstrip('> ').strip()
            if st.startswith('s1:'):
                s1 = int(st.split(':')[1].strip(), 16)
            elif st.startswith('s2:'):
                s2 = int(st.split(':')[1].strip(), 16)
        if s1 is not None and s2 is not None:
            recipes.append(bytes.fromhex(rh))
            sigs.append((s1, s2))

    # Phase 3: HNP lattice attack
    a_list, b_list = [], []
    for recipe, (r, ss) in zip(recipes, sigs):
        z = int.from_bytes(sha256(recipe).digest())
        inv_s = pow(ss, -1, n)
        a_list.append((z * inv_s) % n)
        b_list.append((r * inv_s) % n)

    m = len(sigs)
    B, S = 2**256, 2**265
    dim = m + 2

    mat = IntegerMatrix(dim, dim)
    for i in range(m):
        mat[i, i] = n * S
    for j in range(m):
        mat[m, j] = int(b_list[j]) * S
        mat[m+1, j] = int(-a_list[j]) * S
    mat[m, m] = 1
    mat[m+1, m+1] = B * S

    LLL.reduction(mat)

    found_d = None
    expected_last = B * S
    for i in range(dim):
        if abs(mat[i, dim-1]) != expected_last:
            continue
        for sign in [1, -1]:
            d_test = sign * mat[i, dim-2]
            if d_test < 0:
                d_test += n
            if d_test < 1 or d_test >= n:
                continue
            good = True
            for j in range(m):
                z = int.from_bytes(sha256(recipes[j]).digest())
                r_check, s_check = sigs[j]
                k_cand = (a_list[j] + b_list[j] * d_test) % n
                if k_cand < 1 or k_cand > 2**256 + 1000:
                    good = False
                    break
                exp_s = (pow(k_cand, -1, n) * (int(z) + int(r_check * d_test))) % n
                if exp_s != s_check:
                    good = False
                    break
            if good:
                found_d = d_test
                break
        if found_d:
            break

    # Phase 4: forge signature
    ns = UUID(bytes=b"kitchenexplosion")
    sk = ECC.construct(curve="P-521", d=found_d)

    def my_sign(sk, msg):
        key_id = uuid3(ns, sk.export_key(format="PEM")).bytes
        msg_id = uuid3(ns, msg).bytes
        rg = sha256(key_id)
        rg.update(msg_id)
        k = int.from_bytes(rg.digest()) % (n - 1) + 1
        e = int.from_bytes(sha256(msg).digest())
        z = e & ~(1 << n.bit_length())
        P = k * sk._curve.G
        r = P.x % n
        s = pow(k, -1, n) * (z + int(r * sk.d)) % n
        return (int(r), int(s))

    new_recipe = bytes.fromhex("aa")
    r_new, s_new = my_sign(sk, new_recipe)

    # Phase 5: submit for flag (same connection!)
    c.send("flag please")
    time.sleep(1)
    c.read_all_lines(timeout=3)

    c.send("aa")
    time.sleep(0.5)
    c.read_all_lines(timeout=2)

    c.send(hex(r_new))
    time.sleep(0.5)
    c.read_all_lines(timeout=2)

    c.send(hex(s_new))
    time.sleep(2)
    flag_resp = c.read_all_lines(timeout=5)

    for line in flag_resp:
        print(line)

    # Extract flag
    all_text = '\n'.join(flag_resp)
    m = re.search(r'(GPNCTF\{[^}]+\})', all_text)
    if m:
        print(f"\n*** FLAG: {m.group(1)} ***")

    c.close()


if __name__ == "__main__":
    main()
```

---

## 5. Flag

```
GPNCTF{Maybe we sH0ULD HavE hirED a prOfESSI0N4l?}
```

---

## 6. Takeaways

- **Deterministic nonces need enough entropy.** A 256-bit nonce on a 521-bit curve leaks the private key through lattice reduction.
- **ECDSA nonces must be uniform modulo the curve order.** Any bias (even "just" 265 bits) is exploitable.
- The fix is trivial: use a full-width nonce (e.g., hash to `[1, n-1]` uniformly, not capped at SHA256's output).
