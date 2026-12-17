---
title: "2021年“天翼杯”—— Crypto —— MyHash"
contest: "2021_TianYiBei"
year: "2021"
difficulty: "medium"
vuln_type: "crypto"
attack_chain: "thon"
key_payload: "from pwn import *"
one_liner: "2021年“天翼杯”—— Crypto —— MyHash"
lesson: "|"
quality: "medium"
full_path: "2021_TianYiBei-2021年“天翼杯”—— Crypto —— MyHash.full.md"
meta_path: "2021_TianYiBei-2021年“天翼杯”—— Crypto —— MyHash.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "2021年“天翼杯”—— Crypto —— MyHash"
category: "crypto"
subcategory: "crypto"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 1
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/DayDayDayDreaming/CTF-detailed-writeups/blob/main/crypto/2021_TianYiBei/BlockCrypto_TEA__MyHash/writeup.md"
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

# 2021年“天翼杯”—— Crypto —— MyHash

# 2021年“天翼杯”—— Crypto —— MyHash

题目见：`TryHash.py`

一道水题，之前是没时间看以为很难，一看被人wirteup发现水得1批。

题目说是hash，但是实际上是一个TEA加密，一种分组密码算法。

这道题目水的一点在于密钥是我们给出的，我们只需要把明文算出来就行，设置key = 0，然后加密用的msg很快就能算出来。然后就可以对oracle的挑战进行加密，然后得到flag。然后对着加密算法写解密算法仔细看看也能很快写出来。

参考代码：见`ZMJ_solution.py`，代码不长就贴一下
```python
from pwn import *

from ctypes import c_uint32 as uint32
from struct import pack, unpack

from hashlib import sha256
import itertools, string


def TEA_encryption(vs, ks):
    delta = 0x9E3779B9
    v0, v1 = map(uint32, unpack('>2I', vs))
    k0, k1, k2, k3 = map(uint32, unpack('>4I', ks))
    sm, delta = uint32(0), uint32(delta)

    for i in range(32):
        sm.value += delta.value
        v0.value += ((v1.value << 4) + k0.value) ^ (v1.value + sm.value) ^ ((v1.value >> 5) + k1.value)
        v1.value += ((v0.value << 4) + k2.value) ^ (v0.value + sm.value) ^ ((v0.value >> 5) + k3.value)

    return pack('>2I', v0.value, v1.value)


def TEA_decryption(vs, ks):
    delta = 0x9E3779B9
    v0, v1 = map(uint32, unpack('>2I', vs))
    k0, k1, k2, k3 = map(uint32, unpack('>4I', ks))
    sm, delta = uint32(delta * 32), uint32(delta)

    for i in range(32):
        v1.value -= ((v0.value << 4) + k2.value) ^ (v0.value + sm.value) ^ ((v0.value >> 5) + k3.value)
        v0.value -= ((v1.value << 4) + k0.value) ^ (v1.value + sm.value) ^ ((v1.value >> 5) + k1.value)
        sm.value -= delta.value

    return pack('>2I', v0.value, v1.value)


class Gao:
    def __init__(self) -> None:
        # self.conn = remote('8.134.37.86', 23252)
        self.conn = remote('127.0.0.1', 10006)
        # self.sol = Solver()
        # self.v0 = BitVec('v0', 32)
        # self.v1 = BitVec('v1', 32)

    def gao_proof(self):
        # sha256(XXXX+ls80Gvx0HNZnbZsz) == 01f7c263ac523016fc728c8326ec15428f8da9384d6e1e302577b39d1dd15fa6
        s = self.conn.recvline().strip().decode()
        m2 = s[12:28]
        c2 = s[-64:]
        for m in itertools.product(string.ascii_letters + string.digits, repeat=4):
            m = ''.join(m)
            mm = m + m2
            if (sha256(mm.encode()).hexdigest() == c2):
                self.conn.sendline(m)
                break

    def gao(self):
        # self.gao_proof()

        self.conn.sendlineafter(b'Choice:\n', '0')
        ks = [0, 0, 0, 0]
        msg = pack('>4I', *ks)
        self.conn.sendlineafter(b'I can hash for you', msg)
        cs = self.conn.recv(8)
        # cs = unpack('>2I', cs)
        m = TEA_decryption(cs, msg)
        self.conn.sendlineafter(b'Choice:\n', '1')
        adminpass = b'Iamthesuperadmin'
        c = TEA_encryption(m, adminpass)
        self.conn.sendlineafter(b'Are you admin?', c)
        self.conn.interactive()


if __name__ == '__main__':
    g = Gao()
    g.gao()
```

代码参考wp：https://zhuanlan.zhihu.com/p/413319231