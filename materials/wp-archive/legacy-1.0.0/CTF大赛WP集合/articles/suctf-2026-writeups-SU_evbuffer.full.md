---
title: "SU_evbuffer"
contest: "suctf-2026-writeups"
year: "2026"
difficulty: "medium"
vuln_type: "pwn_heap"
tags:
  - "Pwn"
  - "Difficulty"
  - "Hard"
  - "Flag"
  - "SUCTF"
  - "d2a3-4e6a-bbbf-8027d25c2b9b"
attack_chain: "checksec --file=pwn → [rsp+0x00] = return_addr (libevent code) → Parses the input as an IPv4 address via `inet_pton`"
key_payload: "CTF{80e59f78-d2a3-4e6a-bbbf-8027d25c2b9b} / python3 solve.py remote 3"
one_liner: "SU_evbuffer"
lesson: "- **evbuffer_add_reference is a gold mine for exploitation** — it stores callback function pointers in heap-allocated chain structures, and the evbuffer itself can be faked if you control the pointer passed to `bufferevent_get_output`."
quality: "medium"
full_path: "suctf-2026-writeups-SU_evbuffer.full.md"
meta_path: "suctf-2026-writeups-SU_evbuffer.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "SU_evbuffer"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 4
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hax1ng/suctf-2026-writeups/blob/main/pwn/SU_evbuffer.md"
wp_author: "hax1ng"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（suctf-2026-writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: suctf-2026-writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# SU_evbuffer

# SU_evbuffer

**Category:** Pwn | **Difficulty:** Hard (800pts) | **Flag:** `SUCTF{80e59f78-d2a3-4e6a-bbbf-8027d25c2b9b}`

## TL;DR
A libevent-based TCP/UDP server has a global buffer overflow via `memcpy`. Exploit it by faking libevent's evbuffer structures to hijack a callback function pointer, pivot the stack to a ROP chain in BSS, and do open/read/write to exfiltrate the flag — all without needing a libc leak.

## What We're Given
- `pwn`: PIE, Full RELRO, Canary, NX — the full house of protections
- `libc.so.6`: glibc 2.35 (Ubuntu 22.04)
- `libevent-2.1.so.7.0.1`: libevent library
- Remote targets with TCP and UDP ports

The binary is a network server using libevent with both TCP (port 8888) and UDP (port 8889) listeners. It has seccomp rules that block `execve` and `execveat` — so no shell, you have to do open/read/write (ORW).

## Initial Recon
```bash
checksec --file=pwn
# Full RELRO, Canary, NX, PIE — everything enabled
```

Decompilation reveals a handler function called for both TCP and UDP data. The handler:
1. Parses the input as an IPv4 address via `inet_pton`
2. Copies hostname data into a response buffer
3. Does `memcpy(ctx, input, len)` into a global struct
4. Dispatches response via either `evbuffer_add_reference` (TCP) or `sendto` (UDP)

## The Vulnerability

The global struct for UDP starts at `PIE+0x4040` and is only ~0x38 bytes, but `memcpy` can copy up to 0x3ff bytes (1023). This overflows into the TCP context struct at `PIE+0x4078`.

The trick: the input must start with a valid IPv4 address string (e.g., "1.2.3.4"), but `inet_pton` stops at the first null byte. So you can send `"1.2.3.4\x00" + arbitrary_binary_data` — inet_pton sees a valid IP, but memcpy copies everything.

After the memcpy, the handler checks `ctx[0x20]` (flag) and `ctx[0x28]` (bufferevent pointer) to decide whether to use the TCP or UDP response path. If we corrupt these via the overflow, we control which path is taken and with what pointer.

## Building the Exploit

### Step 1: Leak Addresses

The response includes 0x40 bytes from a stack buffer (hostname from `gethostname`). Due to stack residue from previous function calls, this buffer contains leaked addresses. After a TCP connection is established, the stack has libevent and heap addresses from the bufferevent setup.

- TCP response: leaks libevent base + heap address (bufferevent)
- UDP response: leaks PIE base + canary + stack address

### Step 2: Fake evbuffer Structures

The overflow data creates a chain of fake structures in BSS:

1. **Fake bufferevent** at the start of the overflow data. `bufferevent_get_output(fake_bev)` reads `*(fake_bev + 0x118)` — we place a pointer to our fake evbuffer there.

2. **Fake evbuffer** with carefully crafted fields:
   - Self-referencing pointer at +0x10 (for the empty chain list check)
   - Calculated values at +0x18, +0x20, +0x28 that make `var_58` equal to our `pop rsp; ret` gadget address
   - NULL lock at +0x30 (skip locking code)
   - Callback list head at +0x78 pointing to our fake callback entry

3. **Fake callback entry** with the function pointer set to `pop rax; ret` (libevent+0x365a6)

### Step 3: Stack Pivot (the clever part)

When `evbuffer_invoke_callbacks_` processes our callback, it calls `call r8` (our `pop rax; ret`). The stack after the call has:

```
[rsp+0x00] = return_addr (libevent code)
[rsp+0x08] = var_58 (calculated to = pop_rsp_ret)
[rsp+0x10] = evbuf[0x20]+0x50 (calculated to = ROP_CHAIN_ADDR)
```

So: `pop rax` consumes the return address, `ret` jumps to var_58 = `pop rsp; ret`, which sets rsp = ROP_CHAIN_ADDR. Now we're executing a ROP chain from our controlled BSS data!

### Step 4: ORW ROP Chain

Using gadgets from libevent (pop rdi, pop rsi, pop rdx) and libevent's PLT entries (open, read, write):

```python
# open("/flag", O_RDONLY) → fd 9
# read(9, bss_buffer, 0x100) → read flag
# write(8, bss_buffer, 0x100) → send to TCP client
```

### Step 5: Trigger

1. Connect TCP, send "1.2.3.4" → leak addresses
2. Send UDP "1.2.3.4" → more leaks
3. Send crafted UDP overflow → corrupt TCP context with fake structures
4. Send short TCP "1.2.3.4" (7 bytes) → triggers handler with corrupted bev pointer → callback chain → stack pivot → ROP → flag!

## Running It

```bash
$ python3 solve.py remote 3
[*] Phase 1: Leaking addresses
[+] PIE base:      0x5646a46f7000
[+] libevent base: 0x7f037aaeb000
[*] Phase 3: Sending overflow via UDP
[+] UDP overflow sent, got response (80 bytes)
[*] Phase 4: Triggering exploit via short TCP send
[+] Received 256 total bytes from TCP
[+] Data: b'flag{80e59f78-d2a3-4e6a-bbbf-8027d25c2b9b}\n...'
```

## Key Takeaways

- **evbuffer_add_reference is a gold mine for exploitation** — it stores callback function pointers in heap-allocated chain structures, and the evbuffer itself can be faked if you control the pointer passed to `bufferevent_get_output`.

- **No libc needed!** Libevent's PLT has open/read/write, and its gadgets (pop rdi/rsi/rdx, pop rax, pop rsp) are sufficient for a full ORW chain. This avoids the pain of leaking libc when the offset to libc varies between runs.

- **Stack pivot via callback chains** — the `pop rax; ret` trick to consume the return address, then return to a controlled value on the stack, is elegant and doesn't require a dedicated stack pivot gadget.

- **Short input trick** — sending a short TCP input (7 bytes) only overwrites the first 7 bytes of the context struct via memcpy, leaving the corruption at offset 0x20+ intact. This is the key to making the overflow work across the TCP/UDP boundary.
