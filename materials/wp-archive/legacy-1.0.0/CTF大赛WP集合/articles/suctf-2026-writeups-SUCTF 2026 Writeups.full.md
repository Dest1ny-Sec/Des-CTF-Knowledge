---
title: "SUCTF 2026 Writeups"
contest: "suctf-2026-writeups"
year: "2026"
difficulty: "medium"
vuln_type: "crypto_knapsack"
attack_chain: "|"
key_payload: "|"
one_liner: "SUCTF 2026 Writeups"
lesson: "|"
quality: "medium"
full_path: "suctf-2026-writeups-SUCTF 2026 Writeups.full.md"
meta_path: "suctf-2026-writeups-SUCTF 2026 Writeups.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "SUCTF 2026 Writeups"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hax1ng/suctf-2026-writeups/blob/main/README.md"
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

# SUCTF 2026 Writeups

# SUCTF 2026 Writeups

Our writeups from SUCTF 2026. We solved 20 challenges across 5 categories -- here's how.

These are detailed, beginner-friendly walkthroughs that explain not just *what* we did, but *why* each step matters. If you're learning CTF, you're in the right place.

## Table of Contents

### Web (6 challenges)

| Challenge | Description | Difficulty |
|-----------|-------------|------------|
| [SU_sqli](web/SU_sqli.md) | Bypass WASM request signing and WAF to extract a flag via boolean-based blind PostgreSQL injection | Medium |
| [su_Thief](web/su_Thief.md) | Brute-force Grafana admin password, SSRF through datasource proxy to Caddy admin API, inject a file_server route to read the flag | Medium |
| [su_uri](web/su_uri.md) | Exploit DNS rebinding + CVE-2025-47912 (IPv4-in-brackets bypass) to reach an internal Docker API and create a privileged container for RCE | Hard |
| [su_wms](web/su_wms.md) | Chain five vulnerabilities in JeeWMS -- fuzzy auth bypass, REST user creation, XML entity import, arbitrary file write, and SUID date privesc | Medium-Hard |
| [su_cmsagain](web/su_cmsagain.md) | SQL injection via unsanitized cookie deserialization in YoudianCMS, chained with admin login and ThinkPHP CacheFile getshell for RCE | Hard |
| [su_note](web/su_note.md) | XSS via unescaped `</script>` tag injection, then leak the bot's flag one bit at a time using a timing oracle (`while(true){}` causes 31s timeout) | 714pt |

### Pwn (4 challenges)

| Challenge | Description | Difficulty |
|-----------|-------------|------------|
| [SU_evbuffer](pwn/SU_evbuffer.md) | Global buffer overflow in a libevent TCP/UDP server; fake evbuffer structures to hijack a callback, stack pivot to ROP chain for open/read/write | Hard |
| [su_chronosring1](pwn/su_chronosring1.md) | Kernel module page cache poisoning -- brute-force KASLR auth, overwrite `/tmp/job`'s page cache to escalate privileges | Hard |
| [chronosring](pwn/chronosring.md) | Same kernel module, different instance -- page cache poisoning via the module's view mechanism to overwrite a root-executed script | Hard |
| [subox](pwn/subox.md) | V8 JS engine (CVE-2021-38003 TheHole leak) embedded in J2V8 -- exploit Map corruption for OOB, then GOT overwrite for RCE | Hard |

### Rev (7 challenges)

| Challenge | Description | Difficulty |
|-----------|-------------|------------|
| [su_lock](rev/su_lock.md) | Rust binary with RC4-encrypted PEs (lock screen + kernel driver), modified XXTEA encryption, and a bytecode VM for flag verification | Hard |
| [SU_MvsicPlayer](rev/SU_MvsicPlayer.md) | Electron music player with a native addon implementing a custom ARX block cipher inside a bytecode VM -- decrypt the encrypted audio file | Hard |
| [SU_Easygal](rev/SU_Easygal.md) | Unity IL2CPP visual novel with 60 story nodes -- solve a knapsack DP problem to find the unique true ending path | Medium |
| [SU_Revird](rev/SU_Revird.md) | Process hollowing, exception-based IOCTLs to a kernel driver, and custom AES-128-CBC with combined round keys and merged S-box | Hard |
| [SU_West](rev/SU_West.md) | Custom Feistel cipher with 81 rounds (Journey to the West theme) -- invert the cipher mathematically and emulate handlers via Unicorn | Hard |
| [su_protocol](rev/su_protocol.md) | Themida-packed HTTP server with TEA encryption -- key hidden in PE section names, runtime memory dumping required | Hard |
| [su_old_bin](rev/su_old_bin.md) | XOR-obfuscated MIPS64 firmware with a custom modified SM4 cipher and a non-invertible mixing layer requiring brute-force preimage search | Hard |

### Crypto (1 challenge)

| Challenge | Description | Difficulty |
|-----------|-------------|------------|
| [SU_Isogeny](crypto/SU_Isogeny.md) | CSIDH-512 key exchange leaking top 311/511 bits -- recover full secret via Coppersmith's method on bilinear 2-isogeny relations | Hard |

### AI (2 challenges)

| Challenge | Description | Difficulty |
|-----------|-------------|------------|
| [su_whoistheif](ai/su_whoistheif.md) | Black-box model stealing -- recover exact Conv2d + Linear parameters, resolve sign ambiguity in matrix factorization | Hard |
| [SU_&#25105;&#19981;&#26159;&#31070;&#20599;](ai/SU_%E6%88%91%E4%B8%8D%E6%98%AF%E7%A5%9E%E5%81%B7.md) | Sequel model stealing -- extract two Conv2d + Linear layer weights using known parameters from the previous challenge and kernel factorization | Hard |

---

**Competition:** SUCTF 2026 (March 2026)

These writeups are published for educational purposes. CTF challenges are intentionally vulnerable systems designed for learning -- the techniques demonstrated here should only be applied in authorized environments.
