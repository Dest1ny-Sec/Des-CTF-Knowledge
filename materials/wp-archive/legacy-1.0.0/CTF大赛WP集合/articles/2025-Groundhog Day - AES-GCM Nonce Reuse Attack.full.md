---
title: "Groundhog Day - AES-GCM Nonce Reuse Attack"
contest: "2025"
year: "2025"
difficulty: "medium"
vuln_type: "crypto_aes"
attack_chain: "C1 = P1 ⊕ K → C1 ⊕ C2 = P1 ⊕ P2 → Two ciphertexts (C1, C2)"
key_payload: "python3 solve_final.py / flag{0ae4da33ce062c92}"
one_liner: "Groundhog Day - AES-GCM Nonce Reuse Attack"
lesson: "1. **Never reuse nonces in AES-GCM** - This completely breaks the security
2. **Known plaintext attacks** - Even partial knowledge of plaintext can lead to full recovery
3. **XOR properties** - The XOR operation is reversible when you know one of the operands
4. **Attention to detail** - The trailing newline was crucial for getting the exact keystream"
quality: "medium"
full_path: "2025-Groundhog Day - AES-GCM Nonce Reuse Attack.full.md"
meta_path: "2025-Groundhog Day - AES-GCM Nonce Reuse Attack.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Groundhog Day - AES-GCM Nonce Reuse Attack"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 6
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/deriv-security/ctf-writeups/blob/main/2025/CyberQ-CTF/crypto/Groundhog Day/README.md"
wp_author: "Deriv Security Team"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（deriv-security-ctf-writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: deriv-security-ctf-writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Groundhog Day - AES-GCM Nonce Reuse Attack

# Groundhog Day - AES-GCM Nonce Reuse Attack

## Challenge Description

This challenge demonstrates the security vulnerability of reusing a nonce in AES-GCM encryption. Two different plaintexts are encrypted with the same secret key and the same nonce.

**Challenge Parameters:**
- Encryption mode: AES-GCM
- Key size: 256 bits
- Nonce size: 96 bits (reused)
- Two ciphertexts provided: C1, C2

## Vulnerability

When the same nonce is reused with AES-GCM:
```
C1 = P1 ⊕ K
C2 = P2 ⊕ K
```

Where K is the keystream. This means:
```
C1 ⊕ C2 = P1 ⊕ P2
```

## Attack Strategy

The challenge provides:
1. Two ciphertexts (C1, C2)
2. A list of known keys used in P1 (a JSON configuration file)
3. The JSON formatting details

**Key Insight:** 
- P1 is a JSON file with key-value pairs like `{"logLevel": "lavender", ...}`
- P2 has the VALUES at the same positions where P1 has the KEY NAMES
- At position where P1 has "logLevel", P2 has "lavender"

## Solution Steps

### 1. Recover Values from P2

For each known key in P1:
```python
# At position where P1 has key name
value = (C1 ⊕ C2) ⊕ key_name
```

This recovers the corresponding value from P2.

### 2. Reconstruct P1

Build the complete P1 JSON structure:
```json
{
  "logLevel": "lavender",
  "version": "pumpkin",
  "mode": "dust",
  "service": "meadowy",
  "cache": "grape",
  "region": "pepper",
  "config": "silver",
  "target": "silver"
}
```

**Important:** The JSON has a trailing newline, making it exactly 188 bytes.

### 3. Compute Keystream

```python
K = C1 ⊕ P1
```

### 4. Submit Keystream

Submit the recovered keystream to get the flag.

## Flag

```
flag{0ae4da33ce062c92}
```

## Files

- `connect.py` - Initial connection to the challenge server
- `explore.py` - Explore the API endpoints
- `get_crib.py` - Retrieve the crib data (known keys)
- `analyze.py` - Analyze the structure to understand length requirements
- `solve_final.py` - Final working solution
- `flag.txt` - The recovered flag

## Key Takeaways

1. **Never reuse nonces in AES-GCM** - This completely breaks the security
2. **Known plaintext attacks** - Even partial knowledge of plaintext can lead to full recovery
3. **XOR properties** - The XOR operation is reversible when you know one of the operands
4. **Attention to detail** - The trailing newline was crucial for getting the exact keystream

## Running the Solution

```bash
cd "crypto/Groundhog Day"
python3 solve_final.py
