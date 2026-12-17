---
title: "MemGhost Writeup"
contest: "SecLeaf-CTF-2026"
year: "2026"
difficulty: "medium"
vuln_type: "crypto_hash"
tags:
  - "Forensics"
  - "Memory"
  - "Analysis"
attack_chain: "md5sum \"memory (2).bin\" → 019fcb4b2f8de31aa74c62c1f5566f48  memory (2).bin → Download the attached file: `memory (2).bin`"
key_payload: "|"
one_liner: "MemGhost Writeup"
lesson: "|"
quality: "medium"
full_path: "SecLeaf-CTF-2026-MemGhost Writeup.full.md"
meta_path: "SecLeaf-CTF-2026-MemGhost Writeup.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "MemGhost Writeup"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 3
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/N4P1x/Writeups/blob/main/SecLeaf-CTF-2026/forensics/MemGhost Writeup.md"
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

# MemGhost Writeup

### Challenge: MemGhost
**Category:** Forensics / Memory Analysis  
**Solver:** N4P1  
**Flag:** `SecLeaf{019fcb4b2f8de31aa74c62c1f5566f48}`

---

### Challenge Description
> A beautiful mess of memory. Corrupted, chaotic… and incredibly generous.  
> Flags? Oh, you’ll find plenty. Seriously this file loves giving them away.  
> Go ahead. Submit one. If it’s wrong, just try another. There’s always more waiting for you 🙂  
> **Flag format:** `SecLeaf{answer}`

---

### Solution

When opening the file `memory (2).bin`, it immediately becomes clear that it is a **memory dump** containing many concatenated HTTP responses mixed with garbage data.

Inside the dump, there are **dozens of fake flags** such as:
- `SecLeaf{y0u_f0und_m3_haha_n0pe}`
- `SecLeaf{alm0st_th3r3_just_k1dd1ng}`
- `SecLeaf{n1c3_try_th1s_1snt_1t}`
- and many more...

These are all **red herrings** designed to waste time.

---

### The Key Insight

The challenge name "**track the HTTP**" and the hint "**MemGhost**" (Memory Ghost) suggest we should look beyond the obvious strings.

Scattered in the memory dump, the string **`md5sum virustotal`** appears multiple times. This is a strong hint that the intended solution involves calculating the **MD5 hash** of the entire file.

### Steps to Solve:

1. Download the attached file: `memory (2).bin`

2. Compute the MD5 hash of the **whole file**:

```bash
md5sum "memory (2).bin"
```

**Output:**
```
019fcb4b2f8de31aa74c62c1f5566f48  memory (2).bin
```

3. Wrap it in the flag format:

**Final Flag:**
```
SecLeaf{019fcb4b2f8de31aa74c62c1f5566f48}
```

---

### Why This Works
The challenge creators filled the memory dump with many tempting fake flags to mislead solvers. The real flag was hidden **in plain sight** as the MD5 hash of the artifact itself — a classic forensics trick.

---

**Solved by:** N4P1

---

