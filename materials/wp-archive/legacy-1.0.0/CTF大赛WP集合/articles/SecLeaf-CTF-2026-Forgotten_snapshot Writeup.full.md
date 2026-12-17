---
title: "Forgotten_snapshot Writeup"
contest: "SecLeaf-CTF-2026"
year: "2026"
difficulty: "medium"
vuln_type: "forensic_image"
tags:
  - "Forensics"
  - "Steganography"
attack_chain: "identify -verbose snapshot.jpg → SecLeaf{metadata_never_lies}"
key_payload: "|"
one_liner: "Forgotten_snapshot Writeup"
lesson: "Even when someone tries to delete or hide data, file metadata (especially JPEG comments) can survive. Always check metadata first in forensics challenges involving \"recovered\" or \"damaged\" files."
quality: "medium"
full_path: "SecLeaf-CTF-2026-Forgotten_snapshot Writeup.full.md"
meta_path: "SecLeaf-CTF-2026-Forgotten_snapshot Writeup.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Forgotten_snapshot Writeup"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 2
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/N4P1x/Writeups/blob/main/SecLeaf-CTF-2026/forensics/Forgotten_snapshot Writeup.md"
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

# Forgotten_snapshot Writeup

**Writeup for N4P1**

### Challenge: Forgotten_snapshot
**Category:** Forensics / Steganography  
**Points:** 100  
**Solves:** 438  

---

### Description
We recovered this image from a damaged backup archive.  
Analysts believe the original owner attempted to conceal sensitive information before deletion.  
Some image data may have survived recovery.

**Flag format:** `SecLeaf{}`

---

### Solution

The provided image was a classic meme ("YOUR NEXT.") of a guy staring intensely.

Since it was recovered from a **damaged backup** and the description hinted that the owner tried to hide information before deletion, I immediately suspected **metadata** or hidden remnants in the file structure.

I used the following command to inspect the image:

```bash
identify -verbose snapshot.jpg
```

(or alternatively `exiftool snapshot.jpg`)

In the **JPEG Comment** field, I found the hidden flag:

```
SecLeaf{metadata_never_lies}
```

---

### Key Takeaway
Even when someone tries to delete or hide data, file metadata (especially JPEG comments) can survive. Always check metadata first in forensics challenges involving "recovered" or "damaged" files.

---

**Solved by:** N4P1  

---
