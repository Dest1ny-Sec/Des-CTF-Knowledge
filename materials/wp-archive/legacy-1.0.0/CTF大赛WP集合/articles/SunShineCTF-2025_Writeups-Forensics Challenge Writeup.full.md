---
title: "Forensics Challenge Writeup"
contest: "SunShineCTF-2025_Writeups"
year: "2025"
difficulty: "medium"
vuln_type: "forensic"
attack_chain: "word/embeddings/oleObject1.bin → fha{g0yr_g0yr_zl_o3y0i3q!}"
key_payload: "|"
one_liner: "Forensics Challenge Writeup"
lesson: "|"
quality: "medium"
full_path: "SunShineCTF-2025_Writeups-Forensics Challenge Writeup.full.md"
meta_path: "SunShineCTF-2025_Writeups-Forensics Challenge Writeup.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Forensics Challenge Writeup"
category: "forensic"
subcategory: "forensic"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 4
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/muralikrish9/SunShineCTF-2025_Writeups/blob/main/t0le t0le/inject_cat_flag.md"
wp_author: "muralikrish9"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（SunShineCTF-2025_Writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: SunShineCTF-2025_Writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Forensics Challenge Writeup

# Forensics Challenge Writeup

## Challenge Description
We were given a suspicious DOCX file from a CCDC inject. The business team member seemed obsessed with a cat image, but the note explicitly stated that *this is not a steganography challenge*. The flag format was specified as `sun{}`.

---

## Step 1: Inspect the DOCX File
A `.docx` is just a ZIP archive. Unzipping it revealed the usual `word/` directory structure. Inside, there was an interesting file:

```
word/embeddings/oleObject1.bin
```

This suggested an embedded OLE object.

---

## Step 2: Examine the OLE Object
Opening `oleObject1.bin` revealed a Base64-encoded string:

```
fha{g0yr_g0yr_zl_o3y0i3q!}
```

---

## Step 3: Decode the Hidden String
The string already looked close to the target format (`fha{}`). Notably, the challenge text inside the document mentioned “tOle tOle my beloved,” hinting at a ROT13 transformation.

Applying ROT13 produced:

```
sun{t0le_t0le_my_b3l0v3d!}
```

---

## Step 4: Verify
- Format matches `sun{}`.
- Transformation (ROT13) is supported by the hint.
- No need for image steganography, as explicitly stated.

---

## Final Flag
```
sun{t0le_t0le_my_b3l0v3d!}
```

