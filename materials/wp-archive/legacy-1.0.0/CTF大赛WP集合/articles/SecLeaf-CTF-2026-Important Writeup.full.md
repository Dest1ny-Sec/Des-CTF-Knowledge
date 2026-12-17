---
title: "Important Writeup"
contest: "SecLeaf-CTF-2026"
year: "2026"
difficulty: "medium"
vuln_type: "forensic_stego"
tags:
  - "Forensics"
attack_chain: "file Important.jpg → Important.jpg: Zip archive data"
key_payload: "|"
one_liner: "Important Writeup"
lesson: "|"
quality: "medium"
full_path: "SecLeaf-CTF-2026-Important Writeup.full.md"
meta_path: "SecLeaf-CTF-2026-Important Writeup.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Important Writeup"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 7
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/N4P1x/Writeups/blob/main/SecLeaf-CTF-2026/forensics/Important Writeup.md"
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

# Important Writeup

## CTF Writeup — “Important.jpg” (Forensics)

**Author:** N4P1  
**Category:** Forensics  
**Flag:** `SecLeaf{extensions_can_lie}`

---

### Objective

A file named `Important.jpg` was provided. The task was to inspect it, determine its real format, and recover a hidden flag.

At first glance, the file appeared to be a normal image, but forensic analysis suggested otherwise.

---

### Step 1 — Identify Actual File Type

The first step was to verify the real file type using the `file` command:

```bash
file Important.jpg
```

**Output:**

```
Important.jpg: Zip archive data
```

### Observation:

Despite the `.jpg` extension, the file is actually a ZIP archive. This indicates simple file extension spoofing.

---

### Step 2 — Inspect Metadata

ExifTool was used to check embedded metadata:

```bash
exiftool Important.jpg
```

Key findings:

- File Type: ZIP
    
- Contains: `flag.txt`
    
- No encryption or password protection
    
- Single compressed file inside archive
    

This confirmed that the payload is directly accessible.

---

### Step 3 — Extract Archive

The archive was extracted using:

```bash
unzip Important.jpg
```

This produced:

```
inflating: flag.txt
```

---

### Step 4 — Retrieve Flag

The extracted file was read:

```bash
cat flag.txt
```

Output:

```
SecLeaf{extensions_can_lie}
```

---

### Conclusion

This challenge demonstrates a basic but important forensic concept:

> File extensions are not reliable indicators of actual file formats.

The file was intentionally disguised as a JPEG while actually being a ZIP archive containing the flag.

---

### Key Lessons

- Always verify file type using `file`, not extension
    
- Use `binwalk` for embedded payload detection
    
- Simple CTF forensics often rely on misdirection rather than complexity
    

---

### Tools Used

- `file`
    
- `exiftool`
    
- `unzip`
    
- `binwalk`
    

---

If you want, I can rewrite it in a more “CTF blog style” or a shorter submission version.