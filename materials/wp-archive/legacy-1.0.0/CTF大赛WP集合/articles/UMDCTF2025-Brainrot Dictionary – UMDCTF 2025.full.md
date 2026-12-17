---
title: "Brainrot Dictionary – UMDCTF 2025"
contest: "UMDCTF2025"
year: "2025"
difficulty: "medium"
vuln_type: "pwn"
attack_chain: "find <upload_dir> -name \"*.brainrot\" | xargs sort | uniq"
key_payload: "|"
one_liner: "Brainrot Dictionary – UMDCTF 2025"
lesson: "|"
quality: "medium"
full_path: "UMDCTF2025-Brainrot Dictionary – UMDCTF 2025.full.md"
meta_path: "UMDCTF2025-Brainrot Dictionary – UMDCTF 2025.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Brainrot Dictionary – UMDCTF 2025"
category: "pwn"
subcategory: "pwn"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 1
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/MaaSecLab/CTF-Writeups/blob/main/UMDCTF2025/WEB/BRAINROT-DICTIONARY/README.md"
wp_author: "MaaSecLab"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（MaaSecLab-CTF-Writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: MaaSecLab-CTF-Writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Brainrot Dictionary – UMDCTF 2025

# Brainrot Dictionary – UMDCTF 2025

## Problem Description

The challenge allowed users to upload `.brainrot` files, which were processed and displayed on the `/dict` page. Internally, the server executed the following command:

```bash
find <upload_dir> -name "*.brainrot" | xargs sort | uniq
```
This meant that all uploaded .brainrot files were collected using find, passed to xargs, and then sorted and deduplicated using sort and uniq. The final result was printed to the /dict page.

The objective was to retrieve the contents of a flag.txt file located on the server, which was not directly accessible.

Solution
The vulnerability lay in how the sort command interpreted filenames passed through xargs. Specifically, if a filename began with a dash (-), sort would treat it as a command-line option rather than a filename. This created a classic argument injection scenario.

To exploit this, we uploaded a file named:

-eflag.brainrot

When /dict was accessed, the filename -eflag.brainrot was passed as an argument to sort. Since -e is a valid option for sort (in some implementations), it altered how sort processed input, causing the output to include unintended file content.

This worked because xargs and sort were used without safe-guards like --, which is commonly used to signal the end of options. Without this, filenames that begin with dashes can be interpreted as flags, resulting in undefined or exploitable behavior.
