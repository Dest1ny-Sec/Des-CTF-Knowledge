---
title: "GreyCat CTF 2025 – Layer Cake (973 pts)"
contest: "GreyCatTheFlagCTF2025"
year: "2025"
difficulty: "medium"
vuln_type: "forensic_stego"
attack_chain: "Check the File Type → Deal with the Embedded Zip → Search for the Flag"
key_payload: "|"
one_liner: "GreyCat CTF 2025 – Layer Cake (973 pts)"
lesson: "|"
quality: "medium"
full_path: "GreyCatTheFlagCTF2025-GreyCat CTF 2025 – Layer Cake (973 pts).full.md"
meta_path: "GreyCatTheFlagCTF2025-GreyCat CTF 2025 – Layer Cake (973 pts).meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "GreyCat CTF 2025 – Layer Cake (973 pts)"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/MaaSecLab/CTF-Writeups/blob/main/GreyCatTheFlagCTF2025/FORENSICS/LAYER_CAKE/README.md"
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

# GreyCat CTF 2025 – Layer Cake (973 pts)

# GreyCat CTF 2025 – Layer Cake (973 pts)

Challenge Description
---------------------
Layer cake is so good. I have an mp3 file all about layer cake. Maybe you can find the flag there?

We're given a suspicious 'layer cake.mp3' file and told to “find the flag there.” The title and description strongly hint that this file has multiple layers, possibly steganography or file-format abuse.

Step 1: Check the File Type
---------------------------
The MP3 file wouldn’t play. I checked its real nature with binwalk, a tool for finding embedded files:

    binwalk -e "layer cake.mp3"

This revealed several embedded ZIP entries, including files like:

    layers/word/document.xml,
    layers/word/styles.xml,
    layers/[Content_Types].xml,


This structure matched that of a Microsoft Word (.docx) file in disguise.

Step 2: Deal with the Embedded Zip
----------------------------------
Binwalk extracted a file named 45.zip. Trying to unzip it the normal way failed:

    unzip 45.zip
    # error: missing 69 bytes... overlapped components

So we used bsdtar, which is more forgiving with broken zips:

    bsdtar -xf 45.zip

Now I had the full word/ directory structure typical of .docx files.

Step 3: Search for the Flag
---------------------------
I tried looking in the usual document.xml, but it was empty.

So I recursively searched all files for the grey{} flag pattern:

    grep -r -oEi "grey{{[^}}]+}}" .

And found it in styles.xml:

    grey{s0_f3w_lay3r5_w00p5}

Final Flag
----------
grey{s0_f3w_lay3r5_w00p5}
