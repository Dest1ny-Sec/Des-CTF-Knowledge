---
title: "Challenge Writeup — Travel Playlist"
contest: "PascalCTF-2026"
year: "2026"
difficulty: "medium"
vuln_type: "pwn_rop"
attack_chain: "|"
key_payload: "|"
one_liner: "Challenge Writeup — Travel Playlist"
lesson: "|"
quality: "medium"
full_path: "PascalCTF-2026-Challenge Writeup — Travel Playlist.full.md"
meta_path: "PascalCTF-2026-Challenge Writeup — Travel Playlist.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Challenge Writeup — Travel Playlist"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/MaaSecLab/CTF-Writeups/blob/main/PascalCTF-2026/WEB/Travel Playlist/README.md"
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

# Challenge Writeup — Travel Playlist

# Challenge Writeup — Travel Playlist

## Description
This challenge involves an API endpoint intended to return JSON data based on an index value. By supplying out-of-bounds input, the application reveals that it is attempting to read files from disk. This behavior can be abused to perform a path traversal and read arbitrary files, ultimately allowing the flag to be retrieved from the filesystem.

## Initial Endpoint Behavior

The application exposes the following endpoint `POST /api/get_json` which expects JSON input containing an index value.

A valid index returns a JSON object representing a playlist entry.

![[Pasted image 20260202203013.png]]
## Out-of-Bounds Behavior

When an invalid index is supplied, such as a negative value, the server responds with an error indicating that a file was not found. This suggests the backend is likely using the index value to construct a file path on disk rather than strictly validating it.

![[Pasted image 20260202203037.png]]
## Path Traversal

Since the index value is not properly sanitized, directory traversal sequences can be supplied instead of a numeric index. By using relative path traversal, arbitrary files can be read.

The server responds with the contents of the file.

![[Pasted image 20260202203117.png]]

