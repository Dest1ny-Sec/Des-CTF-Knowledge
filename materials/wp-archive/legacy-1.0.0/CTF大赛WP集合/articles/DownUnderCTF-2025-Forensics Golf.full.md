---
title: "Forensics Golf"
contest: "DownUnderCTF-2025"
year: "2025"
difficulty: "medium"
vuln_type: "forensic"
attack_chain: "The super block (which is only 1024 bytes) → The block descriptor (64 bytes) → The root directory inode (256 bytes)"
key_payload: "python solve.py localhost 6723` for the client."
one_liner: "Forensics Golf"
lesson: "|"
quality: "medium"
full_path: "DownUnderCTF-2025-Forensics Golf.full.md"
meta_path: "DownUnderCTF-2025-Forensics Golf.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Forensics Golf"
category: "forensic"
subcategory: "forensic"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/DownUnderCTF/Challenges_2025_Public/blob/main/misc/for_golf_hard/solve/WRITEUP.md"
wp_author: "DownUnderCTF"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（DownUnderCTF-2025）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: DownUnderCTF-2025"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Forensics Golf

# Forensics Golf

## Writeup

The hard part of this challenge is getting the total bytes received from the sever under 24kb. The image is not that large but with a block size of 4096 this only gives you 6 blocks you can read.

The good news is you can read small fragments from the server effectively and the blocks you need are...

1. The super block (which is only 1024 bytes)
2. The block descriptor (64 bytes)
3. The root directory inode (256 bytes)
4. The root directory (4096 bytes)
5. Three sub directories (4096+256 for the inode)
6. The flag (4096 bytes)

In total this is 22848 bytes. You can optimize this further though.

You can test this locally with `go run . -listen-nbd localhost:6723 -nbd-write-limit-per-client 24576` on the server and `python solve.py localhost 6723` for the client.