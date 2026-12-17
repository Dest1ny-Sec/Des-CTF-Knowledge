---
title: "README"
contest: "DownUnderCTF-2025"
year: "2025"
difficulty: "medium"
vuln_type: "pwn_kernel"
tags:
  - "pwn"
attack_chain: "|"
key_payload: "|"
one_liner: "README"
lesson: "|"
quality: "medium"
full_path: "DownUnderCTF-2025-README.full.md"
meta_path: "DownUnderCTF-2025-README.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "README"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/DownUnderCTF/Challenges_2025_Public/blob/main/pwn/rolling_around/README.md"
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

# README

Rolling Around
======================

- **Category**: pwn
- **Difficulty**: hard
- **Author**: ItsIronicIInsist

I've decided that we really need to extend extended BPF further, so I've added a new instruction! Have fun ROL'ing to your hearts content.

Note - the commit the kernel is based off of is: `f66bc387efbee59978e076ce9bf123ac353b389c`

---

### Handout files

- [./publish/bzImage](./publish/bzImage)
- [./publish/initramfs.cpio.gz](./publish/initramfs.cpio.gz)
- [./publish/kernel.patch](./publish/kernel.patch)
- [./publish/run.sh](./publish/run.sh)
