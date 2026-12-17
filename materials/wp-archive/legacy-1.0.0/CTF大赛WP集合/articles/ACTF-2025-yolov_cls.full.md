---
title: "yolov?_cls"
contest: "ACTF-2025"
year: "2025"
difficulty: "medium"
vuln_type: "pwn_rop"
attack_chain: "|"
key_payload: "|"
one_liner: "yolov?_cls"
lesson: "|"
quality: "medium"
full_path: "ACTF-2025-yolov_cls.full.md"
meta_path: "ACTF-2025-yolov_cls.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "yolov?_cls"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/team-s2/ACTF-2025/blob/main/misc/yolo_cls/README.md"
wp_author: "team-s2"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（ACTF-2025）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: ACTF-2025"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# yolov?_cls

# yolov?_cls

An easy adversarial attack challenge, you need to input image into yolo-cls model, and two yolo-cls model will classify your image as two different classes.

The most difficult part of this challenge is to debug the program and find out how yolo preprocess the image before deep learning.

You can just add the preprocessing steps in your attack code, define loss as the sum of CrossEntropyLoss of two models, and attack it using FGSM or other algorithm.

Detail code is in solve.ipynb, and if you have better solution and better result (e.g. max_diff <= 1), please tell me.