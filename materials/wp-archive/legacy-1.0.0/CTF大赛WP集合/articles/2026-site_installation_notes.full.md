---
title: "site_installation_notes"
contest: "2026"
year: "2026"
difficulty: "medium"
vuln_type: "web"
attack_chain: "|"
key_payload: "|"
one_liner: "site_installation_notes"
lesson: "|"
quality: "medium"
full_path: "2026-site_installation_notes.full.md"
meta_path: "2026-site_installation_notes.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "site_installation_notes"
category: "web"
subcategory: "web"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/ZebaLive/ctf-writeups/blob/main/docs/2026/bsides-vilnius/web/operation/challenge/site_installation_notes.md"
wp_author: "ZebaLive"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（ZebaLive-ctf-writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: ZebaLive-ctf-writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# site_installation_notes

## SITE INSTALLATION & COMMISSIONING REPORT
**Date**: 2025-05-20
**Technician**: Brian Brandson (ID: 8842)
**Site**: Perimeter Watchtower 9 (South Sector)

## DEVICE DETAILS

**Model**: Dahua SD49225XA-HNR (PTZ)
**S/N**: 4K02F84PAZ00088
**Firmware**: V2.800.0000000.8.R (Note: Do not update. Custom drone telemetry patch applied.)

## NETWORK CONFIG

**IP Address**: 95.217.7.4
**Port**: 8080 (HTTP) / 554 (RTSP - Disabled for bandwidth)

## INSTALLATION NOTES

- Mounted on 6m pole. Line of sight clear to South Field.
- User "admin" disabled for security reasons.

**Power**: Solar/Battery backup. (*Note: Night vision draws heavy load, might flicker if battery low.*)
