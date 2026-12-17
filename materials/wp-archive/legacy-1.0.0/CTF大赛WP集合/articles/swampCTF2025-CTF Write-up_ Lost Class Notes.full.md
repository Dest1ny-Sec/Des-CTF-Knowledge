---
title: "CTF Write-up: Lost Class Notes"
contest: "swampCTF2025"
year: "2025"
difficulty: "medium"
vuln_type: "forensic"
attack_chain: "**Analyzing the Virtual Hard Disk** → **Inspecting Deleted Files** → **Recovering the Lost Notes**"
key_payload: "|"
one_liner: "CTF Write-up: Lost Class Notes"
lesson: "|"
quality: "medium"
full_path: "swampCTF2025-CTF Write-up_ Lost Class Notes.full.md"
meta_path: "swampCTF2025-CTF Write-up_ Lost Class Notes.meta.md"
images_removed: true
images_removed_count: 1
schema_version: "v3.1.0-GitHub-Import"
summary: "CTF Write-up: Lost Class Notes"
category: "forensic"
subcategory: "forensic"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 1
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/MaaSecLab/CTF-Writeups/blob/main/swampCTF2025/FORENSICS/Homework_Help/README.md"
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

# CTF Write-up: Lost Class Notes

# CTF Write-up: Lost Class Notes  

## Challenge Description  
> *I accidentally lost some of my class notes! Can you help me recover it?*  
> *(Note: Unzipped size is 4GB)*  

### Provided Files  
- `SWAMP_D_image.zip` → Extracts to `SWAMP (D) image.vhd` (Virtual Hard Disk)  

---

## Solution  

1. **Analyzing the Virtual Hard Disk**  
   Since a `.vhd` file is provided, we use **Autopsy** to examine its contents.  

2. **Inspecting Deleted Files**  
   While browsing the file system, we notice several deleted files. This makes us curious, prompting a deeper inspection.  

3. **Recovering the Lost Notes**  
   - Navigating to the deleted files section, we find a file named **"Hacking Notes"**.  
   - Upon opening it, we discover the **flag**! 🎉  

![Flag Found](found.png)  

---

### Tools Used  
- **Autopsy** (Digital Forensics Platform)  


