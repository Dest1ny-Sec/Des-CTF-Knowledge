---
title: "zongheng-2020_misc_mosaic"
contest: "image_analysis_zongheng_2020_mosaic"
year: "2020"
difficulty: "medium"
vuln_type: "misc"
attack_chain: "thon"
key_payload: "python depix.py -p mosaic.png -s images/searchimages/debruinseq_notepad_Windows10_closeAndSpaced.png -o output.png` / flag{0123468abd68abd0123} / python depix.py -p mosaic.png -s images/searchimages/debruinseq_notepad_Windows10_closeAndSpaced.png -o output.png"
one_liner: "zongheng-2020_misc_mosaic"
lesson: "|"
quality: "medium"
full_path: "image_analysis_zongheng_2020_mosaic-zongheng-2020_misc_mosaic.full.md"
meta_path: "image_analysis_zongheng_2020_mosaic-zongheng-2020_misc_mosaic.meta.md"
images_removed: true
images_removed_count: 2
schema_version: "v3.1.0-GitHub-Import"
summary: "zongheng-2020_misc_mosaic"
category: "misc"
subcategory: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 1
images_count: 2
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/DayDayDayDreaming/CTF-detailed-writeups/blob/main/misc/image_analysis_zongheng_2020_mosaic/readme.md"
wp_author: "DayDayDayDreaming"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（DayDayDayDreaming）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: DayDayDayDreaming"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# zongheng-2020_misc_mosaic

# zongheng-2020_misc_mosaic

> 2020 纵横杯 题目：misc-mosaic 
>
> 文件：mosaic.png

![](mosaic.png)

- 在Github上下载Depix脚本： https://github.com/beurtschipper/Depix
- 执行指令`python depix.py -p mosaic.png -s images/searchimages/debruinseq_notepad_Windows10_closeAndSpaced.png -o output.png`
- 输出如下：

```python
python depix.py -p mosaic.png -s images/searchimages/debruinseq_notepad_Windows10_closeAndSpaced.png -o output.png
INFO:root:Loading pixelated image from mosaic.png
INFO:root:Loading search image from images/searchimages/debruinseq_notepad_Windows10_closeAndSpaced.png
INFO:root:Finding color rectangles from pixelated space
INFO:root:Found 93 same color rectangles
INFO:root:91 rectangles left after moot filter
INFO:root:Found 2 different rectangle sizes
INFO:root:Finding matches in search image
INFO:root:Removing blocks with no matches
INFO:root:Splitting single matches and multiple matches
INFO:root:[16 straight matches | 72 multiple matches]
INFO:root:Trying geometrical matches on single-match squares
INFO:root:[16 straight matches | 72 multiple matches]
INFO:root:Trying another pass on geometrical matches
INFO:root:[16 straight matches | 72 multiple matches]
INFO:root:Writing single match results to output
INFO:root:Writing average results for multiple matches to output
INFO:root:Saving output image to: output.png
```

- 打开output.png可以读出图片内容为0123468abd68abd0123

![](output.png)

- 补全至flag格式：flag{0123468abd68abd0123}