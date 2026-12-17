---
title: "s34hunka"
contest: "forensic_and_info_retrieval_xctf_2020_huaweictf_s34hunka"
year: "2020"
difficulty: "medium"
vuln_type: "pwn_rop"
attack_chain: "thon"
key_payload: "flag{Let'5_P41nt_wI7h_eXcEl}"
one_liner: "s34hunka"
lesson: "|"
quality: "medium"
full_path: "forensic_and_info_retrieval_xctf_2020_huaweictf_s34hunka-s34hunka.full.md"
meta_path: "forensic_and_info_retrieval_xctf_2020_huaweictf_s34hunka-s34hunka.meta.md"
images_removed: true
images_removed_count: 4
schema_version: "v3.1.0-GitHub-Import"
summary: "s34hunka"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 1
images_count: 4
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/DayDayDayDreaming/CTF-detailed-writeups/blob/main/misc/forensic_and_info_retrieval_xctf_2020_huaweictf_s34hunka/xctf-2020-huaweictf_s34hunka.md"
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

# s34hunka



# s34hunka

> 2020 12 23 https://huaweictf.xctf.org.cn/
>
> original writeup: https://www.xctf.org.cn/library/details/55599c9c17ea0e8ca0b094adbe075a03a7321599/

题目描述：在excel中画画

>  相关文件: s34hunka.xlsx

表格形式：excel中每个单元格cell被填充了颜色，呈现出一张图。每个像素的颜色是每个单元格的背景色。

# Information Retrieval

- 放大仔细观察图片左上角有隐隐约约的flag字样（我眼瞎 没看到 猜测在这 不知道是不是 建议找像素眼来观察）

![](s34hunka_barely_discovered_flag.png)

- 在文件属性处可以看到作者与标题。
- 堀内辰男，日本长野人，退休后想到了在电脑上用Excel来作画的金点子，创作出了一幅幅精美的日式风格山水风景画作

![](s34hunka_file_property.png)

google image搜索s34hunka，可以在如下网站找到原图

- www2.odn.ne.jp
- http://www2.odn.ne.jp/~cbl97790/shinsakutenjishitu2.htm
- Find the original picture(`s34hunka.jfif`) at the site above. 

s34hunka.jfif:

![](s34hunka.jfif)

# flag Extraction

```python
from PIL import Image
from openpyxl import load_workbook

img = Image.open('s34hunka.jfif')
pixels = img.load()
width, height = img.size

wb = load_workbook('s34hunka.xlsx')
ws = wb.active

for j in range(height):
    for i in range(width):
        c = ws.cell(j + 1,i + 1)
        p = pixels[i,j]
        color = ''.join('%02X'%t for t in p)
        if color == c.fill.fgColor.rgb[2:]:
            pixels[i,j] = (255, 255, 255)
        else:
            pixels[i,j] = (0, 0, 0)
            
img.save("myresult.png")
```

- Script execution result:

![](myresult.png)

- flag:    `flag{Let'5_P41nt_wI7h_eXcEl}`



这题做不出的主要原因是，第一次接触这类型的题（翻译一下：太菜了）。其实看到题目这么奇怪，就应该立即要素警觉，打开google搜索。看不到隐隐约约的flag都没关系，只要在google搜索到原图，相信还是能意识到将两幅图进行对比一下的，只要进行了对比，这题就做出来了。题目难度很小，分值在100以下。

