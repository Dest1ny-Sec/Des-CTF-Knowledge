---
title: "gongfang_2020_web_favorite_number"
contest: "gongfang_2020_web_favorite_number"
year: "2020"
difficulty: "medium"
vuln_type: "pwn"
attack_chain: "stuff既要满足设定的数组条件也要满足首元素不相等。 → 要求num全是数字，大小写不敏感，跨行检测。 → 最后是个黑名单，把常用的都排除了，num中不可以包含flag字样。"
key_payload: "|"
one_liner: "gongfang_2020_web_favorite_number"
lesson: "|"
quality: "medium"
full_path: "gongfang_2020_web_favorite_number-gongfang_2020_web_favorite_number.full.md"
meta_path: "gongfang_2020_web_favorite_number-gongfang_2020_web_favorite_number.meta.md"
images_removed: true
images_removed_count: 6
schema_version: "v3.1.0-GitHub-Import"
summary: "gongfang_2020_web_favorite_number"
category: "pwn"
subcategory: "pwn"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 6
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/DayDayDayDreaming/CTF-detailed-writeups/blob/main/web/gongfang_2020_web_favorite_number/gongfang_2020_web_favorite_number.md"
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

# gongfang_2020_web_favorite_number

## 一. 题目描述

![image-20210209230917794](images/image-20210209230917794.png)

这是一段php代码，在本题中我们要用post方法提交两个参数stuff和num，并且stuff和num要满足一定的绕过条件才行。

1. stuff既要满足设定的数组条件也要满足首元素不相等。

2. 要求num全是数字，大小写不敏感，跨行检测。

   -i：表示不区分大小写

   -m：表示多行匹配

3. 最后是个黑名单，把常用的都排除了，num中不可以包含flag字样。

如果绕过了上述的检测，那么就可以通过传入的num参数执行系统命令system。

## 二. 分析

- 首先分析第一个绕过，有数组的key溢出问题：

  （这个数字是特定的2^32）

  于是可以构造payload：`stuff[4294967296]=admin&stuff[1]=user&num=123`

  ![image-20210209231637403](images/image-20210209231637403.png)

  

- 然后第二个条件可以使用换行符%0a绕过，如下图所示：

  ![image-20210216232444103](images/image-20210216232444103.png)

  使用burpsuite对包进行修改转发，得到如下图所示的结果：

  ![image-20210216232634067](images/image-20210216232634067.png)

  接下来：执行`ls -i /`，这个命令会显示出文件的inode号，inode存储文件的详细信息。因为代码中的绕过中num不能包含flag字样，所以使用inode号显示出flag。

  ![image-20210216233212342](images/image-20210216233212342.png)

  最后得到flag文件的内容：

  ![image-20210216233906467](images/image-20210216233906467.png)

  

  使用`绕过单双引号检测。tac命令跟cat命令一样都是输出文件的内容，cat是从第一行开始按照顺序输出文件内容，而tac是从最后一行开始倒序输出文件内容。

