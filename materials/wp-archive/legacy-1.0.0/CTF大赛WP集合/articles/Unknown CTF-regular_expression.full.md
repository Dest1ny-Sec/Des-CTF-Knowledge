---
title: "regular_expression"
contest: "Unknown CTF"
year: "2025"
difficulty: "medium"
vuln_type: "misc"
attack_chain: "|"
key_payload: "|"
one_liner: "regular_expression"
lesson: "|"
quality: "medium"
full_path: "Unknown CTF-regular_expression.full.md"
meta_path: "Unknown CTF-regular_expression.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "regular_expression"
category: "misc"
subcategory: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/DayDayDayDreaming/CTF-detailed-writeups/blob/main/mass/pengsj_notes/regular_expression.md"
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

# regular_expression

## 一.简介

正则表达式是一种文本模式，包括普通字符和特殊字符（称为“元字符”）。

正则表达式使用单个字符串来描述、匹配一系列匹配某个句法规则的字符串。

## 二. 语法

`+`号代表前面的字符必须出现至少1次或者多次。

`*`号代表前面的字符可以不出现或者多次。

`？`号代表前面的字符最多只可以出现一次。



`[ABC]`：匹配[]中出现的所有字符

`[^ABC]`：匹配除了[]中字符的所有字符

`[A-Z]`表示一个区间，匹配所有大写字母

`.`：匹配所有除换行符（\n,\r)之外的任何单个字符，相当于`[^\n\r]`.

`[\s\S]`：匹配所有。\s是匹配所有空白符，包括换行，\S非空白符。

`\w`：匹配字母、数字、下划线。等价于`[A-Za-z0-9_]`。



转义符：如果要查找字符串中的`*`符号，则需要对`*`进行转义，即在其前面加一个\

因为在正则表达式中`*`具有特殊意义。



`$`：匹配输入字符串的结束位置。

`()`：标记一个子表达式的开始和结束为止。

`{}`：指定一个给定组件必须要出现多少次才能满足匹配。`{n}`匹配确定的n次； `{n,}`至少匹配n次； `{n,m}`最少匹配n次，最多匹配m次。



exp1(?=exp2)：查找exp2前面的exp1

(?<=exp2)exp1：查找exp2后面的exp1

exp1(?!exp2)：查找后面不是exo2的exp1

(?<!exp2)exp1：查找前面不是exp2的exp1



0-9还可以表示成\d