---
title: "Remember the welding challenge from last year?"
contest: "CIT-CTF-2025"
year: "2025"
difficulty: "medium"
vuln_type: "pwn_heap"
attack_chain: "|"
key_payload: "|"
one_liner: "Remember the welding challenge from last year?"
lesson: "|"
quality: "medium"
full_path: "CIT-CTF-2025-Remember the welding challenge from last year.full.md"
meta_path: "CIT-CTF-2025-Remember the welding challenge from last year.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Remember the welding challenge from last year?"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/ctf-cit/CIT-CTF-2025/blob/main/osint/remember_the_welding/remember_the_welding.md"
wp_author: "ctf-cit"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（CIT-CTF-2025）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: CIT-CTF-2025"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Remember the welding challenge from last year?

# Remember the welding challenge from last year? 

I got a job at this oil rig doing some pipe welding. I need a new welding helmet and I think I found a good one..

There is someone selling one on the 'ole Ebay just like this, but I'm going to see if the 'ole feller will let me pick it up in-person. While I'm out there.. maybe I'll grab a bite to eat. My per diem at the new job allows me to fine dine, so maybe I'll check the 'ole Michelin Guide and see what is going on in the area with some Bib Gourmands..

Now that I'm looking... I'm in the mood for a really good Chicken Tikka. Any ideas on where I can find one a bit West from the seller's area?

**Flag format will be the restaurant's name wrapped in `CIT{}`**

## Solution

The challenge image was an absolutely bombshell welding mask with a beautiful graphic of the Joker and a roulette wheel.

The challenge description mentions Ebay which is a big hint on where to exactly look deeper. Reverse image searching this challenge file, you will come across a few similar masks.

The specific Ebay listing was [this](https://www.ebay.com/itm/134801016021?_skw=welding%20helmet%20joker&itmmeta=01JSVZ65HZ99PREPWDWS326QB3&itmprp=enc%3AAQAKAAAA8FkggFvd1GGDu0w3yXCmi1fF0rdij2wF7QOpJEQO5eY%2Brf6q2baoMEh941YT%2FRXg5FJ3rfwSvbGQh2Hidb4saVeSi6NbxyCcqoIQNGKx75C%2FIdQa0LbmX78Roi%2FIgVN1OFwjy0UrW5XeWwWidmH9W2qCGWipVPr0dNMG40CTsO74VYd4xiNZ9XUkSIXIMVoqOUScXL4J5u7ae6159IP83spLaCUOFAClHjBl1wh4L7luPZ6MXfr%2BFqSrNh9VLg3WZ4Wn0VqisB%2FnH%2BZ8OqTBkD3impSLBpLQSR9tUh7y%2BQC2BCX4Rn8CzfK8S31z6JMgew%3D%3D%7Ctkp%3ABk9SR5rZmP_OZQ&LH_BIN=1) one here.

Looking at the details of the listing, you can see the seller is based in Ontario, California. The challenge mentions the Michelin Guide, Indian food, and Bib Gourmands, which are cheaper alternatives to Michelin starred restaurants. Looking at guide for Bib Gourmands near Ontario, you will come across an Indian restaurant named **Manohar's Delhi Palace** which is the flag.


## Flag

> `CIT{Manohar's Delhi Palace}`
