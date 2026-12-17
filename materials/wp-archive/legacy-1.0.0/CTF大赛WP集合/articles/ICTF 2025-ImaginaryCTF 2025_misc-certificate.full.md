---
title: "ImaginaryCTF 2025/misc-certificate"
contest: "ICTF 2025"
year: "2025"
difficulty: "medium"
vuln_type: "reverse_mobile"
tags:
  - "misc"
attack_chain: "https://eth007.me/cert/ → js"
key_payload: "ctf{7b4b3965}"
one_liner: "ImaginaryCTF 2025/misc-certificate"
lesson: "|"
quality: "medium"
full_path: "ICTF 2025-ImaginaryCTF 2025_misc-certificate.full.md"
meta_path: "ICTF 2025-ImaginaryCTF 2025_misc-certificate.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "ImaginaryCTF 2025/misc-certificate"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 6
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/paveledits/Writeups/blob/main/ICTF 2025/misc-certificate/Writeup.md"
wp_author: "paveledits"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（paveledits-Writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: paveledits-Writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# ImaginaryCTF 2025/misc-certificate

# ImaginaryCTF 2025/misc-certificate

Writeup for the Challenge "certificate" misc category in ICTF 2025 playing with THEM?!

---

**Category:** misc

**Author:** Eth007

**Descritopn:** As a thank you for playing our CTF, we're giving out participation certificates! Each one comes with a custom flag, but I bet you can't get the flag belonging to Eth007!

**Flag Format:** ictf{\*}

---

## Challenge

We are given a certificate generator at:

```
https://eth007.me/cert/
```

The HTML/JS shows how the flag is created. Inside the script there is a function:

```js
function customHash(str){
  let h = 1337;
  for (let i=0;i<str.length;i++){
    h = (h * 31 + str.charCodeAt(i)) ^ (h >>> 7);
    h = h >>> 0;
  }
  return h.toString(16);
}

function makeFlag(name){
  const clean = name.trim() || "anon";
  const h = customHash(clean);
  return `ictf{${h}}`;
}
```

The SVG certificate stores the flag inside the `<desc>` tag.

However, if you type `Eth007` as the participant name, the code replaces it with `REDACTED`:

```js
if (name == "Eth007") {
    name = "REDACTED"
}
```

So we can’t just generate it directly from the site.

---

## Solution

We run the custom hash function locally with the input `"Eth007"`. That produces:

```
7b4b3965
```

So the final flag is:

```
ictf{7b4b3965}
```

---

## Flag

```
ictf{7b4b3965}
```

