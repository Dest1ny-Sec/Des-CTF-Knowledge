---
title: "always-stego – Writeup (Misc, 361 pts, 13 solves)"
contest: "Unknown CTF"
year: "2025"
difficulty: "medium"
vuln_type: "pwn_rop"
tags:
  - "Misc"
attack_chain: "thon → text → Take the **red channel** of all pixels."
key_payload: "CTF{fr3quency_analys1s_ftw_7975491d}"
one_liner: "always-stego – Writeup (Misc, 361 pts, 13 solves)"
lesson: "|"
quality: "medium"
full_path: "Unknown CTF-always-stego – Writeup (Misc, 361 pts, 13 solves).full.md"
meta_path: "Unknown CTF-always-stego – Writeup (Misc, 361 pts, 13 solves).meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "always-stego – Writeup (Misc, 361 pts, 13 solves)"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 2
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/quocbao210/amateursCTF-Writeup/blob/main/misc/always-stego/WRITEUP.md"
wp_author: "quocbao210"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（amateursCTF-Writeup）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: amateursCTF-Writeup"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# always-stego – Writeup (Misc, 361 pts, 13 solves)

# always-stego – Writeup (Misc, 361 pts, 13 solves)

## Challenge Info

- **Category:** Misc
- **Name:** always-stego
- **Points:** 361
- **Solves:** 13
- **Description:**
  > why is it always stego? it's so frequently stego that even i just hate it all-redy...
  >
  > **Hint:** It is not any type of standard stego, but the flavortext hints apply. Random jpeg compression artifacts are just noise and shouldn't be visually interpreted.

We’re given a single image: `output.png`.

## Intuition from the Flavortext

Key hints hidden in the text:

- **"always stego"** → there is an image; we expect some kind of hiding.
- **"so frequently stego"** → suggests **frequency analysis** rather than pixel-by-pixel tricks.
- **"all-redy"** → pun on *already* / *all red* → focus on the **red channel**.
- **"Random jpeg compression artifacts are just noise and shouldn't be visually interpreted."**  
  → don’t stare at the image or try visual tricks; the data is in numerical/statistical properties.

This strongly suggests:

- Use **histograms / frequencies** of the **red channel values**, not standard LSB or visual stego.

## Core Idea

Instead of reading raw pixel bits, we treat the image as a **container for a histogram-based code**:

1. Take the **red channel** of all pixels.
2. Compute the **frequency (histogram)** of each red value (0–255).
3. Use the frequencies themselves as the data channel:
   - Specifically, look only at **even** red values (0, 2, 4, …, 254).
   - For each such bin, take **count mod 256** → one byte.
4. Concatenate these bytes and search for the flag string.

So the “stego” is encoded in the **frequency distribution** of red values, not in the visible image content.

## Exploit Script

Using `Pillow` and `numpy`:

```python
from PIL import Image
import numpy as np
import re

img = np.array(Image.open("output.png"))
histR = np.bincount(img[:, :, 0].ravel(), minlength=256)

# even bins of red, mod 256
data = bytes([count % 256 for count in histR[::2]])

flag = re.search(rb"amateursCTF\{.*?\}", data).group(0).decode()
print(flag)
```

Explanation:

- `img[:, :, 0]` – red channel of the image.
- `np.bincount(..., minlength=256)` – histogram: count of each red value 0–255.
- `histR[::2]` – only **even** red values.
- `count % 256` – each count becomes a byte.
- Regex extracts the standard flag format `amateursCTF{...}` from the decoded byte stream.

## Flag

Running the script on `output.png` gives:

```text
amateursCTF{fr3quency_analys1s_ftw_7975491d}
```

**Flag:** `amateursCTF{fr3quency_analys1s_ftw_7975491d}`

