---
title: "EpicSales – Highest Average Rating (SQL)"
contest: "deadfaceCTF-2025-Writeups"
year: "2025"
difficulty: "medium"
vuln_type: "ai"
attack_chain: "mysql --ssl=0 -h env01.deadface.io -u epicsales -p'Slighted3-Charting-Valium' epicsales_db → sql → **Connect to MySQL**"
key_payload: "|"
one_liner: "EpicSales – Highest Average Rating (SQL)"
lesson: "|"
quality: "medium"
full_path: "deadfaceCTF-2025-Writeups-EpicSales – Highest Average Rating (SQL).full.md"
meta_path: "deadfaceCTF-2025-Writeups-EpicSales – Highest Average Rating (SQL).meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "EpicSales – Highest Average Rating (SQL)"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 4
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/t4mpr/ctf-writeups/blob/main/deadfaceCTF-2025-Writeups/EpicSales/5_stars.md"
wp_author: "t4mpr"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（t4mpr-ctf-writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: t4mpr-ctf-writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# EpicSales – Highest Average Rating (SQL)

# EpicSales – Highest Average Rating (SQL)

## Challenge

- **Location**: `/epicsales`
- **Prompt**: *EpicSales suspects DEADFACE might have been looking for their most popular products. Identify the product with the highest average rating in the `reviews` table.*
- **Flag format**: `deadface{flag text}`.

## Walkthrough

1. **Connect to MySQL**  
   ```bash
   mysql --ssl=0 -h env01.deadface.io -u epicsales -p'Slighted3-Charting-Valium' epicsales_db
   ```

2. **Inspect the schema**  
   ```sql
   SHOW TABLES;
   DESCRIBE reviews;
   ```
   Confirmed the ratings live in `reviews` and product names in `products`.

3. **Compute average ratings**  
   ```sql
   SELECT
       p.product_name,
       AVG(r.rating) AS avg_rating,
       COUNT(*) AS review_count
   FROM reviews r
   JOIN products p ON r.product_id = p.product_id
   GROUP BY r.product_id
   ORDER BY avg_rating DESC, review_count DESC
   LIMIT 5;
   ```

4. **Result**  
   The highest average rating belonged to **VortexAudio Focus** (≈ 3.24 average across 25 reviews).

## Flag

```
deadface{VortexAudio Focus}
```
