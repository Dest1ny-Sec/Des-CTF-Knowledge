---
title: "Uplink Artifact"
contest: "business-ctf-2025"
year: "2025"
difficulty: "medium"
vuln_type: "ai"
attack_chain: "thon → thon → Load the dataset using pandas."
key_payload: "|"
one_liner: "Uplink Artifact"
lesson: "|"
quality: "medium"
full_path: "business-ctf-2025-Uplink Artifact.full.md"
meta_path: "business-ctf-2025-Uplink Artifact.meta.md"
images_removed: true
images_removed_count: 2
schema_version: "v3.1.0-GitHub-Import"
summary: "Uplink Artifact"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 3
images_count: 2
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hackthebox/business-ctf-2025/blob/main/ml/Uplink-Artifact/README.md"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（business-ctf-2025）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: business-ctf-2025"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Uplink Artifact


# Uplink Artifact

### Description:
During an analysis of a compromised satellite uplink, a suspicious dataset was recovered. Intelligence indicates it may encode physical access credentials hidden within the spatial structure of Volnaya’s covert data infrastructure.

---

### Objective:
* Analyze the 3D dataset.
* Identify the cluster that holds meaningful structure.
* Decode the QR-like point pattern to retrieve the flag.

---

### Difficulty:
* `Very Easy`

---

### Challenge:
You’re given a CSV file containing thousands of 3D points, each labeled with a class. Only one class contains structured intelligence: a hidden QR code that must be visually reconstructed and scanned.

1. Load the dataset using pandas.
2. Visualize the full dataset in 3D.
3. Filter by class to investigate individual clusters.
4. When you find a plane-like class, project it into 2D.
5. Generate a high-resolution scatterplot.
6. Scan the output QR to retrieve the flag.

---

### Files Provided:
- `uplink_spatial_auth.csv`

---

### Solver:

#### Step 1: Load the dataset
```python
import pandas as pd
df = pd.read_csv("uplink_spatial_auth.csv")
```

#### Step 2: Visualize in 3D (first inspection)
```python
import plotly.express as px

fig = px.scatter_3d(df, x='x', y='y', z='z', color='label', opacity=0.7)
fig.show()
```
![png](assets/image.png)

From this, one class clearly appears “flat” and suspicious. Like a qr code.

---

#### Step 3: Focus on class 1 and visualize
```python
import matplotlib.pyplot as plt

qr_points = df[df['label'] == 1]
plt.figure(figsize=(6, 6))
plt.scatter(qr_points['x'], qr_points['y'], s=400, c='black')
plt.gca().invert_yaxis()
plt.axis('off')
plt.tight_layout()
plt.savefig("qr_projection.png")
plt.show()
```
![png](assets/image2.png)
---

#### Step 4: Decode the QR image

This will give us the flag.
