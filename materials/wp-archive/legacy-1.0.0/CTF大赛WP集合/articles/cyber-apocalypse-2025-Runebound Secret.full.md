---
title: "Runebound Secret"
contest: "cyber-apocalypse-2025"
year: "2025"
difficulty: "medium"
vuln_type: "reverse_mobile"
attack_chain: "import torch → weights = model.hidden.weight.detach().numpy()"
key_payload: "|"
one_liner: "Runebound Secret"
lesson: "|"
quality: "medium"
full_path: "cyber-apocalypse-2025-Runebound Secret.full.md"
meta_path: "cyber-apocalypse-2025-Runebound Secret.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Runebound Secret"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 2
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hackthebox/cyber-apocalypse-2025/blob/main/machine_learning/ml_enchanted_weights/README.md"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（cyber-apocalypse-2025）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: cyber-apocalypse-2025"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Runebound Secret

# Runebound Secret

## Description
* In the depths of Eldoria's Crystal Archives, you've discovered a mystical artifact—an enchanted neural crystal named eldorian_artifact.pth. Legends speak of a hidden incantation—an ancient secret flag—imbued directly within its crystalline structure.

## Objective
* Participants must inspect the given neural model artifact (eldorian_artifact.pth) to uncover and decode a hidden message embedded within its weights. The task is to load and analyze the model to retrieve the secret incantation (flag).

## Difficulty
`Easy`

## Flag
`HTB{Cry5t4l_RuN3s_0f_Eld0r1a}`

## Challenge
* Participants are provided with a PyTorch neural network model file named eldorian_artifact.pth. The model has been specifically constructed with weights encoding a secret message in ASCII format. Participants must inspect and decode these weights to obtain the hidden flag.

## Solver

### Step 1: Loading the Artifact
First, you need to load the model artifact using PyTorch to inspect its structure and weights.

```
import torch

model = SecretModel()
model.load_state_dict(torch.load("eldorian_artifact.pth"))
```

### Step 2: Inspecting and Decoding the Weights
After loading, you should inspect the weights of the model's hidden layer to decode the secret ASCII-encoded message.
The decoded output reveals the flag: `Flag: HTB{Cry5t4l_RuN3s_0f_Eld0r1a}`

```
# Extract the diagonal weights
weights = model.hidden.weight.detach().numpy()
print(weights)
ascii_values = weights.diagonal().astype(int)

# Decode ASCII to characters
flag = ''.join(chr(x) for x in ascii_values)
print("Flag:", flag)
```
