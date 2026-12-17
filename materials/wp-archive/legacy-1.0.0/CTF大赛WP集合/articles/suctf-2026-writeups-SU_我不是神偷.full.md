---
title: "SU_我不是神偷"
contest: "suctf-2026-writeups"
year: "2026"
difficulty: "medium"
vuln_type: "pwn_kernel"
tags:
  - "AI"
  - "Difficulty"
  - "Hard"
  - "Flag"
  - "SUCTF"
  - "v3r1fy_b3h4v10r_n0t_h1st0ry_7a4c9d21"
attack_chain: "thon → thon"
key_payload: "CTF{v3r1fy_b3h4v10r_n0t_h1st0ry_7a4c9d21}"
one_liner: "SU_我不是神偷"
lesson: "- **Multi-stage CTF challenges build on each other.** The \"stolen model\" from `su_whoistheif` provided the linear layer weights needed to solve this challenge. Without that context, you'd need ~65K+ equations to determine the model — far more than the 485 available from the Jacobian.
- **Polynomial factorization for kernel decomposition.** A 7×7 effective convolution kernel that's the product of two 4×4 kernels can be factored via optimization with random restarts.
- **The bias analysis is criti"
quality: "medium"
full_path: "suctf-2026-writeups-SU_我不是神偷.full.md"
meta_path: "suctf-2026-writeups-SU_我不是神偷.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "SU_我不是神偷"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 6
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hax1ng/suctf-2026-writeups/blob/main/ai/SU_我不是神偷.md"
wp_author: "hax1ng"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（suctf-2026-writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: suctf-2026-writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# SU_我不是神偷

# SU_我不是神偷

**Category:** AI | **Difficulty:** Hard | **Flag:** `SUCTF{v3r1fy_b3h4v10r_n0t_h1st0ry_7a4c9d21}`

## TL;DR
Model stealing challenge where a neural network (two Conv2d layers + Linear) was deployed behind an API. Extract the exact per-layer weights by leveraging known weights from a previous challenge and polynomial factorization.

## What We're Given
- A server at `http://1.95.113.59:10001` with `/predict` and `/flag` endpoints
- Hints: "linear layer and one conv layer are unchanged", `conv1.bias=-4.398319721221924`, `legacy=-5.640393257141113`
- This is a sequel to `su_whoistheif` — the model was "strengthened" by adding a second convolution layer
- Files from the previous challenge are available (especially the extracted weights)

## Initial Recon

### Architecture Discovery
Probing `/predict` with different tensor shapes reveals the architecture through error messages:
- `[1,1,4,4]` weight shape for both conv layers
- `256x256` linear layer
- Input size `(1,1,22,22)` is the only one that works

The model is: `Conv2d(1,1,4,4) → Conv2d(1,1,4,4) → flatten → Linear(256,256)`, mapping 22×22 → 19×19 → 16×16 → 256 → 256.

### Linearity Confirmation
Testing `f(v*x)` for various scales `v ∈ [-100, 100]` shows perfectly linear scaling. There are NO activation functions between layers. The entire model is a single linear transformation.

## The Vulnerability / Trick

### Step 1: Extract the Jacobian
Since the model is linear, its behavior is fully characterized by `f(x) = J @ x_flat + bias` where `J` is the 256×484 Jacobian. Extract it with 485 queries (1 zero + 484 unit-pixel probes):

```python
bias = predict(zeros)
for idx in range(484):
    i, j = divmod(idx, 22)
    img = zeros.copy(); img[0,0,i,j] = 1.0
    J[:, idx] = predict(img) - bias
```

### Step 2: Identify the Linear Layer
The key insight is that the linear layer is **unchanged from the previous challenge** (`su_whoistheif`). To verify, compute `b_intermediate = (bias - b_fc) / W_fc.sum(axis=1)` — if it's constant across all 256 output dimensions (which it is, with std ~3e-6), the linear layer hypothesis is confirmed.

```python
W_neg = -W_prev  # negated weights from previous challenge
b_fc = y0_prev - 4.0 * W_neg.sum(axis=1)
b_inter = (bias - b_fc) / W_neg.sum(axis=1)
# b_inter ≈ 12.6127 for ALL 256 dimensions → linear layer confirmed!
```

### Step 3: Extract the Effective Kernel
With the linear layer known, compute the intermediate Jacobian:
```python
K = np.linalg.solve(W_neg, J)  # (256, 484)
```
This `K` is a 2D convolution matrix parameterized by a 7×7 effective kernel `k_eff` (the convolution of the two 4×4 kernels). Extract `k_eff` from the Toeplitz structure of `K`.

### Step 4: Factor k_eff into Two 4×4 Kernels
The effective kernel satisfies `k_eff = conv_w ★ conv1_w` (2D convolution). This is a bilinear factorization — use multi-restart L-BFGS optimization to find the two 4×4 factors:

```python
conv_w = torch.randn(4, 4, requires_grad=True)
conv1_w = torch.randn(4, 4, requires_grad=True)
# Optimize: ||conv2d(conv_w, conv1_w) - k_eff||² + λ*(sum(conv1_w) + 3.016)²
```

The sum constraint comes from the bias analysis: `sum(conv1_w) = (b_inter - conv1_bias) / conv_bias ≈ -3.016`.

### Step 5: The Factorization Ambiguity (Why It Still Works)
The factorization `k_eff = A ★ B` has multiple valid solutions. But remarkably, the server accepts ANY valid factorization! The `/flag` endpoint checks that the **combined model behavior** matches within tolerance, not that individual layer weights match exactly. This is why multiple restarts of the optimizer can all produce valid (but different) per-layer weights that the server accepts.

## Building the Exploit

```python
# Known from previous challenge
W_neg = -np.load('su_whoistheif/W_final.npy')
b_fc = y0_prev - 4.0 * W_neg.sum(axis=1)

# Extracted via optimization
conv_w = np.load('conv_w.npy')
conv1_w = np.load('conv1_w.npy')

# Assemble model
state = {
    'conv.weight': torch.tensor(conv_w.reshape(1,1,4,4), dtype=torch.float32),
    'conv.bias': torch.tensor([-5.640393257141113], dtype=torch.float32),
    'conv1.weight': torch.tensor(conv1_w.reshape(1,1,4,4), dtype=torch.float32),
    'conv1.bias': torch.tensor([-4.398319721221924], dtype=torch.float32),
    'linear.weight': torch.tensor(W_neg, dtype=torch.float32),
    'linear.bias': torch.tensor(b_fc, dtype=torch.float32),
}

# Submit
buf = io.BytesIO()
torch.save(state, buf)
requests.post(f'{URL}/flag', json={'model': base64.b64encode(buf.getvalue()).decode()})
```

## Running It
```
Model zero output[:5]: [-2634.2378 -3126.7507 -2582.6357 -1840.8616 -1839.4331]
Server zero output[:5]: [-2634.2375 -3126.7505 -2582.6357 -1840.8613 -1839.4326]
Max diff: 0.000977

Success: {"flag":"SUCTF{v3r1fy_b3h4v10r_n0t_h1st0ry_7a4c9d21}"}
```

## Key Takeaways
- **Multi-stage CTF challenges build on each other.** The "stolen model" from `su_whoistheif` provided the linear layer weights needed to solve this challenge. Without that context, you'd need ~65K+ equations to determine the model — far more than the 485 available from the Jacobian.
- **Polynomial factorization for kernel decomposition.** A 7×7 effective convolution kernel that's the product of two 4×4 kernels can be factored via optimization with random restarts.
- **The bias analysis is critical.** Computing `b_intermediate = (bias - b_fc) / row_sums(W_fc)` and verifying it's constant is the definitive test for whether the linear layer hypothesis is correct.
- **Disinformation management.** The challenge explicitly warns about conflicting information. Cross-validate every hint against observed behavior.
- **Tolerance matters.** Even though the polynomial factorization isn't unique, the server accepts any factorization within tolerance — the check is on model behavior, not exact per-layer weights.
