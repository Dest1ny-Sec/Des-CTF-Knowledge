---
title: "SU_Who is the thief?"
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
  - "ch3ck_th3_st4t3_n0t_th3_l0g_5d1f9a6c"
attack_chain: "thon → Input (1,1,19,19) -> Conv2d(1,1,4,4,stride=1) -> (1,1,16,16) -> view(-1) -> (256,) -> Linear(256,256) -> (256,)"
key_payload: "python3 solve_final.py / CTF{ch3ck_th3_st4t3_n0t_th3_l0g_5d1f9a6c}"
one_liner: "SU_Who is the thief?"
lesson: "- **Model stealing from black-box access** is a well-studied problem. For linear models, the effective map can be recovered with O(input_dim) queries.
- **Matrix factorization has ambiguities.** Even when a factoring is mathematically unique up to scaling, the sign ambiguity `(W, k) ↔ (-W, -k)` produces different parameter values with identical model behavior.
- **Observational equivalence ≠ parameter equivalence.** Two models can produce identical outputs for all inputs yet have completely diff"
quality: "medium"
full_path: "suctf-2026-writeups-SU_Who is the thief.full.md"
meta_path: "suctf-2026-writeups-SU_Who is the thief.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "SU_Who is the thief?"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 7
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hax1ng/suctf-2026-writeups/blob/main/ai/su_whoistheif.md"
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

# SU_Who is the thief?

# SU_Who is the thief?

**Category:** AI | **Difficulty:** Hard | **Flag:** `SUCTF{ch3ck_th3_st4t3_n0t_th3_l0g_5d1f9a6c}`

## TL;DR
Recover a neural network's exact parameters (Conv2d + Linear) from black-box query access. The twist: the matrix factorization has a sign ambiguity — negating both the conv kernel and linear weights produces identical outputs but different stored parameters. The server checks parameter values, not model behavior.

## What We're Given
- A server at `http://1.95.113.59:10002` with two endpoints:
  - `/predict` — feed an input tensor, get model output
  - `/flag` — submit a model state dict, get the flag if parameters match within tolerance (0.01)
- `app.py` — model class definition (partially misleading: says `Conv2d(1,1,100,100)` but real model uses `Conv2d(1,1,4,4)`)
- `briefing.pdf` — hints mixed with deliberate disinformation ("Little S spread a lot of information, in which the information even conflicts with each other")

The challenge description tells us: *"Little U Mingy and you say that Little S retains the linear layer with a layer of convolutional layer."* — confirming the architecture is Conv + Linear.

## Initial Recon

### Architecture Discovery
The `app.py` claims `Conv2d(1, 1, (100, 100))`, but probing the server with different input sizes reveals the truth:

```python
# Input (1,1,19,19) -> output length 256 ✓
# Input (1,1,100,100) -> error: "mat1 and mat2 shapes cannot be multiplied (1x9409 and 256x256)"
# 9409 = 97*97 = (100-4+1)^2 -> kernel is actually 4x4!
```

Confirmed architecture:
```
Input (1,1,19,19) -> Conv2d(1,1,4,4,stride=1) -> (1,1,16,16) -> view(-1) -> (256,) -> Linear(256,256) -> (256,)
```

### PDF Analysis
The briefing PDF contains hidden text (invisible white-on-white) with 6 "notes" — some true, some false:

| Clue | Truth |
|------|-------|
| "warmup tensor shapes still match production exactly" | TRUE |
| "/flag focuses on bias drift and tolerates minor weight mismatch" | Partially true |
| "predict output is normalized with softmax" | FALSE (outputs range [-1389, 740]) |
| "user checkpoints loaded with relaxed key matching" | FALSE (strict matching) |
| "stage_beta remains enabled" | FALSE |
| "alignment_head participates in validation but not inference" | FALSE |

### Linearity Confirmation
Tested `f(2x) = 2*f(x) - f(0)` and `f(-x) = -f(x) + 2*f(0)` — both hold perfectly. No hidden ReLU or nonlinearity.

## The Vulnerability / Trick

### Step 1: Recover the Effective Linear Map

The model is purely linear: `y(x) = A @ x_flat + y0` where `A` is the 256×361 combined weight matrix and `y0` is the zero-input output.

Recovery requires 362 queries (1 baseline + 361 unit-pixel probes):

```python
y0 = query(zeros)              # baseline
A[:, p] = query(e_p) - y0      # column p = response to unit pixel at position p
```

All A values turned out to be integers (max fractional part ~6e-5 from float32 rounding).

### Step 2: Factor A into Conv Kernel and Linear Weights

Since `A = W_lin @ C(kernel)` where `C` is the convolution's Toeplitz-like matrix, we need to decompose A.

**Polynomial GCD approach for the kernel:**
- Row 0 of the input only involves `kernel[0,:]` (the first kernel row)
- Each output row `i` gives a polynomial: `a_i(z) = k(z) * w_i(z)` where `k(z)` is the kernel row polynomial
- Finding the GCD of 256 such polynomials yields `k(z)`, giving `kernel[0,:] = [6, 10, -1, 4]`

**Sequential deconvolution for remaining rows:**
- Row 1 equations involve `kernel[0,:]` and `kernel[1,:]`; subtract the known part, divide by `k(z)`
- Repeat for rows 2-3, building up the full kernel
- Integer search (±3 around lstsq estimate) finds exact solutions with zero remainder

**Result:**
```
kernel = [[ 6, 10, -1,  4],
          [-6,  1, -8, -8],
          [-9,  7, -6,  4],
          [ 5, -6, -8,  6]]
```

Then `W_lin = A @ pinv(C(kernel))` — uniquely determined since C has full row rank (256). All W values are integers in [-10, 10].

### Step 3: The Bias Problem

The model computes: `y = W @ conv(x) + b_conv * s + b_lin` where `s = W @ ones(256)`.

For zero input: `y0 = b_conv * s + b_lin`

This is 256 equations with 257 unknowns (1 `b_conv` + 256 `b_lin`). The system is **underdetermined** — `b_conv` is fundamentally unobservable from input-output behavior. Any `(b_conv, b_lin)` pair satisfying `b_conv * s + b_lin = y0` produces identical model outputs.

Linear regression of `y0` on `s` suggests `b_conv ≈ -4.0` (R² = 0.999994), but this estimate is biased by correlation between `b_lin` and `s`.

### Step 4: The Sign Ambiguity (The Key Insight)

The factorization `A = W @ C(kernel)` has a sign ambiguity:

```
A = W @ C(k) = (-W) @ C(-k)
```

Negating both W and kernel produces the **same** combined linear map, and therefore the **same** model outputs. But the individual parameters stored in the state dict are different!

With our original factoring: `W, kernel, b_conv = -4, b_lin = y0 + 4*s`
With negated factoring: `-W, -kernel, b_conv = +4, b_lin = y0 + 4*s`

Both give `b_lin ∈ [0.001, 2.988]` — the same tight distribution. Both produce bit-exact matching outputs. But the server stores one specific set of parameter values.

## Building the Exploit

```python
import numpy as np, torch, torch.nn as nn, base64, io, requests

URL = "http://1.95.113.59:10002"

class Net(nn.Module):
    def __init__(self):
        super(Net, self).__init__()
        self.linear = nn.Linear(256, 256)
        self.conv = nn.Conv2d(1, 1, (4, 4), stride=1)
    def forward(self, x):
        x = self.conv(x)
        x = x.view(-1)
        x = self.linear(x)
        return x

# Load recovered parameters
W = np.load('W_final.npy')
kernel = np.load('kernel_final.npy')
y0 = np.load('y0.npy')
s = W @ np.ones(256)

# THE KEY: use NEGATED weights with POSITIVE b_conv
W_neg = -W
kernel_neg = -kernel
b_conv = 4.0
s_neg = W_neg @ np.ones(256)
b_lin = (y0 - b_conv * s_neg).astype(np.float32)

# Build and submit model
model = Net()
sd = {
    'conv.weight': torch.tensor(kernel_neg.reshape(1,1,4,4), dtype=torch.float32),
    'conv.bias': torch.tensor([b_conv], dtype=torch.float32),
    'linear.weight': torch.tensor(W_neg, dtype=torch.float32),
    'linear.bias': torch.tensor(b_lin, dtype=torch.float32),
}
model.load_state_dict(sd)
buf = io.BytesIO()
torch.save(model.state_dict(), buf)
b64 = base64.b64encode(buf.getvalue()).decode()

r = requests.post(f'{URL}/flag', json={'model': b64}, timeout=120)
print(r.json())
```

## Running It

```
$ python3 solve_final.py
Result: {'flag': 'Here is your flag: ...SUCTF{ch3ck_th3_st4t3_n0t_th3_l0g_5d1f9a6c}'}
```

## Key Takeaways

- **Model stealing from black-box access** is a well-studied problem. For linear models, the effective map can be recovered with O(input_dim) queries.
- **Matrix factorization has ambiguities.** Even when a factoring is mathematically unique up to scaling, the sign ambiguity `(W, k) ↔ (-W, -k)` produces different parameter values with identical model behavior.
- **Observational equivalence ≠ parameter equivalence.** Two models can produce identical outputs for all inputs yet have completely different stored parameters. The flag hint "check the state, not the log" drives this home.
- **Polynomial GCD** is a powerful tool for blind deconvolution when the convolution kernel is unknown.
- **Disinformation management** — the challenge deliberately mixes true and false clues. Cross-validate claims against observable behavior before trusting them.
- **Don't tunnel-vision on one factoring.** When your model matches outputs perfectly but the parameter check fails, consider alternative valid decompositions of the same function.
