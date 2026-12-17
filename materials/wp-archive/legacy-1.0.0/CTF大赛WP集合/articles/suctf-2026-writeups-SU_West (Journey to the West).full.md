---
title: "SU_West (Journey to the West)"
contest: "suctf-2026-writeups"
year: "2026"
difficulty: "medium"
vuln_type: "pwn_rop"
tags:
  - "Reversing"
  - "Difficulty"
  - "Hard"
  - "Flag"
  - "SUCTF"
  - "y0u_h4v3_0v3rc0m3_81_d1ff1cu1t135"
attack_chain: "thon → $ python3 solve.py → **Stage 1** (`sub_140012480`): A Feistel network operating on two 32-bit halves, using ROL32/ROR32 with per-round key mixing"
key_payload: "CTF{y0u_h4v3_0v3rc0m3_81_d1ff1cu1t135} / python3 solve.py"
one_liner: "SU_West (Journey to the West)"
lesson: "- **Feistel ciphers are invertible by design** — recognizing this structure was the key insight
- **Anti-debug functions must be patched correctly** — returning the wrong value from integrity checks corrupts state propagation
- **Unicorn emulation** is powerful for handling complex binary logic you don't want to fully reimplement
- **State propagation matters** — getting one detail wrong (like state[1] not being set to the round index) causes all subsequent rounds to fail
- The flag `y0u_h4v3_0v"
quality: "medium"
full_path: "suctf-2026-writeups-SU_West (Journey to the West).full.md"
meta_path: "suctf-2026-writeups-SU_West (Journey to the West).meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "SU_West (Journey to the West)"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 2
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hax1ng/suctf-2026-writeups/blob/main/rev/SU_West.md"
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

# SU_West (Journey to the West)

# SU_West (Journey to the West)

**Category:** Reversing | **Difficulty:** Hard (769PT) | **Flag:** `SUCTF{y0u_h4v3_0v3rc0m3_81_d1ff1cu1t135}`

## TL;DR
A PE64 binary implements a custom Feistel-like cipher with 81 rounds (the "81 tribulations" from Journey to the West). Each round has a unique handler function with its own key table. Solve by inverting the cipher stages mathematically and emulating the handler via Unicorn to propagate state correctly.

## What We're Given
A single Windows PE64 executable `Journey_to_the_West.exe`. The challenge description references the Journey to the West story about Tang Sanzang and his disciples traveling westward through 81 tribulations.

## Initial Recon
- `file`: PE32+ executable for MS Windows, x86-64
- `strings`: Found 81 "Trial" strings matching the 81 tribulations, plus format strings like `"incorrect at round %zu (layer %u)"`, `"flag: %.*s"`, and `"correct"`
- The binary takes 81 comma-separated 16-digit decimal numbers as a command line argument
- Anti-debugging: IsDebuggerPresent, timing checks, CPUID integrity verification, hash-based detection

## The Vulnerability / Trick
The binary uses a 3-stage custom cipher:
1. **Stage 1** (`sub_140012480`): A Feistel network operating on two 32-bit halves, using ROL32/ROR32 with per-round key mixing
2. **Stage 2** (`sub_140012630`): A 64-bit mixing stage using ROL64 with key tables
3. **Check** (`sub_140012940`): Another 64-bit mixing stage that produces the final check value

Each stage is **bijective** — meaning given an output, you can uniquely recover the input. The Feistel inverse works by running the rounds backwards:
- Stage check: `rbx = ROL64(rbx ^ K, S) + C` inverts as `rbx = ROR64((rbx - C), S) ^ K`
- Stage 2: Same structure, same inversion
- Stage 1 (Feistel): Standard Feistel inversion — swap halves and reverse the round function

The 81 handler functions all call the same three cipher stages but with different key tables (at `0x2a710 + layer * 0xC0`) and the layer index as a "flag" parameter.

Three critical implementation details made the difference:
1. `sub_140001610` (CPUID check) returns **0** (pass), not 1
2. The verification loop sets `state[1] = round_index` before each round
3. Initial `state[2] = 0xa03ab9f27c4c6bfb` (verified from disassembly)

## Building the Exploit
The solver works round-by-round:

1. **Invert the cipher**: Given the expected check value from `table[0x98]`, invert the three stages to find the input
2. **Verify**: Run the forward cipher to confirm the inverse is correct
3. **Emulate**: Use Unicorn to execute the full handler with the correct input, properly updating the state struct for the next round
4. **Repeat**: State propagates through all 81 rounds

Key code (cipher check inversion):
```python
# Forward: rbx_new = ROL64(r12_5 ^ rbx ^ rax_23, shift_c) + rsi_7
# Inverse: rbx = ROR64((rbx_new - rsi_7), shift_c) ^ r12_5 ^ rax_23

# Unwind from output back to input
rbx = expected ^ final_mix ^ table[0x50]  # undo final XOR
for i in range(num_iters - 1, -1, -1):
    rbx = ROR64((rbx - rsi_7[i]), shift[i]) ^ r12_5[i] ^ rax_23[i]
```

## Running It
```
$ python3 solve.py
=== Solving all 81 rounds ===
Round  0 (layer  0, flag=0): inp=4222955693485467
Round  1 (layer 75, flag=75): inp=1234927393473493
...
Round 80 (layer 20, flag=20): inp=2241980379966449

=== All 81 rounds solved! ===
Flag: SUCTF{y0u_h4v3_0v3rc0m3_81_d1ff1cu1t135}

$ wine Journey_to_the_West.exe "4222955693485467,1234927393473493,...,2241980379966449"
all inputs collected, starting verification...
flag: SUCTF{y0u_h4v3_0v3rc0m3_81_d1ff1cu1t135}
correct
```

## Key Takeaways
- **Feistel ciphers are invertible by design** — recognizing this structure was the key insight
- **Anti-debug functions must be patched correctly** — returning the wrong value from integrity checks corrupts state propagation
- **Unicorn emulation** is powerful for handling complex binary logic you don't want to fully reimplement
- **State propagation matters** — getting one detail wrong (like state[1] not being set to the round index) causes all subsequent rounds to fail
- The flag `y0u_h4v3_0v3rc0m3_81_d1ff1cu1t135` = "you have overcome 81 difficulties" — fitting for the Journey to the West theme!
