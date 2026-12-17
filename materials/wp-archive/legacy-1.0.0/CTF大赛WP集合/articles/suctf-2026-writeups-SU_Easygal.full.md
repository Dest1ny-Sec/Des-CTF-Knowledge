---
title: "SU_Easygal"
contest: "suctf-2026-writeups"
year: "2026"
difficulty: "medium"
vuln_type: "crypto_hash"
tags:
  - "Reverse"
  - "Difficulty"
  - "Medium"
  - "Flag"
  - "SUCTF"
attack_chain: "esaygal.exe          — Unity launcher → json → **Filter** markers — skip any null/whitespace entries"
key_payload: "CTF{92d1c2c3f6e55fabbc3a6ffde57c7341} / python3 solve.py"
one_liner: "SU_Easygal"
lesson: "- **IL2CPP reversing workflow:** Il2CppDumper gives you class/method names and RVA offsets. Combined with `script.json`, you can resolve most function calls in the decompilation without needing perfect decompiler output.
- **Read the metadata:** The `verificationMethod: \"DP count exact optimum paths\"` field literally tells you the intended approach. Challenge authors sometimes leave breadcrumbs in the data structures.
- **Knapsack DP is a CTF classic:** Any time you see weight/value pairs with c"
quality: "medium"
full_path: "suctf-2026-writeups-SU_Easygal.full.md"
meta_path: "suctf-2026-writeups-SU_Easygal.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "SU_Easygal"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 6
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hax1ng/suctf-2026-writeups/blob/main/rev/SU_Easygal.md"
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

# SU_Easygal

# SU_Easygal

**Category:** Reverse | **Difficulty:** Medium | **Flag:** `SUCTF{92d1c2c3f6e55fabbc3a6ffde57c7341}`

## TL;DR
A Unity IL2CPP visual novel with 60 story nodes, each offering two choices. The correct path is found by solving a knapsack DP problem (total value must equal 322 with weight ≤ 132), and the flag is the MD5 hash of the concatenated markers from that unique path.

## What We're Given
A Windows Unity game (`esaygal.exe`) with IL2CPP compilation — meaning the C# game logic is compiled to native code in `GameAssembly.dll`, with type metadata in `global-metadata.dat`. The challenge description tells us it's a visual novel (galgame) where we make choices across 60 story nodes, and only one path leads to the "true ending."

## Initial Recon
First things first — what are we working with?

```
esaygal.exe          — Unity launcher
GameAssembly.dll     — IL2CPP compiled game logic (9.8 MB)
esaygal_Data/        — Unity data including il2cpp metadata
```

The presence of `GameAssembly.dll` + `global-metadata.dat` screams IL2CPP. That means we can use **Il2CppDumper** to recover all the class names, method signatures, and their RVA offsets — basically a roadmap of the entire codebase.

Running Il2CppDumper gives us `dump.cs` (class/method definitions) and `script.json` (method addresses), which reveal the game's architecture:

- **GameManager** — runs the game loop, tracks weight/value/flags/markers
- **GameConfig** — constants: `MaxWeight = 132`, `TrueEndingValue = 322`
- **FlagUtility.BuildTrueEndingFlag(markers)** — constructs the flag from collected markers
- **StoryChoiceData** — each choice has `text`, `weight`, `value`, `flag`, `marker`
- **StoryDatabase** — loaded from `Resources/Story/story` (a JSON TextAsset)

The `StoryMetaData` class also has a field `verificationMethod` — a big hint about the intended solution approach.

## The Vulnerability / Trick

### Extracting the Story Data
The story is stored as a JSON TextAsset inside `resources.assets`. A simple binary search for `"maxWeight"` locates it, and we extract the full JSON:

```json
{
  "meta": {
    "maxWeight": 132,
    "trueEndingValue": 322,
    "nodeCount": 60,
    "verificationMethod": "DP count exact optimum paths"
  },
  "nodes": [
    {
      "id": "N1",
      "choices": [
        {"text": "...", "weight": 5, "value": 3, "flag": "N1A", "marker": "m1a"},
        {"text": "...", "weight": 1, "value": 1, "flag": "N1B", "marker": "m1b"}
      ]
    },
    ...
  ]
}
```

### The Knapsack Problem
Each of the 60 nodes has exactly 2 choices. Each choice contributes a `weight` and a `value`. The game checks:
- Total weight ≤ 132 (`MaxWeight`)
- Total value == 322 (`TrueEndingValue`)

This is a variant of the 0/1 knapsack problem — but instead of choosing items, we're choosing one of two options per node. The `verificationMethod` field literally tells us: "DP count exact optimum paths."

Running a DP over all 60 nodes confirms there is **exactly 1** valid path that achieves value=322 with weight≤132. This is by design — the challenge guarantees a unique solution.

### Flag Construction
Using Binary Ninja + the Il2CppDumper `script.json` to resolve function addresses, we reverse `FlagUtility.BuildTrueEndingFlag` at RVA `0x66B150`:

1. **Filter** markers — skip any null/whitespace entries
2. **Concatenate** all markers into a single string (no separator)
3. **Encode** to UTF-8 bytes
4. **MD5 hash** the bytes (`MD5.Create().ComputeHash()`)
5. **Hex encode** each byte with `x2` format (lowercase hex)
6. **Format** as `SUCTF{<hex>}` using the format string `SUCTF{{{0}}}`

Key functions identified via `script.json`:
| Address | Method |
|---------|--------|
| `0x577fe0` | `StringBuilder.ctor` |
| `0x574f50` | `StringBuilder.Append` |
| `0x61d9e0` | `String.IsNullOrWhiteSpace` |
| `0x32a2b0` | `Encoding.get_UTF8` |
| `0x293500` | **`MD5.Create`** |
| `0x46d740` | `HashAlgorithm.ComputeHash` |
| `0x2a2ad0` | `Byte.ToString` (with `"x2"` format) |
| `0x61bdd0` | `String.Format` (with `"SUCTF{{{0}}}"`) |

One gotcha: the string literal `"SUCTF2026"` appears in the binary and looks like it could be an HMAC key, but it's **not used** in `BuildTrueEndingFlag`. It's plain MD5, no HMAC.

## Building the Exploit

The solver has two parts:

**Part 1: DP to find the unique path**

```python
prev = {(0, 0): 1}  # (weight, value) -> count
parents = [{} for _ in range(60)]

for i in range(60):
    choices = nodes[i]['choices']
    curr = defaultdict(int)
    for (w, v), cnt in prev.items():
        for ci, ch in enumerate(choices):
            nw = w + ch['weight']
            nv = v + ch['value']
            if nw <= MAX_W:
                if (nw, nv) not in parents[i]:
                    parents[i][(nw, nv)] = (ci, w, v)
                curr[(nw, nv)] += cnt
    prev = curr
```

We track parent pointers so we can trace back the exact sequence of choices. The DP state is `(weight, value)` after processing each node.

**Part 2: Compute the flag**

```python
# Collect markers from the traced path
markers = [nodes[i]['choices'][path[i]]['marker'] for i in range(60)]

# Concatenate and MD5
concat = ''.join(markers)
md5 = hashlib.md5(concat.encode('utf-8')).hexdigest()
flag = f"SUCTF{{{md5}}}"
```

The concatenated markers string is:
```
m1bm2bm3am4bm5am6am7bm8am9am10am11am12am13am14am15bm16bm17am18bm19am20am21am22am23bm24bm25bm26bm27am28bm29bm30bm31bm32bm33bm34bm35bm36am37am38am39bm40am41am42am43bm44am45bm46am47am48am49bm50bm51bm52am53bm54bm55bm56bm57am58am59am60b
```

## Running It

```
$ python3 solve.py
Solution found: weight=132, value=322, paths=1
  Node  0 (N1 ): B marker=m1b
  Node  1 (N2 ): B marker=m2b
  Node  2 (N3 ): A marker=m3a
  ...
  Node 59 (N60): B marker=m60b

MD5: 92d1c2c3f6e55fabbc3a6ffde57c7341
Flag: SUCTF{92d1c2c3f6e55fabbc3a6ffde57c7341}
```

## Key Takeaways
- **IL2CPP reversing workflow:** Il2CppDumper gives you class/method names and RVA offsets. Combined with `script.json`, you can resolve most function calls in the decompilation without needing perfect decompiler output.
- **Read the metadata:** The `verificationMethod: "DP count exact optimum paths"` field literally tells you the intended approach. Challenge authors sometimes leave breadcrumbs in the data structures.
- **Knapsack DP is a CTF classic:** Any time you see weight/value pairs with constraints, think knapsack. The twist here is that it's wrapped in a visual novel theme.
- **String literal hunting:** Finding `"SUCTF{{{0}}}"`, `"x2"`, and `"SUCTF2026"` in the string literals quickly narrows down the flag construction logic, even before full decompilation.
- **Don't assume crypto complexity:** Despite `"SUCTF2026"` looking like an HMAC key, the actual implementation is plain MD5. Always verify by tracing the actual function calls.
