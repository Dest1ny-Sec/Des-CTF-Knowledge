---
title: "Shaker CTF Challenge Write-Up"
contest: "GreyCatTheFlagCTF2025"
year: "2025"
difficulty: "medium"
vuln_type: "crypto"
attack_chain: "**XOR-mask**: \\(S \\leftarrow S \\oplus x\\), where \\(x\\in\\{0,1\\}^{512}\\) is a fixed 64-byte key. → **Permute**: \\(S \\leftarrow \\mathrm{perm}_p(S)\\), for a secret random permutation \\(p\\) on 64 positions. → **Leak**: Return \\(S\\), then internally reverse the mask and draw a new permutation."
key_payload: "|"
one_liner: "Shaker CTF Challenge Write-Up"
lesson: "|"
quality: "medium"
full_path: "GreyCatTheFlagCTF2025-Shaker CTF Challenge Write-Up.full.md"
meta_path: "GreyCatTheFlagCTF2025-Shaker CTF Challenge Write-Up.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Shaker CTF Challenge Write-Up"
category: "crypto"
subcategory: "crypto"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/MaaSecLab/CTF-Writeups/blob/main/GreyCatTheFlagCTF2025/CRYPTO/SHAKER/README.md"
wp_author: "MaaSecLab"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（MaaSecLab-CTF-Writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: MaaSecLab-CTF-Writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Shaker CTF Challenge Write-Up

# Shaker CTF Challenge Write-Up

This document explains formally how to solve the **Shaker** crypto challenge from GreyHats CTF. The challenge exposes an oracle that protects a 64-byte secret flag by repeating these operations:

1. **XOR-mask**: \(S \leftarrow S \oplus x\), where \(x\in\{0,1\}^{512}\) is a fixed 64-byte key.  
2. **Permute**: \(S \leftarrow \mathrm{perm}_p(S)\), for a secret random permutation \(p\) on 64 positions.  
3. **Leak**: Return \(S\), then internally reverse the mask and draw a new permutation.

A user action “See inside” performs

\[
S_{\mathrm{leak}} \;=\; (S_{\mathrm{old}} \oplus x)\quad\text{returned},
\]
\[
S_{\mathrm{old}} \leftarrow \mathrm{perm}_{p'}\Bigl((S_{\mathrm{old}}\oplus x)\oplus x\Bigr)\;=\;\mathrm{perm}_{p'}(S_{\mathrm{old}})
\]

Despite permutations, one can recover \(x\) and then \(S_{\mathrm{old}}\equiv f\) by observing many leaks. The solution rests on three key insights:

1. **Column-wise consistency**: Each leak byte at position \(k\) satisfies  
   \[
   \mathrm{Leak}_i[k]\;=\;f\bigl(p_i(k)\bigr)\;\oplus\;x[k],\quad i=1,\dots,N,\;k=0,\dots,63.
   \]
2. **Mode-XOR extraction**: For any two columns \(a,b\), consider all pairwise XORs  
   \[
   \{\mathrm{Leak}_i[a]\oplus\mathrm{Leak}_j[b]\;|\;1\le i,j\le N\}.
   \]
   Exactly 64 pairs satisfy \(p_i(a)=p_j(b)\), yielding  
   \[
   (f[j]\oplus x[a])\oplus(f[j]\oplus x[b]) \;=\; x[a]\oplus x[b].
   \]
   Hence the **mode** of those \(N^2\) XORs equals \(x[a]\oplus x[b]\).
3. **Equivalence clustering**: Whenever \(\mathrm{Leak}_i[k]=\mathrm{Leak}_j[k]\), we have  
   \[
   f\bigl(p_i(k)\bigr)\oplus x[k] \;=\; f\bigl(p_j(k)\bigr)\oplus x[k]\quad\Longrightarrow\quad p_i(k)=p_j(k).
   \]
   Grouping all such collisions across \(i\) identifies exactly 64 equivalence classes, each corresponding to one flag byte index.

---

## Method Overview

1. **Collect \(N\) leaks**: build an \(N\times 64\) table \(\mathrm{Leak}_i[k]\).  
2. **Compute mask differences**:
   - Fix a reference column \(0\).  
   - For each \(b=1,\dots,63\), form set \(\{\mathrm{Leak}_i[0]\oplus\mathrm{Leak}_j[b]\}\).  
   - The mode of that set is \(x[0]\oplus x[b]\).  
   - By choosing \(x[0]=0\), recover \(x[b]\) for all \(b\).
3. **Unmask leaks**:
   \[
   V_i[k] \;=\; \mathrm{Leak}_i[k]\;\oplus\;x[k] \;=\; f\bigl(p_i(k)\bigr)\oplus C,
   \]
   where \(C\) is a single unknown byte constant.
4. **Cluster positions**: unite \((i,k)\) and \((j,k)\) whenever \(V_i[k]=V_j[k]\).  This yields exactly 64 clusters corresponding to \(f[0],\dots,f[63]\).
5. **Reconstruct flag**: using any row \(i\), assign each unmasked value to its cluster index to fill the 64-byte array \(\{f[j]\oplus C\}\).
6. **Fix global constant**: try all 256 values for \(C\) so that the resulting 64-byte string is valid ASCII (e.g.\ matching `flag{…}`).

---

## Core Formulas

- **Leak formula**:  
  \[
    \mathrm{Leak}_i[k] = f\bigl(p_i(k)\bigr)\;\oplus\;x[k].
  \]
- **Mode XOR**:  
  \[
    x[a]\oplus x[b] = \operatorname{mode}\bigl\{\mathrm{Leak}_i[a]\oplus\mathrm{Leak}_j[b]\bigr\}.
  \]
- **Collision clustering**:  
  \[
    \mathrm{Leak}_i[k]=\mathrm{Leak}_j[k]\;\Longrightarrow\;p_i(k)=p_j(k).
  \]

By following these steps and applying these formulas, one recovers the full 64-byte flag in a few hundred queries.
