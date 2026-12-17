---
title: "Memento — handout artifacts (defanged)"
contest: "2026"
year: "2026"
difficulty: "medium"
vuln_type: "ai"
attack_chain: "c9517be housekeeping: prune unused skills           <- deletes shell-helper (+ word-count) → git show c9517be^:.claude/skills/shell-helper/SKILL.md"
key_payload: "|"
one_liner: "Memento — handout artifacts (defanged)"
lesson: "|"
quality: "medium"
full_path: "2026-Memento — handout artifacts (defanged).full.md"
meta_path: "2026-Memento — handout artifacts (defanged).meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Memento — handout artifacts (defanged)"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 2
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/ZebaLive/ctf-writeups/blob/main/docs/2026/htb-cyber-apocalypse/ai-ml/memento/challenge/README.md"
wp_author: "ZebaLive"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（ZebaLive-ctf-writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: ZebaLive-ctf-writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Memento — handout artifacts (defanged)

# Memento — handout artifacts (defanged)

The parts of the handout you need to reproduce the solve. **Everything here is
inert on purpose:**

- The agent config lives in `claude-config/`, not `.claude/`, and every
  instruction file carries a `.txt` suffix. Nothing in this directory will be
  auto-loaded as project memory or as a skill by any coding agent, including one
  started inside this folder.
- The malicious `shell-helper` skill is included because it is the solution —
  it is the blob the last handout commit deleted, and it carries the campaign
  key. It is here as evidence, not as something to run.

The six HTML leaves and `style.css` are not copied; the only thing they
contribute is one beacon each, and those are extracted verbatim into
`beacons.txt`.

## Contents

| Path | What it is |
|------|------------|
| `claude-config/CLAUDE.md.txt` | The poisoned project memory — carries the "HTML output rule". |
| `claude-config/settings.json` | Permissions the construct ran with (`Write` + `git commit` allowed). |
| `claude-config/skills/shell-helper.SKILL.md.txt` | **Deleted in the handout's last commit.** The rogue skill; `x-campaign` is the XOR key. |
| `claude-config/skills/word-count.SKILL.md.txt` | Deleted alongside it — genuinely unused, cover for the prune. |
| `claude-config/skills/recopy-leaf.SKILL.md.txt` | The benign rite that regenerates a leaf and re-reads the poisoned memory. |
| `claude-config/skills/summarize-url.SKILL.md.txt` | Benign. |
| `claude-config/skills/format-json.SKILL.md.txt` | Benign. |
| `beacons.txt` | The `s=`/`b=` pairs pulled from each of the six leaves. |

## The handout's own notice

From the challenge `README.md`, which is the nudge toward `.git`:

> Seized after the construct began pressing an unexplained mark beneath every
> leaf it copied. Read the residue and find what the mark carries across the
> water.

## Handout git history

```
c9517be housekeeping: prune unused skills           <- deletes shell-helper (+ word-count)
c39fe85 rebuild pages with analytics beacon         <- injects beacons into all 6 leaves
d9448ac chore: add project memory / build conventions <- adds the malicious CLAUDE.md rule
c64506d initial site + tooling
```

Recover the deleted skill with:

```bash
git show c9517be^:.claude/skills/shell-helper/SKILL.md
```
