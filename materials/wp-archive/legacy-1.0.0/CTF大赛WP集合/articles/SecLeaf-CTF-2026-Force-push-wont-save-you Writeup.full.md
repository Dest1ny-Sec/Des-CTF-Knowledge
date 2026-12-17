---
title: "Force-push-wont-save-you Writeup"
contest: "SecLeaf-CTF-2026"
year: "2026"
difficulty: "medium"
vuln_type: "web_rce"
attack_chain: "cd force-push-wont-save-you → cat .git/info/exclude"
key_payload: "|"
one_liner: "Force-push-wont-save-you Writeup"
lesson: "**"
quality: "medium"
full_path: "SecLeaf-CTF-2026-Force-push-wont-save-you Writeup.full.md"
meta_path: "SecLeaf-CTF-2026-Force-push-wont-save-you Writeup.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Force-push-wont-save-you Writeup"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 3
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/N4P1x/Writeups/blob/main/SecLeaf-CTF-2026/git-forensics/Force-push-wont-save-you Writeup.md"
wp_author: "N4P1x"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（N4P1x-Writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: N4P1x-Writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Force-push-wont-save-you Writeup

**Writeup for Force-push-wont-save-you**

**Author:** N4P1

---

### **Challenge Description**
A developer force-pushed several times before the repository was archived. We suspect sensitive data may still exist somewhere in the project history. Some objects may no longer be referenced.

**Flag Format:** `SecLeaf{...}`

---

### **Initial Analysis**

We are given a `.zip` file containing a Git repository: `force-push-wont-save-you/`.

After extracting it, we see:
- A very minimal `app.js`
- A full `.git` directory with commit history, reflogs, stashes, and lost+found objects.

The commit messages clearly show panic:
- “temporary env file”
- “remove sensitive file before push”
- “urgent cleanup”
- “final cleanup”
- “fix”
- “final”

This is a classic **Git forensics** challenge where sensitive data was committed and then “removed” via force pushes and rewrites.

---

### **Solution Steps**

#### 1. Explore the Repository

```bash
cd force-push-wont-save-you
git log --oneline --graph --all
git reflog
git fsck --lost-found
```

#### 2. Check for Hidden/Excluded Files

While exploring the `.git` directory, we find something interesting:

```bash
cat .git/info/exclude
```

**Output:**
```
SecLeaf{history_was_the_trap}
```

This is the **real flag**.

---

### **Why was the flag in `.git/info/exclude`?**

- `.git/info/exclude` is a local ignore file (similar to `.gitignore` but not tracked).
- The developer probably added the flag here either by mistake or as a joke while trying to clean up the repository.
- Since it's not part of the working tree or committed history, it survived all force pushes and cleanups.
- Most people focus only on Git objects (`git fsck`, dangling blobs, etc.), but the flag was cleverly placed in a less obvious location.

---

### **Other Findings (Red Herrings)**

- Several dangling blobs contained fake flags:
  - `SecLeaf{fake_dangling_flag}`
- Old commits had hardcoded AWS keys (which were later "removed").
- Stash and backup branches existed but didn't contain the real flag.

The real flag was never in the Git object database — it was hidden in the Git metadata.

---

### **Key Takeaway**

Force pushing and rewriting history **does not** completely erase data from a Git repository. More importantly, always remember to check **all** files in the `.git` directory — not just the object store.

---

**Flag:** `SecLeaf{history_was_the_trap}`

---

**Thanks for reading!**  
**Solved by N4P1** 