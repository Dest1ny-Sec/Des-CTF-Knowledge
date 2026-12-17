---
title: "README"
contest: "swampCTF2025"
year: "2025"
difficulty: "medium"
vuln_type: "web_rce"
attack_chain: "|"
key_payload: "|"
one_liner: "README"
lesson: "|"
quality: "medium"
full_path: "swampCTF2025-README.full.md"
meta_path: "swampCTF2025-README.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "README"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/MaaSecLab/CTF-Writeups/blob/main/swampCTF2025/REV/You_Shall_Not_Passss/README.md"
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

# README

## You Shall Not Passss
### Problem Description
To enter in, you’ll need a key, A secret code just meant for thee. Type it right, don’t make a slip, Or you’ll be locked out—oops, that’s it!

### Solution

Open the executable using a disassembler and find the main function. Inside it some XOR operations are performed. These XORs do not operate upon the password but rather generate the "Correct!" and "Incorrect" strings to prevent finding them through looking for strings. Another function is called at the end of the main function, inside of which mmap is used to generate the function that handles the input, output and password validation. This means that we need to use a debugger, since the function is not able to be generated easily through only static analysis.  
![[decompiled_function.png]]
The characters in the given password are iterated over and passed through the operations that make up the body of the while loop. The encrypted character is then compared against the stored encrypted character and the loop and a negative value is given to the status of the program if any of the characters are not equal. At the end of the function the correct message is shown depending on the status code of the loop. 

We can brute-force the password by replicating the code and modifying a bit to allow for easier password testing. We sequentially test the printable at an index before moving onto the next one. We can then check how many characters were valid to detect correct characters. The code can be found in script.c.




Have a great day :)
github.com/johnnnathan
