---
title: "2021年ByteCTF—— Crypto —— easyxor"
contest: "2021_ByteCTF"
year: "2021"
difficulty: "medium"
vuln_type: "crypto"
attack_chain: "|"
key_payload: "|"
one_liner: "2021年ByteCTF—— Crypto —— easyxor"
lesson: "|"
quality: "medium"
full_path: "2021_ByteCTF-2021年ByteCTF—— Crypto —— easyxor.full.md"
meta_path: "2021_ByteCTF-2021年ByteCTF—— Crypto —— easyxor.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "2021年ByteCTF—— Crypto —— easyxor"
category: "crypto"
subcategory: "crypto"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/DayDayDayDreaming/CTF-detailed-writeups/blob/main/crypto/2021_ByteCTF/Blockcrypto_CBC_OFB__easyxor/writeup.md"
wp_author: "DayDayDayDreaming"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（DayDayDayDreaming）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: DayDayDayDreaming"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# 2021年ByteCTF—— Crypto —— easyxor

# 2021年ByteCTF—— Crypto —— easyxor

题目见`easyxor.py`

题目主要是使用两种块加密的方式进行设计，使用CBC和OFB模式，但是加密的方式仅仅为移位异或。

* 核心题解：因为加密方案是移位异或，因此经简单推导可以写出其逆函数，不同人的逆函数写得不一样，但是第二篇参考资料写的逆函数最为简洁。然后可以通过CBC或者OFB的漏洞，根据明文一定是可显示字符或者明文的某些bit一定是固定字符破解出密钥，然后根据OFB模式已知第一组的明文为`ByteCTF{`和破解出的密钥恢复出`iv`，这样`key`和`iv`都知道了就可以恢复出明文。

* 题解1：官方解法，使用OFB模式的漏洞，根据`ByteCTF{`与第一组密文进行异或得到第二组进行加密的数据，然后因为明文都是可显示字符，因此可以通过这种方式进行暴力破解key，然后key得到之后就能恢复出`iv`。

* 题解2：根据CBC模式的第二块和第三块的关系，因为最后一个明文字符一定是`}`或者是以`}`结尾，因此可以通过这种方式暴力破解`key`，然后通过上面的核心题解求解出`iv`。


* 参考资料：
    * https://bytectf.feishu.cn/docs/doccnq7Z5hqRBMvrmpRQMAGEK4e#
    * https://blog.csdn.net/m0_57291352/article/details/120935264