---
title: "Challenge Writeup — ZazaStore"
contest: "PascalCTF-2026"
year: "2026"
difficulty: "medium"
vuln_type: "web_rce"
attack_chain: "app.post('/login', (req, res) => { → const content = { → Log in with any credentials"
key_payload: "|"
one_liner: "Challenge Writeup — ZazaStore"
lesson: "|"
quality: "medium"
full_path: "PascalCTF-2026-Challenge Writeup — ZazaStore.full.md"
meta_path: "PascalCTF-2026-Challenge Writeup — ZazaStore.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Challenge Writeup — ZazaStore"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 3
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/MaaSecLab/CTF-Writeups/blob/main/PascalCTF-2026/WEB/Zaza Store/README.md"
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

# Challenge Writeup — ZazaStore


# Challenge Writeup — ZazaStore

## Description
This challenge is solved by chaining a broken authentication mechanism with a logic flaw in cart price calculation. Authentication can be bypassed by supplying any username and password. By adding a non-existent product to the cart, the checkout total becomes NaN, bypassing the balance check. This allows the expensive item RealZa, mapped directly to process.env.FLAG, to be added to the inventory, causing the flag to be rendered on the inventory page.

## Authentication Bypass

The login endpoint does not validate credentials and only checks for their presence:
```
app.post('/login', (req, res) => {
        const { username, password } = req.body;
        if (username && password) {
            req.session.user = true;
            req.session.balance = 100;
            return res.json({ success: true });
        }
    });
```

Any credentials work (e.g. admin:admin), granting a valid authenticated session.

![[Pasted image 20260202202404.png]]
## Flag Location

From the source code, the item RealZa is mapped directly to the flag:
```
const content = {
        "RealZa": process.env.FLAG,
        ...
    };
```

If RealZa exists in the user’s inventory, the flag will be displayed on /inventory.  
However, RealZa costs more than the available balance.
## NaN Checkout Logic Bug

During checkout, the total cost is calculated without validating that products exist in the price list:
```
let total = 0;
    for (const product in cart) {
        total += prices[product] * cart[product];
    }
```
    

If a product is not present in prices, the calculation results in NaN.  
The balance check then incorrectly allows checkout. Since NaN > balance is always false, the checkout succeeds.

![[Pasted image 20260202202541.png]]
![[Pasted image 20260202202556.png]]
![[Pasted image 20260202202619.png]]
## Exploitation

1. Log in with any credentials  
2. Add a non-existent product to the cart (forces NaN)  
3. Add RealZa to the cart  
4. Checkout succeeds despite insufficient balance  
5. Visit /inventory to retrieve the flag  

![[Pasted image 20260202202636.png]]