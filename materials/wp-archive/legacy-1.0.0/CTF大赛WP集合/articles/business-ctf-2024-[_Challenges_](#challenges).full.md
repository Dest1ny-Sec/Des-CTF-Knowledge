---
title: "[**Challenges**](#challenges)"
contest: "business-ctf-2024"
year: "2024"
difficulty: "medium"
vuln_type: "crypto_lcg"
attack_chain: "|"
key_payload: "|"
one_liner: "[**Challenges**](#challenges)"
lesson: "|"
quality: "medium"
full_path: "business-ctf-2024-[_Challenges_](#challenges).full.md"
meta_path: "business-ctf-2024-[_Challenges_](#challenges).meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "[**Challenges**](#challenges)"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hackthebox/business-ctf-2024/blob/main/README.md"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（business-ctf-2024）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: business-ctf-2024"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# [**Challenges**](#challenges)

<p align='center'>
  <img src='./assets/banner.png' alt="HTB">
</p>


# [**Challenges**](#challenges)

| Category | Name                                                  | Objective   | Difficulty [⭐⭐⭐⭐⭐] |
| -------- | ----------------------------------------------------- | ------------------------------------------------------------- | ----------------------- |
| **Reversing** | [FlagCasino](reversing/%5BVery%20Easy%5D%20FlagCasino) | Reversing a `rand` based flag checker                         | ⭐|
| **Reversing**  | [SnappedShut](reversing/%5BEasy%5D%20SnappedShut)     | Reversing a backdoored v8 snapshot                            | ⭐⭐|
| **Reversing**  | [Don't Panic](reversing/%5BEasy%5D%20DontPanic)       | Reversing the use of Rust unwind catching                     | ⭐⭐|
| **Reversing**  | [TunnelMadness](reversing/%5BMedium%5D%20TunnelMadness) | Solving a 3D maze embedded in a binary                        | ⭐⭐⭐|
| **Reversing**  | [SatelliteHijack](reversing/%5BHard%5D%20SatelliteHijack) | Reversing a multi-layered ifunc based backdoor                | ⭐⭐⭐⭐|
| **Crypto** | [eXciting Outpost Recon](crypto/%5BVery%20Easy%5D%20eXciting%20Outpost%20Recon) | Recover XOR key given known plaintext | ⭐ |
| **Crypto** | [Living with Elegance](crypto/%5BEasy%5D%20Living%20with%20Elegance) | Solve decisional problem based on LWE outputs | ⭐⭐ |
| **Crypto** | [Bloom Bloom](crypto/%5BEasy%5D%20Bloom%20Bloom) | Obtain the key derived from BBS outputs and then SSS | ⭐⭐ |
| **Crypto** | [Not that random](crypto/%5BMedium%5D%20Not%20that%20random) | Identify fake outputs from a custom vulnerable HMAC | ⭐⭐⭐ |
| **Crypto** | [Blessed](crypto/%5BHard%5D%20Blessed) | Crack EC-PRNG with LLL + Cheat custom ZKP + Rogue Key Attack | ⭐⭐⭐⭐ |
| **Blockchain** | [Recruitment](blockchain/Recruitment%20%5BVery%20Easy%5D) | Interact with the infrastructure and solve the challenge by satisfying transaction constraints. | ⭐ |
| **Blockchain** | [NotADemocraticElection](blockchain/NotADemocraticElection%20%5BEasy%5D) | Common signature forgery attack. | ⭐⭐ |
| **Blockchain** | [MetaVault](blockchain/MetaVault%20%5BEasy%5D) | Self verification of smart contracts and how "secrets" can sometimes be hidden in the metadata. | ⭐⭐ |
| **Blockchain** | [Brokenswap](blockchain/Brokenswap%20%5BMedium%5D) | Steal funds from a DEX | ⭐⭐⭐ |
| **Cloud** | [Scurried](cloud/%5BVery%20Easy%5D%20Scurried) |  | ⭐ |
| **Cloud** | [MetaRooted](cloud/%5BEasy%5D%20MetaRooted) |  | ⭐⭐ |
| **Cloud** | [Protrude](cloud/%5BEasy%5D%20Protrude) |  | ⭐⭐ |
| **Cloud** | [CloudOfSmoke](cloud/%5BMedium%5D%20CloudOfSmoke) |  | ⭐⭐⭐ |
| **Cloud** | [Asceticism](cloud/%5BVery%20Easy%5D%20Scurried) |  | ⭐⭐⭐⭐⭐ |
| **Coding** | [Computational Recruiting](coding/%5BVery%20Easy%5D%20Computational%20Recruiting) | Sort based on parsed data computed with formulas | ⭐ |
| **Coding** | [Bag Secured](coding/%5BEasy%5D%20Bag%20Secured) | Implement an algorithm to solve the knapsack problem | ⭐⭐ |
| **Coding** | [Dynamic Paths](coding/%5BEasy%5D%20Dynamic%20Paths) | Implement a dynamic programming algorithm to solve the minimum path sum problem | ⭐⭐ |
| **Coding** | [Branching Tactics](coding/%5BMedium%5D%20Branching%20Tactics) | Traverse a tree efficiently using binary lifting | ⭐⭐⭐ |
| **Coding** | [Nothing Without A Cost](coding/%5BHard%5D%20Nothing%20Without%20A%20Cost) | DP with an optimized divide and conquer approach | ⭐⭐⭐⭐ |
| **Forensics** | [Caving](forensics/%5BVery%20Easy%5D%20Caving) | PowerShell event log analysis | ⭐ |
| **Forensics** | [Silicon Data Sleuthing](forensics/%5BEasy%5D%20Silicon%20Data%20Sleuthing) | OpenWRT firmware analysis | ⭐⭐ |
| **Forensics** | [Tangled Heist](forensics/%5BEasy%5D%20Tangled%20Heist) | LDAP network traffic analysis | ⭐⭐ |
| **Forensics** | [Mitigation](forensics/%5BMedium%5D%20Mitigation) | XZ Backdoor detection and mitigation | ⭐⭐⭐ |
| **Forensics** | [Counter Defensive](forensics/%5BHard%5D%20Counter%20Defensive) | Kovter based registry persistence analysis and Telegram evidence dump | ⭐⭐⭐⭐ |
| **Hardware** | [It's Oops PM](hardware/It's%20Oops%20PM%20%5BVery%20Easy%5D) | VHDL backdoor | ⭐ |
| **Hardware** | [Say Cheese!](hardware/Say%20Cheese!%20%5BEasy%5D) | Camera firmware backdoor | ⭐⭐ |
| **Hardware** | [Six Five O Two](hardware/Six%20Five%20O%20Two%20%5BMedium%5D) | Flashing 6502 CPU  | ⭐⭐⭐ |
| **Misc** | [Aptitude Test](misc/%5BVery%20Easy%5D%20Aptitude%20Test) | Connect to a socket via nc and send answers | ⭐ |
| **Misc** | [Chrono Mind](misc/%5BEasy%5D%20Chrono%20Mind) | LM context injection with path-traversal, LM code completion RCE. | ⭐⭐ |
| **Misc** | [Hidden Path](misc/%5BEasy%5D%20Hidden%20Path) | Analyse a JavaScript file to find a backdoor using invisible characters and use the backdoor for RCE | ⭐⭐ |
| **Misc** | [Locked Away](misc/%5BEasy%5D%20Locked%20Away) | Simple PyJail, clearing blacklist | ⭐⭐ |
| **Misc** | [Super-Duper Pwn](misc/%5BEasy%5D%20Super-Duper%20Pwn) | vm2 bypass js bot | ⭐⭐ |
| **Misc** | [Prison Pipeline](misc/%5BMedium%5D%20Prison%20Pipeline) | SSRF exfiltrate private NPM registry token, RCE via supply-chain attack | ⭐⭐⭐ |
| **Misc** | [Zephyr](misc/%5BMedium%5D%20Zephyr) | git and sqlite recon | ⭐⭐⭐ |
| **Pwn** | [Regularity](pwn/%5BVery%20Easy%5D%20Regularity) | ret2reg to run custom shellcode | ⭐ |
| **Pwn** | [Abyss](pwn/%5BEasy%5D%20Abyss) | Abusing lack of null-byte termination | ⭐⭐ |
| **Pwn** | [No Gadgets](pwn/%5BEasy%5D%20No%20Gadgets) | Buffer overflow with missing gadgets, complicating leaking and exploitation | ⭐⭐ |
| **Pwn** | [Insidious](pwn/%5BMedium%5D%20Insidious) | Cache side-channel attack to leak flag location | ⭐⭐⭐ |
| **Pwn** | [Pyrrhus](pwn/%5BHard%5D%20Pyrrhus) | V8 UAF | ⭐⭐⭐⭐ |
| **Web** | [Jailbreak](web/%5BVery%20Easy%5D%20Jailbreak) | XXE | ⭐ |
| **Web** | [Blueprint Heist](web/%5BEasy%5D%20Blueprint%20Heist) | `wkhtmltopdf` exploit -> LFI -> GraphQL SQLi -> regex bypass -> RCE | ⭐⭐⭐ |
| **Web** | [HTB Proxy](web/%5BEasy%5D%20HTB%20Proxy) | DNS re-binding => HTTP smuggling => command injection | ⭐⭐⭐ |
| **Web** | [Magicom](web/%5BMedium%5D%20Magicom) | `register_argc_argv` manipulation -> `DOMXPath` PHAR deserialization -> config injection -> command injection | ⭐⭐⭐ |
| **Web** | [OmniWatch](web/%5BMedium%5D%20OmniWatch) | CRLF injection -> header injection -> cache poisoning -> CSRF -> LFI + SQLi -> beat JWT protection | ⭐⭐⭐⭐ |
| **Web** | [SOS or SSO?](web/%5BHard%5D%20SOS%20or%20SSO%3F) | VueJS XSS -> OpenID IdP manipulation -> SQLi | ⭐⭐⭐⭐ |
