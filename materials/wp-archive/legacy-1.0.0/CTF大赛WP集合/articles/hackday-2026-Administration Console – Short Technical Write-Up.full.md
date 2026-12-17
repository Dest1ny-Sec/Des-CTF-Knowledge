---
title: "Administration Console – Short Technical Write-Up"
contest: "hackday-2026"
year: "2026"
difficulty: "medium"
vuln_type: "crypto_blockchain"
tags:
  - "Web3"
  - "Smart"
  - "Contract"
  - "Security"
attack_chain: "solidity → solidity → **AdministrationConsole**"
key_payload: "|"
one_liner: "Administration Console – Short Technical Write-Up"
lesson: "|"
quality: "medium"
full_path: "hackday-2026-Administration Console – Short Technical Write-Up.full.md"
meta_path: "hackday-2026-Administration Console – Short Technical Write-Up.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Administration Console – Short Technical Write-Up"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 5
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/PantaRhei/Write-up-hackday-2026/blob/main/web3/Administration_Console.md"
wp_author: "PantaRhei"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（hackday-2026）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: hackday-2026"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Administration Console – Short Technical Write-Up

# Administration Console – Short Technical Write-Up

**Category:** Web3 / Smart Contract Security
**Difficulty:** Easy
**Remote infra:** `51.210.244.18:61020`


## 1. Challenge Design

There are two contracts:

1. **Setup**

   * Deploys `AdministrationConsole` with `1 ether`.
   * Immediately calls `changeOwner(<hardcoded password>)`, becoming owner.
   * `isSolved()` is true if:

     ```solidity
     owner != address(0) && owner != address(this);
     ```

     i.e. someone else (us) must become owner.

2. **AdministrationConsole**
   Key elements:

   ```solidity
   address public owner;
   mapping(bytes32 => bool) public usedPasswords;

   modifier costETH() {
       (bool sent, ) = address(0).call{value: 1 ether}("");
       require(sent == true, "Failed to send ethers");
       _;
   }

   function revokeOwnership(bytes32 password) public costETH { ... }
   function changeOwner(bytes32 password) public costETH { ... }

   function _SaltedHash(bytes32 input) internal pure returns (uint val) {
       bytes32 header;
       assembly {
           header := hex"3139...2121"
           let _ptr := mload(0x40)
           mstore(_ptr, header)
           mstore(add(_ptr, 32), input)
           let _hash := keccak256(_ptr, 64)
           val := and(_hash, 0xffffff)    // Only 24 bits
       }
   }
   ```

   Conditions for `revokeOwnership` / `changeOwner`:

   * `usedPasswords[password] == false`
   * `_SaltedHash(password) == 0x311299`
   * For `changeOwner`: `owner == address(0)`


## 2. Vulnerabilities (Core)

1. **Truncated hash (Keccak-256 → 24 bits)**

   * `_SaltedHash` keeps only 3 bytes of Keccak result.
   * Output space: `2^24 = 16,777,216` → trivial to brute force.
   * We can find **many different passwords** with the same 24-bit hash.

2. **Broken cost modifier (`costETH`)**

   * Tries to send `1 ether` to `address(0)` and requires success.
   * This is not a real access control; it only consumes the contract’s balance.
   * ETH can be **forced** into the contract using `SELFDESTRUCT`, bypassing any “economic barrier”.

3. **Single-use passwords**

   * `usedPasswords[password] = true` after each use.
   * To solve the challenge we need:

     * One password to revoke owner (set owner to `address(0)`).
     * A different password to become new owner.
   * So we must find **at least two distinct collisions** with `_SaltedHash(p) == 0x311299`.

## 3. Exploit Strategy

### 3.1 Find Collisions on `_SaltedHash`

Model the hash exactly like the contract:

```python
HEADER = bytes.fromhex("313939396275676174323030307475726e30666662346d69646e696768742121")
TARGET = 0x311299

pwd_bytes = i.to_bytes(32, 'big')
combined  = HEADER + pwd_bytes
h         = Web3.keccak(combined)   # Keccak-256, NOT hashlib.sha3_256
last_3    = int.from_bytes(h[-3:], 'big')
```

Search ranges with multiprocessing until `last_3 == TARGET`.
We discard the initial setup password, and keep two new collisions, e.g.:

* `COLLISION_1 = 0x0000...0003a2aa70`
* `COLLISION_2 = 0x0000...00043a944f`

Both satisfy `_SaltedHash(p) == 0x311299`.

### 3.2 Force ETH into `AdministrationConsole`

Because every call to `revokeOwnership` / `changeOwner` burns 1 ETH via `costETH`, we must ensure the contract has enough balance.

We deploy a tiny contract that self-destructs and sends its balance to `adminContract`:

```text
0x73 <20-byte-admin-address> ff
```

* `0x73` = `PUSH20`
* `<address>` = `adminContract` address (20 bytes)
* `0xff` = `SELFDESTRUCT`

We deploy it with `value = 1 ether`. When it executes, that 1 ETH is forced into `AdministrationConsole`.

### 3.3 Call Sequence

1. **Inject 1 ETH** into `AdministrationConsole` with the selfdestruct contract.
2. Call `revokeOwnership(COLLISION_1)`:

   * `costETH` sends 1 ETH to `address(0)` (now funded, so it succeeds).
   * `owner` becomes `address(0)`.
   * `usedPasswords[COLLISION_1] = true`.
3. **Inject 1 ETH again** via another selfdestruct.
4. Call `changeOwner(COLLISION_2)`:

   * `costETH` sends 1 ETH to `address(0)`.
   * `owner = msg.sender` (our account).
   * `usedPasswords[COLLISION_2] = true`.

At this point:

* `owner != address(0)`.
* `owner != address(Setup)`.
  → `Setup.isSolved()` returns `true`.


## 4. Remote Interaction Flow

1. `nc 51.210.244.18 61020`
2. Option `1`: create instance → receive:

   * RPC endpoint (`http://...`)
   * Private key
   * Setup contract address
   * Instance UUID
3. Run a local Python script (Web3.py) that:

   * Connects to the given RPC.
   * Uses the private key to:

     * Deploy the selfdestruct contracts.
     * Call `revokeOwnership(COLLISION_1)` then `changeOwner(COLLISION_2)`.
   * Checks `Setup.isSolved()`.
4. Reconnect with netcat, option `3`, provide UUID, receive flag:

```text
HACKDAY{e4c0c50cfb7d35666f909017d2d87194de3a274042924c216335d47ac7c54a81}
```



