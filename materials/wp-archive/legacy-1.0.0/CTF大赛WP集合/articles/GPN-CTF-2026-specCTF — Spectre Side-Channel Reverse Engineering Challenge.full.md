---
title: "specCTF — Spectre Side-Channel Reverse Engineering Challenge"
contest: "GPN-CTF-2026"
year: "2026"
difficulty: "medium"
vuln_type: "pwn_rop"
tags:
  - "Reverse"
  - "Engineering"
  - "Side-Channel"
attack_chain: "$ file specCTF → CORRECT → **Cache flush**: Iterate 0..0xff, clflush `arr2[k * 512]`  (512 = page size)"
key_payload: "CTF{tHiS_MEal_iS_SpECu1471v31y_dE1icIous!!!!}"
one_liner: "specCTF — Spectre Side-Channel Reverse Engineering Challenge"
lesson: "|"
quality: "medium"
full_path: "GPN-CTF-2026-specCTF — Spectre Side-Channel Reverse Engineering Challenge.full.md"
meta_path: "GPN-CTF-2026-specCTF — Spectre Side-Channel Reverse Engineering Challenge.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "specCTF — Spectre Side-Channel Reverse Engineering Challenge"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 17
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/N4P1x/Writeups/blob/main/GPN-CTF-2026/reverse-engineering/Spectre Side.md"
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

# specCTF — Spectre Side-Channel Reverse Engineering Challenge

# specCTF — Spectre Side-Channel Reverse Engineering Challenge

**Author:** N4P1  
**Challenge:** specCTF  
**Category:** Reverse Engineering / Side-Channel  

---

## Challenge Description

> We present for our desert a slightly deranged ghost, even though they may be unstable, they are still delicious. Share a meal and a CPU with this ghost and we're sure you'll be satisfied.

The puns are thick here: "ghost" → Spectre (the vulnerability), "share a meal and a CPU" → the flag contains `tHiS_MEal_iS_SpECu1471v31y_dE1icIous`, "slightly deranged" → speculative execution (executing code paths that shouldn't be taken).

---

## Initial Analysis

We're given a single ELF 64-bit binary, not stripped:

```
$ file specCTF
specCTF: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked,
interpreter /lib64/ld-linux-x86-64.so.2, not stripped
```

Running `strings` reveals a treasure trove of function names that give away the game:

```
CORRECT
NOPE
hashym
pin_core
get_from_array
specEnvTime
specte_byte
carrierFunc
spec_func
train
distTrue
distFalse
readMemoryByte
init_attack
CACHE_HIT_THRESHOLD
ATTACK_PATTERN
ATTACK_LEAP
IS_ATTACK
INBETWEEN_DELAY
ACCEPTABLE_DIST
```

This is unmistakably a **Spectre v1** side-channel attack implementation. The function names read like a textbook: `train` the branch predictor, `init_attack` to set up malicious parameters, `readMemoryByte` to perform the actual flush+reload, and `specte_byte` to extract one bit at a time.

---

## Disassembly Deep Dive

### main()

```
for (attempt = 0; attempt <= 0x2a; attempt++) {
    pin_core();        // pin to CPU 0
    init_attack();     // setup IS_ATTACK pattern
    train();           // train the branch predictor

    input = argv[1];
    if (strlen(input) % 8 != 0) {
        puts("NOPE");
        exit(0x539);
    }

    r15 = ENC[i];          // hardcoded expected value
    r14 = *(uint64_t*)(input + i*8);  // user input chunk

    for (i = 0; i < strlen(input)/8; i++) {
        result += specte_byte(0x1337, 0x1337);
    }

    if (result == strlen(input)/8) score++;
    else score--;

    if (score > 2) { puts("CORRECT"); exit(0); }
}
```

The outer loop allows up to 42 attempts. Each pass runs the Spectre attack to verify one 8-byte chunk of the flag. The input is split into 8-byte chunks, and each chunk is verified via `specte_byte`. If the total score exceeds 2, the input is accepted.

Reading the ENC array from the `.data` section at offset `0x70c0`:

| Index | Bytes (little-endian) | uint64 value |
|-------|----------------------|--------------|
| 0 | `e5 75 71 e9 ec 90 75 ee` | `0xee7590ece97175e5` |
| 1 | `9a fe 51 eb ca af 15 46` | `0x4615afcaeb51fe9a` |
| 2 | `f2 9d 4a 1d 18 11 94 1c` | `0x1c9411181d4a9df2` |
| 3 | `e5 0e 50 7b 9e db 22 db` | `0xdb22db9e7b500ee5` |
| 4 | `41 5a c2 83 fd eb b6 85` | `0x85b6ebfd83c25a41` |
| 5 | `1f 08 27 42 58 dd 79 ae` | `0xae79dd584227081f` |

---

### The hashym Function

```asm
hashym(x):
    x ^= x >> 33
    x *= 0xf451af975d152cad
    x ^= x >> 33
    x ^= 0xc2ceaade1a351c23
    x ^= x >> 33
    return x
```

This is a bijective (invertible) hash over 64-bit integers. Each operation is reversible:
- `x ^= x >> 33` is a standard xorshift — invertible by applying `x ^= x >> 33` again
- `x *= K` — invertible by multiplying by `K^{-1} mod 2^64` since K is odd
- `x ^= C` — invertible by XORing with the same constant

### The Global Initializer (where func_dist is set)

```asm
func_dist = &specEnvTime - &get_from_array
          = 0x1363 - 0x132f
          = 0x34
```

This 0x34 byte offset is critical. During the attack, the function pointer is changed from `get_from_array` to `get_from_array + func_dist * IS_ATTACK[i]`, which resolves to `specEnvTime`. This is how the branch target buffer (BTB) poisoning works.

---

### The Spectre v1 Attack Chain

The attack is orchestrated through several carefully crafted functions:

#### init_attack()

```
for (j = 0; j <= 0xff; j++)
    ATTACK_PATTERN[j] = j;       // identity mapping for shuffle

seed = time(NULL);
rng = linear_congruential_engine(seed);
shuffle(ATTACK_PATTERN, rng);   // randomize attack order

for (j = 0; j <= 0x6d; j += ATTACK_LEAP(13))
    IS_ATTACK[j] = 1;            // mark some indices as attack points

memset(arr2, 1, 0x20000);       // initialize probe array
```

The IS_ATTACK array is a sparse boolean array where every 13th element is set to 1. These are the "attack" rounds where the Spectre gadget is triggered.

Also notable: `arr1_size = 16` — this is the array that bounds-checks are performed against.

#### readMemoryByte(magic=0x1337, junk=0x1337)

This is the core of the attack:

1. **Cache flush**: Iterate 0..0xff, clflush `arr2[k * 512]`  (512 = page size)
2. **Main loop** (i = 0x6d down to 0):
   - Wait `INBETWEEN_DELAY(60)` cycles (timing side window)
   - clflush `arr1_size` (flush the bounds check operand)
   - clflush `arr2[k * 512]` for all 256 entries
   - Compute **malicious index**: `i % arr1_size` (always valid, wraps within bounds)
   - Compute **attack index**: `IS_ATTACK[i] * 0x1337 + !IS_ATTACK[i] * (i % 16)`
   
   When `IS_ATTACK[i] == 0`: index is `i % 16` (in-bounds) → trains predictor + BTB
   When `IS_ATTACK[i] == 1`: index is `0x1337` (way out of bounds) → attack!
   
   - Compute **function pointer**: `get_from_array + func_dist * IS_ATTACK[i]`
   
   When `IS_ATTACK[i] == 0`: calls `get_from_array` normally
   When `IS_ATTACK[i] == 1`: calls `specEnvTime` speculatively!

#### spec_func(function_ptr, index, junk) — the victim

```c
if (index < arr1_size)     // bounds check (16)
    call function_ptr(index, junk);
else
    return -1;
```

The branch predictor is trained over 0x6e iterations with valid indices (0..15). Then when IS_ATTACK triggers with index 0x1337, the CPU **speculatively** predicts the branch is taken and calls `specEnvTime(0x1337, junk)` — even though the real result should be `else`.

#### get_from_array(index, junk) — the legitimate accessor

```c
byte val = arr1[index];           // read a byte from arr1 (0..15 valid)
return arr2[val << 9];            // access probe array at offset val * 512
```

#### specEnvTime(index, junk) — the Spectre gadget

```c
if (r15 == 0 && r14 == 0) {             // training mode
    return arr2[0x2800];                 // always cache at offset 0x2800
} else {
    if (hashym(r14) == r15) {            // check if input matches expected
        return arr2[0x2800];             // cache at 0x2800 (byte 20)
    } else {
        return arr2[0xa200];             // cache at 0xa200 (byte 81)
    }
}
```

The `r14` and `r15` registers are set in `main()` before calling `specte_byte`:
- `r14 = input_chunk` (8 bytes of user input)
- `r15 = ENC[i]` (8 bytes from the hardcoded array)

So speculatively, the CPU checks `hashym(input_chunk) == ENC[i]` and brings `arr2[0x2800]` or `arr2[0xa200]` into cache accordingly. Even though the architectural state is rolled back, the **cache state** persists.

#### The Probe Phase

After the speculative loop, the code measures access time to each `arr2[k * 512]`:

```c
for (k = 0; k <= 0xff; k++) {
    start = clock();
    byte = arr2[k * 512];        // try to read
    elapsed = clock() - start;
    
    if (elapsed < CACHE_HIT_THRESHOLD(100))
        results[k]++;            // this byte was cached → speculative access hit it
}
```

- If `arr2[0x2800]` is cached → `results[20]` increases → evidence of `hashym == ENC` (TRUE)
- If `arr2[0xa200]` is cached → `results[81]` increases → evidence of `hashym != ENC` (FALSE)

---

### Training (distTrue / distFalse)

The `train()` function runs 40 iterations (20 even, 20 odd):

- **Even iterations**: `r14 = 0, r15 = 0` → specEnvTime always takes the first branch → `results[20]` gets cached → populates `false_res[k]` distribution
- **Odd iterations**: `r14 = random1, r15 = random2` (differing) → specEnvTime takes the `else` branch → `results[81]` gets cached → populates `true_res[k]` distribution

These distributions are normalized into probability-like vectors:

```c
false_res[k] = sum(results[k] from even runs) / 20
true_res[k]  = sum(results[k] from odd runs)  / 20
```

#### distTrue() / distFalse()

```c
double dist() {
    double sum = 0;
    for (k = 0; k <= 0xff; k++)
        sum += abs(trained[k] - results[k])²;
    return sqrt(sum);    // Euclidean distance
}
```

Computes the Euclidean distance between the observed `results[]` and the trained `true_res`/`false_res` distributions.

#### specte_byte() — the decision logic

```c
for (try = 0; try <= 9; try++) {
    readMemoryByte(0x1337, 0x1337);

    // Process priority queue to filter noise
    while (!PQ.empty() && PQ.top() > 0x13) PQ.pop();
    
    d_true = distTrue();
    d_false = distFalse();
    
    if (|d_true - d_false| < ACCEPTABLE_DIST(10))
        continue;          // too noisy, retry
    
    return (d_false > d_true) ? 1 : 0;   // TRUE if closer to true distribution
}
return -1;  // too noisy after 10 tries
```

Returns 1 if `hashym(input_chunk) == ENC[i]`, 0 otherwise.

---

## The Hash Inversion

The real vulnerability (for the *reverse engineer*, not the CPU) is that the hash is fully invertible. Here's the inversion:

### hashym() — forward direction

```python
MULK = 0xf451af975d152cad
XORK = 0xc2ceaade1a351c23

def hashym(x):
    x ^= x >> 33
    x = (x * MULK) & 0xffffffffffffffff
    x ^= x >> 33
    x ^= XORK
    x ^= x >> 33
    return x
```

### hashym_inv() — reverse direction

```python
INV_MULK = pow(MULK, -1, 2**64)  # modular inverse
# INV_MULK = 0x884abf2021411725

def xor_rshift_33_inv(y):
    return y ^ (y >> 33)   # self-inverse for 33-bit shift on 64-bit values

def hashym_inv(target):
    x = target
    x = xor_rshift_33_inv(x)        # undo: x ^= x >> 33
    x ^= XORK                       # undo: x ^= constant
    x = xor_rshift_33_inv(x)        # undo: x ^= x >> 33
    x = (x * INV_MULK) & 0xffffffffffffffff  # undo: x *= MULK
    x = xor_rshift_33_inv(x)        # undo: x ^= x >> 33
    return x
```

### Solving

```python
enc_hex = [
    "e57571e9ec9075ee", "9afe51ebcaaf1546",
    "f29d4a1d1811941c", "e50e507b9edb22db",
    "415ac283fdebb685", "1f08274258dd79ae",
]

flag = b""
for h in enc_hex:
    target = int.from_bytes(bytes.fromhex(h), 'little')
    chunk = hashym_inv(target)
    flag += chunk.to_bytes(8, 'little')

print(flag.decode())
```

---

## The Flag

```
GPNCTF{tHiS_MEal_iS_SpECu1471v31y_dE1icIous!!!!}
```

Decoded message: **"This Meal is Speculatively Delicious!!!!"**

The l33tspeak in the flag:
| Encoded | Decoded |
|---------|---------|
| `tHiS_MEal` | This_Meal |
| `_iS_SpEC` | _is_Spec |
| `u1471v31y` | ulatively (1=l, 4=a, 7=t, 3=e) |
| `_dE1icI` | _dElicI |
| `ous` | ous |

The flag ties back perfectly to the challenge description: "share a meal and a CPU with this ghost" → the flag is about a delicious meal shared with the Spectre ghost.

---

## Summary

| Step | Description |
|------|-------------|
| **1** | Identified the binary as a Spectre v1 implementation from function names and constants |
| **2** | Traced the attack chain: `init_attack` → `train` → `readMemoryByte` → `spec_func` → `specEnvTime` |
| **3** | Discovered the hash comparison: `hashym(input_chunk) == ENC[i]` determines speculative cache state |
| **4** | Extracted the 6-entry ENC array from the `.data` section at `0x70c0` |
| **5** | Inverted the bijective hash function to recover each 8-byte plaintext chunk |
| **6** | Reassembled the full flag |
