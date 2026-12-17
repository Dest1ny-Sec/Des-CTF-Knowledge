---
title: "Writeup: Koenigsberg Delivery Problem"
contest: "GPN-CTF-2026"
year: "2026"
difficulty: "medium"
vuln_type: "pwn"
attack_chain: "asm → asm → **Increments an edge counter** (`incb 0xNN(%rsp)`) — unique per state"
key_payload: "CTF{5AY_eUleR_THe_oWl_OwlS_in_KöN1gs8er6_10_tiM35_FaSt!}"
one_liner: "Writeup: Koenigsberg Delivery Problem"
lesson: "|"
quality: "medium"
full_path: "GPN-CTF-2026-Writeup_ Koenigsberg Delivery Problem.full.md"
meta_path: "GPN-CTF-2026-Writeup_ Koenigsberg Delivery Problem.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Writeup: Koenigsberg Delivery Problem"
category: "pwn"
subcategory: "pwn"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 7
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/N4P1x/Writeups/blob/main/GPN-CTF-2026/reverse-engineering/Königsberg.md"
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

# Writeup: Koenigsberg Delivery Problem

# Writeup: Koenigsberg Delivery Problem

**Author: N4P1**

## Challenge Overview

This was a reverse engineering CTF challenge themed around the **Seven Bridges of Königsberg** (Eulerian path problem). The binary, named `cartographer`, implements a directed graph state machine. The goal: find an Eulerian trail through all 250 edges to deliver a pizza in a single trip.

## Binary Analysis

The binary `cartographer` is a 64-bit PIE ELF, not stripped, compiled with GCC/Clang on Ubuntu.

### Main function (`main` at 0x40f0)

The `main` function performs 250 `scanf("%hhd")` calls, reading signed byte values consecutively into a stack buffer. It then calls `cfg(buffer)` which processes the input through a massive state machine.

```asm
; main reads 250 signed bytes
lea rdi, [rip + fmt_0]    ; "%hhd"
lea rbx, [rsp + 6]        ; buffer start
; ... 250 scanf calls into rsp+6 through rsp+0xff ...

mov rdi, rbx              ; buffer pointer
call cfg                  ; validate input
xor eax, eax
add rsp, 0x100
ret
```

### The cfg function (0x1190)

This is the core of the challenge — a state machine with **250 dispatcher states**. Each dispatcher:

1. **Increments an edge counter** (`incb 0xNN(%rsp)`) — unique per state
2. **Reads the next input byte** from the buffer
3. **Checks range**: if the byte exceeds the jump table's max, it jumps to the **success handler** at 0x40d4
4. **Dispatches** via a jump table to the next state

```asm
; Pattern repeated for each of 250 states
incb 0xNN(%rsp)                     ; increment edge counter
movzbl (%rdi, %rcx, 1), %edx       ; read input byte
cmp $0xYY, %rdx                     ; check against max value
ja  0x40d4                          ; out-of-range -> SUCCESS
inc %rcx                            ; advance input pointer
lea table, %rsi                     ; jump table base
movslq (%rsi, %rdx, 4), %rdx       ; load offset
add %rsi, %rdx
jmp *%rdx                           ; go to next state
```

### Success handler (0x40d4 -> `check_instance` at 0x5520)

The `check_instance` function receives the stack pointer and checks that all 250 bytes (edge counters) **are nonzero**:

```c
void check_instance(char* counters, int count) {
    if (count <= 0) goto success;
    int cl = 1;
    for (int i = 0; i < count; i++) {
        if (counters[i] == 0) cl = 0;
    }
    if (cl & 1) { // all counters nonzero -> odd
        // OPEN /flag, READ, PRINT
    } else {
        puts("Not quite, try again!");
        exit(0);
    }
}
```

If validation passes, it opens `/flag`, reads it, and prints `Congratulations! Here is your flag: %s`.

## Graph Extraction

The cfg function contains 250 dispatcher blocks, each representing a **node** in the graph. Each node:
- Has a **unique edge counter** (0-249)
- Reads an **input byte** that selects an outgoing edge
- Uses a **jump table** to dispatch to the next node

Using `radare2`, I disassembled the full cfg function and extracted:
- **250 nodes** (dispatchers)
- **~25,000 directed edges** (valid transitions between nodes)
- **Max valid input values** for each node (used to trigger the success path)

```python
# Graph structure
graph = {
    (node_address, input_byte): (next_node_address, counter_index),
    ...
}
```

## The Eulerian Trail

The challenge name and theme are references to the **Seven Bridges of Königsberg** — finding a walk that crosses each bridge exactly once. Here:
- **250 edge counters** correspond to 250 bridges
- Each node dispatch increments one counter
- The success condition requires **all 250 counters to be nonzero**

This means we must visit **all 250 nodes exactly once** — a **Hamiltonian path** of length 250 through the directed graph.

**Key insight**: When we visit the last (250th) node, providing an **out-of-range input byte** triggers `ja 0x40d4` (unsigned above), jumping directly to the success handler. The counter was already incremented before the range check, so all 250 counters are nonzero.

## Solving with a Constructive Algorithm

Since the graph is dense (min out-degree ~68, avg ~100), a constructive Hamiltonian path algorithm works well:

```python
def build_hamiltonian_path():
    path = [entry_state]     # start at 0x01210
    remaining = all_states - {entry_state}
    
    while remaining:
        # Try to append: edge from path[-1] to node
        for node in remaining:
            if edge_exists(path[-1], node):
                path.append(node)
                remaining.remove(node)
                break
        else:
            # Try insertion between consecutive nodes
            for node in remaining:
                for i in range(len(path) - 1):
                    if edge_exists(path[i], node) and edge_exists(node, path[i+1]):
                        path.insert(i+1, node)
                        remaining.remove(node)
                        break
    
    return path
```

After finding the path, I map each transition to a valid input byte from the jump table. The final input byte is chosen as `max_valid[last_node] + 1` to trigger the success jump.

## Full Solution Script

```python
import sys
from graph import graph  # extracted graph data

# Build adjacency structures
transitions = {}
addr_counter = {}
for (addr, inp), (next_addr, cntr) in graph.items():
    transitions.setdefault(addr, {})[inp] = (next_addr, cntr)
    addr_counter.setdefault(addr, cntr)

edge_to_inputs = {}
for (addr, inp), (next_addr, cntr) in graph.items():
    edge_to_inputs.setdefault((addr, next_addr), []).append(inp)

max_inputs = {a: max(t.keys()) for a, t in transitions.items()}

# Build Hamiltonian path starting from entry state 0x01210
path = [0x01210]
remaining = set(addr_counter.keys()) - {0x01210}

while remaining:
    appended = False
    for node in list(remaining):
        if any(nxt == node for _, (nxt, _) in transitions[path[-1]].items()):
            path.append(node)
            remaining.remove(node)
            appended = True
            break
    if not appended:
        for node in list(remaining):
            for i in range(len(path) - 1):
                to_node = any(nxt == node for _, (nxt, _) in transitions[path[i]].items())
                from_node = any(nxt == path[i+1] for _, (nxt, _) in transitions[node].items())
                if to_node and from_node:
                    path.insert(i + 1, node)
                    remaining.remove(node)
                    break
            if node not in remaining:
                break

# Generate input values
inputs = []
for i in range(len(path) - 1):
    inputs.append(edge_to_inputs[(path[i], path[i+1])][0])
inputs.append(max_inputs[path[-1]] + 1)  # trigger success

print(' '.join(str(v) for v in inputs))
```

## Getting the Flag

Running the binary locally with our solution gives `Error opening flag file` — confirming the path is valid. Sending it to the remote server:

```bash
cat solution.txt | ncat --ssl \
  boiled-salsiccia-crusted-with-shaved-yuzu-curd-xtjl.gpn24.ctf.kitctf.de 443
```

**Flag: `GPNCTF{5AY_eUleR_THe_oWl_OwlS_in_KöN1gs8er6_10_tiM35_FaSt!}`**

## Summary

| Step | Description |
|------|-------------|
| **Reversing** | Identified the 250-state state machine, edge counters, jump tables, and the out-of-range success trigger |
| **Graph extraction** | Used r2 to extract 250 nodes and ~25K directed edges from the jump tables |
| **Algorithm** | Constructive Hamiltonian path through a dense directed graph |
| **Success trigger** | Final input byte exceeds the last node's max valid value, jumping to `check_instance` |

The challenge cleverly disguised an Eulerian trail problem as a large state machine, requiring both reverse engineering skills and algorithmic thinking to solve.