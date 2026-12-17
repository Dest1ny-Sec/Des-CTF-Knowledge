# 核心原理索引

当前发布层：2511 个机制节点；正文只保留可迁移原理，不复制 WP、Payload 或脚本。

| 原理族 | 节点数 |
|---|---:|
| `ai.agent` | 1 |
| `ai.agent-evaluation` | 8 |
| `ai.agent-security` | 3 |
| `ai.embodied-security` | 1 |
| `ai.prompt-security` | 25 |
| `algorithm.search` | 52 |
| `binary.control-flow` | 50 |
| `binary.format` | 7 |
| `binary.heap` | 151 |
| `binary.kernel` | 43 |
| `binary.loader` | 10 |
| `binary.memory` | 132 |
| `binary.memory-safety` | 5 |
| `binary.privilege` | 3 |
| `binary.sandbox` | 40 |
| `binary.stack` | 129 |
| `blockchain.contract` | 30 |
| `blockchain.lifecycle` | 6 |
| `cloud.identity` | 8 |
| `crypto.block` | 86 |
| `crypto.constraint` | 77 |
| `crypto.lattice` | 18 |
| `crypto.oracle` | 40 |
| `crypto.random` | 50 |
| `crypto.rsa` | 148 |
| `crypto.signature` | 62 |
| `crypto.stateful-transform` | 1 |
| `crypto.stream` | 19 |
| `ctf.anti-ai` | 6 |
| `ctf.challenge-quality` | 4 |
| `ctf.competition-design` | 3 |
| `ctf.competition-integrity` | 6 |
| `ctf.design` | 5 |
| `encoding.carrier` | 103 |
| `encoding.custom-alphabet` | 1 |
| `forensics.binary-format` | 11 |
| `forensics.identity` | 2 |
| `forensics.multi-artifact` | 8 |
| `identity.credential-exposure` | 2 |
| `knowledge.curate` | 1 |
| `mobile.runtime` | 16 |
| `network.l2` | 1 |
| `network.pivot` | 9 |
| `protocol.compression` | 4 |
| `protocol.network` | 79 |
| `protocol.rpc` | 1 |
| `protocol.session` | 1 |
| `reverse.asset-boundary` | 2 |
| `reverse.constraint` | 30 |
| `reverse.obfuscation` | 70 |
| `reverse.runtime-state` | 3 |
| `reverse.static-analysis` | 35 |
| `reverse.vm` | 54 |
| `runtime.js` | 23 |
| `stego.media` | 57 |
| `supply-chain.cache` | 16 |
| `web.access-control` | 1 |
| `web.api` | 34 |
| `web.auth` | 71 |
| `web.cache` | 1 |
| `web.command` | 70 |
| `web.deserialization` | 78 |
| `web.error-disclosure` | 6 |
| `web.expression` | 1 |
| `web.file-boundary` | 148 |
| `web.logic` | 13 |
| `web.nosql` | 1 |
| `web.parser` | 93 |
| `web.race` | 16 |
| `web.session` | 1 |
| `web.sqli` | 133 |
| `web.ssrf` | 30 |
| `web.template` | 51 |
| `web.trust-boundary` | 3 |
| `web.upload` | 1 |
| `web.xss` | 1 |

正文入口：[CORE-NODES.md](CORE-NODES.md)
机器数据：[CORE-NODES.json](CORE-NODES.json) · [CORE-NODES.jsonl](CORE-NODES.jsonl)
检索索引：[RETRIEVAL-INDEX.json](RETRIEVAL-INDEX.json) · [PRINCIPLE-GRAPH.json](PRINCIPLE-GRAPH.json)

每个节点均按：案例范围 → 成立条件 → 原理 → 证据与推导 → 适用范围读取。

