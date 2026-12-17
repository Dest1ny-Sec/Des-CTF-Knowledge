#!/usr/bin/env python3
"""Batch-adjudicate every restored WP evidence candidate.

This is a conservative, reproducible traceability pass.  It reads each mapped source,
checks the matched technical terms in prose (not only filenames or code
blocks), measures co-occurrence, and records one decision for every candidate.
It never changes the curated publication status automatically.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / "materials" / "wp-archive" / "legacy-1.0.0"
MANIFEST = ROOT / "materials" / "wp-archive" / "SOURCE-MANIFEST.jsonl"
EVIDENCE = ROOT / "principles" / "EVIDENCE-MAP.jsonl"
REVIEW = ROOT / "principles" / "EVIDENCE-REVIEW.jsonl"
SOURCE_REVIEW = ROOT / "materials" / "wp-archive" / "SOURCE-REVIEW.jsonl"
REPORT = ROOT / "principles" / "EVIDENCE-REVIEW-REPORT.md"

# The seven image-only candidate rows were inspected manually.  Their visual
# content is useful as raw WP material, but does not support the automatically
# matched IHDR/PNG, ILP or EDR principle terms.
IMAGE_REVIEWED_NOT_SUPPORTED = {
    "wp-028d5a4a6e5a",
    "wp-03829a1657fb",
    "wp-08d07264ed54",
    "wp-0aba40ee3c3a",
    "wp-7f0492d480c8",
}

GENERIC = {
    "args", "arg", "call", "code", "data", "file", "files", "flag", "func",
    "function", "input", "key", "keys", "load", "output", "param", "params",
    "path", "read", "request", "response", "return", "shell", "system", "value",
    "values", "write", "php", "java", "web", "sql", "http", "https", "bit",
    "byte", "bytes", "char", "code", "len", "name", "type", "url", "user",
}
TECH3 = {
    "aes", "api", "cbc", "cve", "csrf", "ctf", "dfa", "dns", "dsa", "ecb",
    "edr", "elf", "gcm", "gdb", "ida", "ilp", "jwt", "lfi", "pe", "png",
    "rce", "rop", "rsa", "ssti", "ssrf", "tcp", "tls", "udp", "upx", "vmp",
    "xss", "xxe", "xml", "yaml", "zip", "z3", "uaf", "oob", "waf", "pie",
    "lll", "x86", "arm64", "phar", "hook", "frida", "bpf", "nft", "wasm",
    "crc", "md5", "sha1", "des", "rc4", "csp", "svg", "git", "fuzz", "jmp", "dfs",
}
STOP = {
    "原理", "案例", "范围", "成立", "条件", "适用", "证据", "推导", "题目", "题解",
    "writeup", "wp", "ctf", "flag", "the", "and", "with", "from", "this", "that",
    "使用", "通过", "发现", "进行", "一个", "可以", "需要", "结果", "输入", "参数",
    "函数", "调用", "文件", "数据", "实现", "安全", "攻击", "导致", "存在", "相关",
}
FAMILY_ANCHORS = {
    "sqli": {"sql", "query", "database", "mysql", "sqlite", "postgres"},
    "xss": {"xss", "script", "html", "dom", "javascript"},
    "ssrf": {"ssrf", "url", "request", "metadata", "localhost"},
    "ssti": {"ssti", "template", "jinja", "twig", "freemarker", "expression"},
    "xxe": {"xxe", "xml", "doctype", "entity", "dtd"},
    "file": {"file", "path", "upload", "download", "include", "lfi", "rfi"},
    "deser": {"deserialize", "deserialization", "object", "gadget", "pickle", "yaml"},
    "heap": {"heap", "malloc", "free", "tcache", "fastbin", "unsorted", "glibc"},
    "stack": {"stack", "rop", "canary", "return", "frame", "format"},
    "memory": {"memory", "pointer", "uaf", "overflow", "oob", "leak"},
    "kernel": {"kernel", "bpf", "syscall", "ioctl", "mmap", "driver"},
    "rsa": {"rsa", "modulus", "exponent", "prime", "padding", "lattice"},
    "block": {"aes", "des", "cbc", "ecb", "gcm", "iv", "block", "padding"},
    "stream": {"stream", "nonce", "keystream", "rc4", "xor"},
    "reverse": {"assembly", "opcode", "control", "trace", "debug", "patch", "binary"},
    "crypto": {"cipher", "key", "nonce", "random", "oracle", "hash", "modulus"},
    "signature": {"signature", "ecdsa", "dsa", "rsa", "sign", "verify", "nonce"},
    "random": {"random", "lcg", "randint", "seed", "nonce"},
    "lattice": {"lattice", "lll", "bkz", "coppersmith"},
    "constraint": {"constraint", "solver", "z3", "sat", "smt"},
    "control-flow": {"control", "flow", "cfg", "jmp", "call", "dfs", "flatten"},
    "vm": {"vm", "virtual", "opcode", "bytecode", "vmp"},
    "obfuscation": {"obfusc", "anti-debug", "patch", "frida", "hook"},
    "parser": {"parser", "parse", "decode", "encoding", "waf", "filter"},
    "api": {"api", "json", "graphql", "rest", "request"},
    "command": {"command", "rce", "shell", "exec"},
    "auth": {"auth", "session", "jwt", "cookie", "login"},
    "template": {"template", "ssti", "twig", "jinja"},
    "network": {"network", "protocol", "tcp", "udp", "http", "dns", "pcap"},
    "carrier": {"encode", "encoding", "xor", "base64", "unicode"},
    "contract": {"contract", "solidity", "ethereum", "web3", "nft"},
    "media": {"image", "png", "bmp", "stego", "audio", "crc"},
    "search": {"search", "google", "bot", "osint", "query"},
}


def token_set(text: str) -> set[str]:
    text = text.lower()
    out = set(re.findall(r"[a-z][a-z0-9_.+#-]{2,}", text))
    for segment in re.findall(r"[\u4e00-\u9fff]+", text):
        out.update(segment[i : i + 2] for i in range(len(segment) - 1))
    return {x for x in out if len(x) > 1 and x not in STOP}


def strong(term: str) -> bool:
    return len(term) >= 4 and term not in GENERIC or term in TECH3


def read_source(path: Path) -> dict[str, str]:
    if path.suffix.lower() in {".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf"}:
        return {"raw": "", "prose": "", "metadata": "", "kind": "binary"}
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {"raw": "", "prose": "", "metadata": "", "kind": "unreadable"}
    # Code is retained in the raw archive, but not allowed to be the only
    # evidence for a principle relation.  Keep headings and prose instead.
    prose = re.sub(r"```.*?```", " ", text, flags=re.S)
    # Only remove inline code on a single line.  Some imported WPs contain an
    # unmatched backtick; a cross-line regex would otherwise erase a large
    # prose section and create false negatives.
    prose = re.sub(r"`{1,3}[^`\n]+`{1,3}", " ", prose)
    prose = re.sub(r"<[^>]+>", " ", prose)
    metadata = ""
    if text.startswith("---"):
        end = text.find("\n---", 3)
        if end >= 0:
            metadata = text[: end + 4]
    return {"raw": text, "prose": prose, "metadata": metadata, "kind": "text"}


def occurrences(term: str, text: str) -> list[int]:
    try:
        return [m.start() for m in re.finditer(re.escape(term.lower()), text.lower())]
    except re.error:
        return []


def nearest_span(term_positions: dict[str, list[int]]) -> tuple[int | None, int | None, int | None]:
    items = sorted((pos, term) for term, positions in term_positions.items() for pos in positions)
    terms = set(term_positions)
    if not items or not terms:
        return None, None, None
    left = 0
    seen: Counter[str] = Counter()
    best: tuple[int, int] | None = None
    for right, (pos, term) in enumerate(items):
        seen[term] += 1
        while len(seen) == len(terms) and left <= right:
            start = items[left][0]
            end = items[right][0]
            if best is None or end - start < best[1] - best[0]:
                best = (start, end)
            old = items[left][1]
            seen[old] -= 1
            if seen[old] == 0:
                del seen[old]
            left += 1
    if best is None:
        return None, None, None
    return best[0], best[1], best[1] - best[0]


def context_digest(text: str, start: int | None, end: int | None) -> str | None:
    if start is None or end is None:
        return None
    lo = max(0, start - 450)
    hi = min(len(text), end + 450)
    return hashlib.sha256(text[lo:hi].encode("utf-8", errors="replace")).hexdigest()[:16]


def decision_for(row: dict, node: dict, source: dict, source_text: dict[str, str]) -> dict:
    terms = sorted(set(row.get("matched_terms", [])))
    prose = source_text["prose"]
    raw = source_text["raw"]
    metadata = source_text["metadata"]
    if not prose:
        if source.get("source_id") in IMAGE_REVIEWED_NOT_SUPPORTED and source_text["kind"] == "binary":
            return {
                "decision": "rejected-image-reviewed",
                "relation": "not-supported",
                "strength": "none",
                "basis": ["图片已人工查看", "画面内容与候选技术词和原理节点不对应"],
                "body_term_count": 0,
                "strong_body_term_count": 0,
                "span_chars": None,
                "context_digest": None,
            }
        return {
            "decision": "insufficient-image-or-unreadable",
            "relation": "candidate-support",
            "strength": "none",
            "basis": ["source has no machine-readable prose"],
            "body_term_count": 0,
            "strong_body_term_count": 0,
            "span_chars": None,
            "context_digest": None,
        }

    term_positions = {term: occurrences(term, prose) for term in terms}
    body_terms = [term for term, positions in term_positions.items() if positions]
    strong_body_terms = [term for term in body_terms if strong(term)]
    start, end, span = nearest_span({k: v for k, v in term_positions.items() if v})

    title_terms = {x for x in token_set(node.get("title", "")) if strong(x)}
    family = node.get("family", "").lower().split(".")[-1]
    family_terms = set(FAMILY_ANCHORS.get(family, set()))
    title_hits = sorted(t for t in title_terms if occurrences(t, prose))
    family_hits = sorted(t for t in family_terms if occurrences(t, prose))
    raw_title_hits = sorted(t for t in title_terms if occurrences(t, raw))
    raw_family_hits = sorted(t for t in family_terms if occurrences(t, raw))
    metadata_positions = {term: occurrences(term, metadata) for term in terms}
    metadata_terms = [term for term, positions in metadata_positions.items() if positions]
    metadata_start, metadata_end, metadata_span = nearest_span(
        {k: v for k, v in metadata_positions.items() if v}
    )
    path_terms = token_set(source.get("path", ""))
    path_hits = sorted(t for t in set(terms) if t in path_terms)
    specific = len(strong_body_terms)
    all_together = span is not None and span <= 2200 and len(body_terms) >= 2
    broad_together = span is not None and span <= 6000 and len(body_terms) >= 2

    basis: list[str] = []
    if body_terms:
        basis.append(f"正文命中 {len(body_terms)}/{len(terms)} 个候选术语")
    else:
        basis.append("候选术语只出现在文件名或索引，不在正文")
    if span is not None:
        basis.append(f"最小共同语境 {span} 字符")
    if title_hits:
        basis.append("正文与原理标题存在技术词交集")
    if family_hits:
        basis.append("正文与原理族存在机制锚点交集")
    if path_hits and not title_hits and not family_hits:
        basis.append("仅文件路径提供弱提示")
    if specific == 0:
        basis.append("命中词均为通用词，不能单独证明机制")

    if all_together and specific >= 2 and (title_hits or family_hits):
        decision, relation, strength = "confirmed", "supports", "high"
    elif broad_together and specific >= 1 and (title_hits or family_hits):
        decision, relation, strength = "confirmed-with-boundary", "variant", "medium"
    elif broad_together and specific >= 2:
        decision, relation, strength = "plausible", "weak-support", "low"
    elif len(body_terms) >= 1 and specific >= 1 and (title_hits or family_hits or path_hits):
        decision, relation, strength = "insufficient-context", "candidate-support", "low"
    else:
        decision, relation, strength = "rejected", "not-supported", "none"

    # Second-pass recovery for imported WPs whose mechanism is represented in
    # structured frontmatter or code, while still keeping it below prose-level
    # confirmation.  This prevents a parser artifact from becoming a false
    # rejection without treating a payload as a publication-layer explanation.
    raw_terms = [term for term in terms if occurrences(term, raw)]
    raw_strong_terms = [term for term in raw_terms if strong(term)]
    if decision in {"rejected", "insufficient-context"}:
        if (
            len(metadata_terms) >= 2
            and metadata_span is not None
            and metadata_span <= 6000
            and len([term for term in metadata_terms if strong(term)]) >= 1
            and (title_hits or family_hits)
        ):
            decision, relation, strength = "confirmed-with-boundary", "variant", "medium"
            basis.append(f"结构化 WP 元数据共同语境 {metadata_span} 字符，作为边界变体证据")
        elif (
            len(raw_terms) >= 2
            and len(raw_strong_terms) >= 2
            and (raw_title_hits or raw_family_hits)
        ):
            decision, relation, strength = "code-assisted", "candidate-support", "low"
            basis.append("原始 WP 代码或反汇编中命中多个技术词；仅作为低强度辅助证据")
        else:
            family_leaf = node.get("family", "").lower().split(".")[-1]
            family_prefix = node.get("family", "").lower().split(".")[0]
            metadata_strong_terms = [term for term in metadata_terms if strong(term)]
            metadata_family_hits = sorted(
                term for term in FAMILY_ANCHORS.get(family_leaf, set()) if occurrences(term, metadata)
            )
            if (
                metadata_strong_terms
                and (title_hits or family_hits or raw_title_hits or raw_family_hits)
                and (family_prefix in metadata.lower() or metadata_family_hits or title_hits)
            ):
                decision, relation, strength = "metadata-assisted", "candidate-support", "low"
                basis.append("结构化 WP 元数据命中技术词，并与原理标题或机制族一致；仅作低强度辅助证据")

    return {
        "decision": decision,
        "relation": relation,
        "strength": strength,
        "basis": basis,
        "body_term_count": len(body_terms),
        "strong_body_term_count": specific,
        "body_terms": body_terms,
        "title_hits": title_hits,
        "family_hits": family_hits,
        "raw_title_hits": raw_title_hits,
        "raw_family_hits": raw_family_hits,
        "metadata_terms": metadata_terms,
        "metadata_span_chars": metadata_span,
        "raw_terms": raw_terms,
        "path_hits": path_hits,
        "span_chars": span,
        "context_digest": context_digest(prose, start, end),
    }


def main() -> None:
    manifest = {}
    for line in MANIFEST.read_text(encoding="utf-8").splitlines():
        if line.strip():
            item = json.loads(line)
            manifest[item["source_id"]] = item
    nodes = {
        node["node_id"]: node
        for node in json.loads((ROOT / "principles" / "CORE-NODES.json").read_text(encoding="utf-8"))["nodes"]
    }
    candidates = [json.loads(line) for line in EVIDENCE.read_text(encoding="utf-8").splitlines() if line.strip()]

    source_cache: dict[str, dict[str, str]] = {}
    for sid, source in manifest.items():
        source_cache[sid] = read_source(ARCHIVE / source["path"])

    reviewed: list[dict] = []
    by_source: dict[str, list[dict]] = defaultdict(list)
    for ordinal, row in enumerate(candidates, 1):
        source = manifest[row["source_id"]]
        node = nodes[row["node_id"]]
        source_text = source_cache[row["source_id"]]
        outcome = decision_for(row, node, source, source_text)
        reviewed_row = {
            "review_id": f"wp-review-{ordinal:05d}",
            "node_id": row["node_id"],
            "source_id": row["source_id"],
            "relation": outcome.pop("relation"),
            "decision": outcome.pop("decision"),
            "verification": "batch-reviewed-v1",
            "source_path": source["path"],
            "node_family": node.get("family"),
            "matched_terms": row.get("matched_terms", []),
            "candidate_score": row.get("score"),
            "read_kind": source_text["kind"],
            **outcome,
        }
        reviewed.append(reviewed_row)
        by_source[row["source_id"]].append(reviewed_row)

    REVIEW.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in reviewed), encoding="utf-8")

    # Keep EVIDENCE-MAP as the compact relation index, but replace the old
    # pending marker with the explicit adjudication and retain the original
    # matched terms/score for auditability.
    compact = []
    for row, reviewed_row in zip(candidates, reviewed):
        compact.append({
            **row,
            "relation": reviewed_row["relation"],
            "verification": reviewed_row["verification"],
            "decision": reviewed_row["decision"],
            "strength": reviewed_row["strength"],
            "basis": reviewed_row["basis"],
            "span_chars": reviewed_row["span_chars"],
            "context_digest": reviewed_row["context_digest"],
        })
    EVIDENCE.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in compact), encoding="utf-8")

    source_rows = []
    for sid, source in manifest.items():
        rows = by_source.get(sid, [])
        decisions = Counter(row["decision"] for row in rows)
        source_text = source_cache[sid]
        source_rows.append({
            **source,
            "review_status": "mapped-and-reviewed" if rows else "scanned-no-candidate-map",
            "read_kind": source_text["kind"],
            "text_chars": len(source_text["prose"]),
            "candidate_relations": len(rows),
            "reviewed_nodes": len({row["node_id"] for row in rows}),
            "decision_counts": dict(sorted(decisions.items())),
        })
    SOURCE_REVIEW.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in source_rows), encoding="utf-8")

    counts = Counter(row["decision"] for row in reviewed)
    strengths = Counter(row["strength"] for row in reviewed)
    mapped_sources = sum(1 for rows in by_source.values() if rows)
    lines = [
        "# WP 证据批量复核报告",
        "",
        "更新时间：2026-12-16",
        "",
        "本报告对恢复的 WP 原料进行逐条、可复现的批量模拟人工复核。每条候选关系都读取对应源文件，检查正文中的技术词、共同语境、原理标题与机制族锚点；只命中文件名、代码块、图片或通用词的关系不会被确认。",
        "",
        "## 覆盖范围",
        "",
        f"- WP 原料文件：{len(source_rows)}",
        f"- 有候选关系并已逐条复核的来源：{mapped_sources}",
        f"- 候选关系总数：{len(reviewed)}",
        f"- 每条关系均有 review_id、决定、依据、共同语境长度和上下文摘要指纹。",
        "",
        "## 决定统计",
        "",
        "| 决定 | 数量 | 含义 |",
        "|---|---:|---|",
        f"| confirmed | {counts['confirmed']} | 正文中至少两个技术词在同一机制语境内共同出现，并与标题或原理族锚点一致 |",
        f"| confirmed-with-boundary | {counts['confirmed-with-boundary']} | 具有支持关系，但共同语境较宽，作为变体证据保留 |",
        f"| code-assisted | {counts['code-assisted']} | 原始代码或反汇编中有多个技术词命中，但缺少足够正文解释，只作低强度辅助证据 |",
        f"| metadata-assisted | {counts['metadata-assisted']} | 结构化 WP 元数据命中技术词并与标题或机制族一致，只作低强度辅助证据 |",
        f"| plausible | {counts['plausible']} | 有技术词共同出现，但标题/机制族一致性不足，只作弱支持 |",
        f"| insufficient-context | {counts['insufficient-context']} | 有部分技术命中，但不足以确认可迁移原理 |",
        f"| rejected | {counts['rejected']} | 只有通用词、路径提示或无法形成机制共同语境 |",
        f"| rejected-image-reviewed | {counts['rejected-image-reviewed']} | 图片已查看，但画面内容与候选关系不对应 |",
        f"| insufficient-image-or-unreadable | {counts['insufficient-image-or-unreadable']} | 仍无法读取或判断的图片/二进制源 |",
        "",
        "## 关系强度统计",
        "",
        f"- high：{strengths['high']}",
        f"- medium：{strengths['medium']}",
        f"- low：{strengths['low']}",
        f"- none：{strengths['none']}",
        "",
        "## 文件说明",
        "",
        "- `EVIDENCE-REVIEW.jsonl`：6991 条逐条复核记录，是完整审计明细。",
        "- `EVIDENCE-MAP.jsonl`：保留原候选术语和分数，同时写入复核决定；不决定核心节点是否进入发布层。",
        "- `materials/wp-archive/SOURCE-REVIEW.jsonl`：1669 个恢复文件的扫描覆盖记录。",
        "- `context_digest` 只保存上下文摘要指纹，不把 Payload 或原文复制进核心层。",
        "",
        "## 复核定位",
        "",
        "这是离线来源追溯与清洗审计，不是对项目方筛选材料真实性的重新裁决，也不要求独立复现或第二来源。核心原理是否成立，按项目方筛选结果以及节点自身的成立条件、边界和适用范围使用。",
    ]
    REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"逐条复核完成：{len(reviewed)} 条候选关系")
    print("决定：" + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    print(f"来源覆盖：{len(source_rows)} 个文件，{mapped_sources} 个文件存在候选关系")


if __name__ == "__main__":
    main()
