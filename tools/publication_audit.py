#!/usr/bin/env python3
"""Audit the generated publication layer without changing repository files."""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRINCIPLES = ROOT / "principles"
NOISE = {
    "tool": re.compile(
        r"(?i)(?<![A-Za-z0-9_])(?:burp|frida|gdb|ida|githack|gdbserver|pwntools|"
        r"sqlmap|requests|docker|resource hacker|hackbar|proxifier|ptrace|"
        r"mprotect|execve|sigreturnframe|srop)(?![A-Za-z0-9_])"
    ),
    "source": re.compile(r"(?i)\b(?:source|writeup|payload)\b"),
    "contest": re.compile(r"比赛|赛事|战队|题解|题目|旗标"),
    "code": re.compile(r"(?i)\b(?:p64|fmtstr_payload|setcontext|system)\b"),
}


def field_text(node: dict) -> str:
    ontology = node.get("ontology", {}) or {}
    values = [
        node.get(key, "")
        for key in ("title", "scope", "conditions", "explanation", "evidence", "derivation", "applicability",
                    "observables", "invariants", "failure_modes", "not_applicable_when", "retrieval_summary")
    ]
    values.append(ontology.get("aliases", []))
    return " ".join(str(value) for value in values)


def unique_count(nodes: list[dict], key: str) -> int:
    values = []
    for node in nodes:
        value = node.get(key, "")
        values.append(json.dumps(value, ensure_ascii=False, sort_keys=True) if isinstance(value, (dict, list)) else str(value))
    return len(set(values))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args()

    core = json.loads((PRINCIPLES / "CORE-NODES.json").read_text(encoding="utf-8"))
    nodes = core["nodes"]
    index = json.loads((PRINCIPLES / "RETRIEVAL-INDEX.json").read_text(encoding="utf-8"))
    graph = json.loads((PRINCIPLES / "PRINCIPLE-GRAPH.json").read_text(encoding="utf-8"))
    titles = Counter(node.get("title", "") for node in nodes)
    confidence = Counter(node.get("confidence", "unknown") for node in nodes)
    families = Counter(node.get("family", "") for node in nodes)
    noise = Counter()
    for node in nodes:
        text = field_text(node)
        for name, pattern in NOISE.items():
            if name == "contest" and str(node.get("family", "")).startswith("ctf."):
                continue
            if pattern.search(text):
                noise[name] += 1
    decisions = Counter()
    review_path = PRINCIPLES / "EVIDENCE-REVIEW.jsonl"
    if review_path.exists():
        for line in review_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                decisions[json.loads(line).get("decision", "unknown")] += 1

    report = {
        "nodes": len(nodes),
        "families": len(families),
        "general_boundary": families.get("general.boundary", 0),
        "retrieval_terms": len(index.get("terms", {})),
        "duplicate_titles": sum(count - 1 for count in titles.values() if count > 1),
        "curation_status": dict(sorted(confidence.items())),
        "unique_fields": {key: unique_count(nodes, key) for key in ("conditions", "evidence", "derivation", "applicability", "explanation")},
        "machine_fields": {
            key: sum(1 for node in nodes if node.get(key))
            for key in ("ontology", "observables", "invariants", "failure_modes", "not_applicable_when", "retrieval_summary")
        },
        "retrieval": {
            "schema_version": index.get("schema_version"),
            "field_aware_nodes": sum(1 for item in index.get("nodes", {}).values() if item.get("field_terms")),
        },
        "noise_hits": dict(noise),
        "graph": {
            "schema_version": graph.get("schema_version"),
            "edges": len(graph.get("edges", [])),
            "relation_counts": graph.get("relation_counts", {}),
        },
        "evidence_decisions": dict(sorted(decisions.items())),
    }
    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return
    print(f"节点：{report['nodes']}；原理族：{report['families']}；检索词：{report['retrieval_terms']}")
    print(f"general.boundary：{report['general_boundary']}；标题重复：{report['duplicate_titles']}")
    print("整理状态：" + ", ".join(f"{key}={value}" for key, value in report["curation_status"].items()))
    print("字段唯一值：" + ", ".join(f"{key}={value}" for key, value in report["unique_fields"].items()))
    print("噪声命中：" + (", ".join(f"{key}={value}" for key, value in report["noise_hits"].items()) or "0"))
    print("关系图：" + f"schema={report['graph']['schema_version']}；边={report['graph']['edges']}；类型={report['graph']['relation_counts']}")
    print("证据决定：" + ", ".join(f"{key}={value}" for key, value in report["evidence_decisions"].items()))


if __name__ == "__main__":
    main()
