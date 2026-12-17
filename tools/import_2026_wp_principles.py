#!/usr/bin/env python3
"""Merge curated 2026 CTF mechanism summaries into the publication layer.

The intake file contains short, original abstractions rather than copied WP
text.  Source URLs and event names stay in the ledger; the core node keeps only
the transferable mechanism contract.
"""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "principles" / "CORE-NODES.json"
INTAKE = ROOT / "materials" / "2026-wp-intake" / "PRINCIPLES.json"
REFINE = ROOT / "tools" / "refine_publication.py"


def next_id(nodes: list[dict]) -> int:
    values = []
    for node in nodes:
        try:
            values.append(int(str(node.get("node_id", "")).rsplit("-", 1)[-1]))
        except ValueError:
            continue
    return max(values or [0]) + 1


def canonical_title(value: str) -> str:
    """Match an intake title after publication-only branch labels are added."""
    text = str(value or "").strip()
    text = re.sub(r"（[^）]*分支(?:-[^）]+)?）$", "", text)
    # Publication sanitisation deliberately removes challenge vocabulary from
    # titles.  Apply the same neutral replacements when comparing intake.
    text = text.replace("题目", "目标实现").replace("赛事", "评测")
    text = re.sub(r"\s+", "", text)
    return text


def main() -> None:
    data = json.loads(CORE.read_text(encoding="utf-8"))
    nodes = data.get("nodes", [])
    intake = json.loads(INTAKE.read_text(encoding="utf-8"))
    existing = {(node.get("family", ""), canonical_title(node.get("title", ""))) for node in nodes}
    ordinal = next_id(nodes)
    added = 0
    for item in intake:
        family = str(item["family"])
        title = str(item["title"])
        if (family, canonical_title(title)) in existing:
            continue
        node = {
            "title": title,
            "family": family,
            "scope": item["scope"],
            "conditions": list(item["conditions"]),
            "explanation": item["explanation"],
            "evidence": item["evidence"],
            "support": len(item.get("sources", [])),
            "node_id": f"principle-{ordinal:04d}",
            "derivation": item["derivation"],
            "applicability": item["applicability"],
            "confidence": "curated",
        }
        nodes.append(node)
        existing.add((family, canonical_title(title)))
        ordinal += 1
        added += 1

    CORE.write_text(json.dumps({"count": len(nodes), "nodes": nodes}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    spec = importlib.util.spec_from_file_location("refine_publication", REFINE)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    module.render_markdown(nodes)
    print(f"2026 原理增量导入完成：新增 {added} 个节点；当前共 {len(nodes)} 个节点")


if __name__ == "__main__":
    main()
