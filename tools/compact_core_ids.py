#!/usr/bin/env python3
"""Compact principle IDs after removing an accidental duplicate intake batch."""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "principles" / "CORE-NODES.json"
INTAKE = ROOT / "materials" / "2026-wp-intake" / "PRINCIPLES.json"


def canonical_title(value: str) -> str:
    text = str(value or "").strip()
    text = re.sub(r"（[^）]*分支(?:-[^）]+)?）$", "", text)
    text = text.replace("题目", "目标实现").replace("赛事", "评测")
    return re.sub(r"\s+", "", text)


def main() -> None:
    data = json.loads(CORE.read_text(encoding="utf-8"))
    nodes = data.get("nodes", [])
    intake_keys = {
        (item.get("family", ""), canonical_title(item.get("title", "")))
        for item in json.loads(INTAKE.read_text(encoding="utf-8"))
    }
    seen = set()
    kept = []
    removed = []
    for node in nodes:
        key = (node.get("family", ""), canonical_title(node.get("title", "")))
        # Only collapse duplicates that came from the managed 2026 intake;
        # unrelated historical nodes remain untouched.
        if key in intake_keys and key in seen:
            removed.append(node.get("node_id"))
            continue
        seen.add(key)
        kept.append(node)
    nodes = kept
    mapping = {}
    for index, node in enumerate(nodes, 1):
        old = node.get("node_id")
        new = f"principle-{index:04d}"
        if old != new:
            mapping[old] = new
        node["node_id"] = new
    CORE.write_text(json.dumps({"count": len(nodes), "nodes": nodes}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # Existing evidence maps only refer to the pre-existing range, but update
    # any future trace rows as well so the operation remains safe to repeat.
    for relative in ("principles/EVIDENCE-MAP.jsonl", "principles/EVIDENCE-REVIEW.jsonl"):
        path = ROOT / relative
        if not path.exists():
            continue
        rows = []
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            if row.get("node_id") in mapping:
                row["node_id"] = mapping[row["node_id"]]
            rows.append(json.dumps(row, ensure_ascii=False))
        path.write_text("\n".join(rows) + ("\n" if rows else ""), encoding="utf-8")
    print(f"核心节点 ID 已压缩：{len(nodes)} 个节点，修正 {len(mapping)} 个 ID，移除增量重复 {len(removed)} 个")


if __name__ == "__main__":
    main()
