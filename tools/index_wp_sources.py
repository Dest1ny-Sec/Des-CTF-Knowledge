#!/usr/bin/env python3
"""Build an offline source manifest and conservative principle evidence map.

The restored WP corpus is an evidence layer only.  It is not loaded by MCP and
is never copied into the principle正文.  The map deliberately records
candidate support for offline traceability, not a publication-layer gate.  The
project's screened corpus is normalized by the publication pass independently
of whether every source has a one-to-one node relation.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / "materials" / "wp-archive" / "legacy-1.0.0"
OUT = ROOT / "materials" / "wp-archive"
MANIFEST = OUT / "SOURCE-MANIFEST.jsonl"
EVIDENCE = ROOT / "principles" / "EVIDENCE-MAP.jsonl"
CORE = ROOT / "principles" / "CORE-NODES.json"

STOP = {
    "原理", "案例", "范围", "成立", "条件", "适用", "证据", "推导", "题目", "题解", "writeup", "wp",
    "ctf", "flag", "the", "and", "with", "from", "this", "that", "使用", "通过", "发现", "进行", "一个",
    "可以", "需要", "结果", "输入", "参数", "函数", "调用", "文件", "数据", "实现", "安全", "攻击",
}


def token_set(text: str) -> set[str]:
    text = text.lower()
    out = set(re.findall(r"[a-z][a-z0-9_.+#-]{2,}", text))
    for segment in re.findall(r"[\u4e00-\u9fff]+", text):
        out.update(segment[i:i + 2] for i in range(len(segment) - 1))
    return {x for x in out if len(x) > 1 and x not in STOP}


def source_id(path: Path) -> str:
    digest = hashlib.sha1(path.relative_to(ARCHIVE).as_posix().encode("utf-8")).hexdigest()[:12]
    return f"wp-{digest}"


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    sources: list[dict] = []
    source_terms: dict[str, set[str]] = {}
    for path in sorted(ARCHIVE.rglob("*")):
        if not path.is_file() or path.name == ".DS_Store":
            continue
        rel = path.relative_to(ARCHIVE).as_posix()
        data = path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            text = data.decode("utf-8", errors="replace")
        sid = source_id(path)
        terms = token_set(path.stem + "\n" + text[:400_000])
        source_terms[sid] = terms
        year_match = re.search(r"20(?:2[0-9])", rel)
        sources.append({
            "source_id": sid,
            "path": rel,
            "format": path.suffix.lower().lstrip(".") or "file",
            "bytes": len(data),
            "sha256": digest,
            "year_hint": year_match.group(0) if year_match else None,
            "layer": "offline-evidence",
            "status": "candidate",
        })
    MANIFEST.write_text("".join(json.dumps(x, ensure_ascii=False) + "\n" for x in sources), encoding="utf-8")

    nodes = json.loads(CORE.read_text(encoding="utf-8"))["nodes"]
    inverted: dict[str, set[str]] = defaultdict(set)
    for sid, terms in source_terms.items():
        for term in terms:
            inverted[term].add(sid)
    rows: list[dict] = []
    for node in nodes:
        terms = token_set(" ".join([
            node.get("title", ""), node.get("family", ""), node.get("explanation", "")
        ]))
        # Only retain distinctive technical terms; generic Chinese bigrams are
        # useful for retrieval but too noisy for evidence mapping.
        strong = {t for t in terms if re.search(r"[a-z]", t) or len(t) >= 3}
        candidates: dict[str, set[str]] = defaultdict(set)
        for term in strong:
            for sid in inverted.get(term, ()):
                candidates[sid].add(term)
        ranked = sorted(candidates.items(), key=lambda x: (-len(x[1]), x[0]))
        for sid, matched in ranked[:5]:
            score = min(1.0, len(matched) / max(1, min(len(strong), 8)))
            if len(matched) < 2 or score < 0.25:
                continue
            rows.append({
                "node_id": node["node_id"],
                "source_id": sid,
                "relation": "candidate-support",
                "matched_terms": sorted(matched)[:12],
                "score": round(score, 3),
                "verification": "pending-manual-review",
            })
    EVIDENCE.write_text("".join(json.dumps(x, ensure_ascii=False) + "\n" for x in rows), encoding="utf-8")
    print(f"WP 来源清单：{len(sources)} 个文件")
    print(f"候选证据映射：{len(rows)} 条（未自动提升置信度）")


if __name__ == "__main__":
    main()
