#!/usr/bin/env python3
"""MCP gateway for the principle-only Des-CTF knowledge base.

The server intentionally exposes no WP, payload, script or source-file
endpoint.  Retrieval is performed against the compact inverted index and the
principle JSONL store.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INDEX_PATH = ROOT / "principles" / "RETRIEVAL-INDEX.json"
JSONL_PATH = ROOT / "principles" / "CORE-NODES.jsonl"
GRAPH_PATH = ROOT / "principles" / "PRINCIPLE-GRAPH.json"

STOP = {
    "案例", "范围", "成立", "条件", "原理", "证据", "推导", "适用", "输入",
    "处理", "结果", "机制", "关系", "状态", "可以", "需要", "通过", "进行",
    "这个", "那个", "以及", "如果", "否则", "其中", "之后", "然后", "一个",
    "the", "and", "with", "from", "into", "this", "that", "using", "具体",
    "参数", "固定值", "材料", "题目", "构造", "source", "payload", "wp",
}


def _tokens(value: str) -> set[str]:
    text = str(value or "").lower()
    out = set(re.findall(r"[a-z][a-z0-9_+#.-]{1,}", text))
    for seg in re.findall(r"[\u4e00-\u9fff]+", text):
        if len(seg) <= 6 and seg not in STOP:
            out.add(seg)
        out.update(seg[i:i + 2] for i in range(len(seg) - 1))
    return {x for x in out if len(x) > 1 and x not in STOP}


def _as_list(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value if str(item).strip()]
    return [str(value)] if str(value).strip() else []


def _phrase(value: str) -> str:
    """Normalize a query/field for a small deterministic phrase boost."""
    return re.sub(r"[\s\u3000,，。；;：:、/\\|()（）\[\]{}]", "", str(value or "").lower())


def _load() -> tuple[dict, list[dict], dict]:
    index = json.loads(INDEX_PATH.read_text(encoding="utf-8"))
    nodes = [json.loads(line) for line in JSONL_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
    graph = json.loads(GRAPH_PATH.read_text(encoding="utf-8"))
    if index.get("count") != len(nodes):
        raise RuntimeError("核心索引与 JSONL 数量不一致")
    return index, nodes, graph


INDEX, NODES, GRAPH = _load()
BY_ID = {node["node_id"]: node for node in NODES}
TITLE_TOKENS = {node["node_id"]: _tokens(node["title"]) for node in NODES}


def _search_impl(query: str, family: str = "", limit: int = 8) -> dict:
    q_tokens = _tokens(query)
    if not q_tokens:
        return {"query": query, "count": 0, "results": [], "hint": "请输入机制、条件或技术关键词"}
    candidates = set()
    for token in q_tokens:
        candidates.update(INDEX.get("terms", {}).get(token, []))
    if family:
        candidates &= set(INDEX.get("families", {}).get(family, []))
    scored = []
    q_phrase = _phrase(query)
    field_weights = INDEX.get("ranking", {
        "title": 5.0,
        "aliases": 3.5,
        "summary": 4.0,
        "observables": 3.0,
        "invariants": 2.8,
        "conditions": 2.0,
        "failure_modes": 1.7,
        "applicability": 1.2,
    })
    for node_id in candidates:
        node = BY_ID[node_id]
        entry = INDEX["nodes"][node_id]
        field_terms = entry.get("field_terms", {})
        if not field_terms:
            field_terms = {"title": sorted(TITLE_TOKENS[node_id]), "summary": entry.get("keywords", [])}
        field_hits = {
            field: sorted(q_tokens & set(terms))
            for field, terms in field_terms.items()
            if q_tokens & set(terms)
        }
        score = sum(len(hits) * field_weights.get(field, 0.8) for field, hits in field_hits.items())
        coverage = len(set().union(*(set(v) for v in field_hits.values()))) / max(len(q_tokens), 1)
        score += coverage * 2.5
        phrase_fields = []
        if len(q_phrase) >= 4:
            field_texts = {
                "title": node.get("title", ""),
                "summary": node.get("retrieval_summary", ""),
                "conditions": node.get("conditions", []),
                "observables": node.get("observables", []),
                "invariants": node.get("invariants", []),
                "failure_modes": node.get("failure_modes", []),
                "applicability": node.get("applicability", ""),
            }
            for field, value in field_texts.items():
                if q_phrase in _phrase(" ".join(_as_list(value))):
                    phrase_fields.append(field)
            if phrase_fields:
                score += 4.0 + min(2.0, len(phrase_fields) * 0.5)
        if phrase_fields:
            field_hits["phrase_match"] = phrase_fields
        scored.append((score, node, field_hits))
    scored.sort(key=lambda item: (-item[0], item[1]["node_id"]))
    results = []
    for score, node, field_hits in scored[: max(1, min(int(limit), 50))]:
        results.append({
            "node_id": node["node_id"],
            "title": node["title"],
            "family": node["family"],
            "score": round(score, 3),
            "conditions": node.get("conditions", []),
            "explanation": node.get("explanation", ""),
            "applicability": node.get("applicability", ""),
            "observables": node.get("observables", []),
            "invariants": node.get("invariants", []),
            "failure_modes": node.get("failure_modes", []),
            "not_applicable_when": node.get("not_applicable_when", []),
            "matched_fields": field_hits,
            "retrieval_mode": "field-aware-lexical",
        })
    return {
        "query": query,
        "family": family or None,
        "count": len(results),
        "retrieval_mode": "field-aware-lexical",
        "results": results,
    }


def _read_node_impl(node_id: str) -> dict:
    node = BY_ID.get(node_id)
    if node is None:
        return {"error": f"未找到原理节点: {node_id}"}
    return node


def _related_impl(node_id: str, limit: int = 6, relation_type: str = "") -> dict:
    if node_id not in BY_ID:
        return {"error": f"未找到原理节点: {node_id}"}
    cap = max(1, min(int(limit), 20))
    ids = [] if relation_type else GRAPH.get("related", {}).get(node_id, [])[:cap]
    typed = [
        edge for edge in GRAPH.get("edges", [])
        if edge.get("from") == node_id and (not relation_type or edge.get("type") == relation_type)
    ][:cap]
    return {
        "node_id": node_id,
        "relation_type": relation_type or None,
        "related": [
            {"node_id": other, "title": BY_ID[other]["title"], "family": BY_ID[other]["family"]}
            for other in ids if other in BY_ID
        ],
        "relations": [
            {
                "type": edge.get("type"),
                "node_id": edge.get("to"),
                "title": BY_ID[edge.get("to")]["title"],
                "family": BY_ID[edge.get("to")]["family"],
                "weight": edge.get("weight"),
                "reason": edge.get("reason"),
            }
            for edge in typed if edge.get("to") in BY_ID
        ],
    }


def _families_impl() -> dict:
    return {
        "count": len(INDEX.get("families", {})),
        "families": [
            {"family": name, "count": len(ids)}
            for name, ids in INDEX.get("families", {}).items()
        ],
    }


def _health_impl() -> dict:
    return {
        "status": "ok",
        "schema_version": INDEX.get("schema_version"),
        "graph_schema_version": GRAPH.get("schema_version"),
        "nodes": len(NODES),
        "families": len(INDEX.get("families", {})),
        "retrieval_mode": "field-aware-lexical",
        "relation_counts": GRAPH.get("relation_counts", {}),
    }


try:
    from mcp.server.fastmcp import FastMCP
except ImportError:  # pragma: no cover - permits local self-check without SDK
    FastMCP = None


if FastMCP is not None:
    mcp = FastMCP("des-ctf-principles")

    @mcp.tool()
    def search(query: str, family: str = "", limit: int = 8) -> dict:
        """Search portable principles by mechanism, condition or technology."""
        return _search_impl(query, family, limit)

    @mcp.tool()
    def read_principle(node_id: str) -> dict:
        """Read one complete principle node."""
        return _read_node_impl(node_id)

    @mcp.tool()
    def related_principles(node_id: str, limit: int = 6, relation_type: str = "") -> dict:
        """Return neighbours plus typed prerequisite/causal/variant/specialisation edges."""
        return _related_impl(node_id, limit, relation_type)

    @mcp.tool()
    def list_families() -> dict:
        """List mechanism families and their node counts."""
        return _families_impl()

    @mcp.tool()
    def health() -> dict:
        """Return the core corpus version and retrieval-layer status."""
        return _health_impl()

    if __name__ == "__main__":
        mcp.run()
