#!/usr/bin/env python3
"""Integrity checks for the principle-only knowledge base."""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRINCIPLES = ROOT / "principles"


def fail(message: str) -> None:
    raise SystemExit(f"✗ {message}")


def main() -> None:
    core = json.loads((PRINCIPLES / "CORE-NODES.json").read_text(encoding="utf-8"))
    nodes = core.get("nodes", [])
    if core.get("count") != len(nodes):
        fail("CORE-NODES.json count 不一致")
    if len({n.get("node_id") for n in nodes}) != len(nodes):
        fail("node_id 重复")
    if len({n.get("title") for n in nodes}) != len(nodes):
        fail("原理标题重复")
    for node in nodes:
        if re.search(r"(?i)CTF|WriteUp|\bWP\b|Polaris|Arr3stY0u|Mini-Venom|Chamd5|F1ux|比赛|赛事|战队|题解|工具|脚本|截图", node.get("title", "")):
            fail(f"原理标题仍包含来源或工具噪声：{node.get('title')}")
        machine_required = {
            "ontology", "preconditions", "observables", "invariants", "mechanism",
            "derivation_steps", "failure_modes", "applicable_when",
            "not_applicable_when", "retrieval_summary",
        }
        missing = sorted(field for field in machine_required if field not in node)
        if missing:
            fail(f"节点缺少机器语义字段：{node.get('node_id')} / {', '.join(missing)}")
        ontology = node.get("ontology") or {}
        if ontology.get("family") != node.get("family") or ontology.get("level") != "mechanism":
            fail(f"节点 ontology 与发布族不一致：{node.get('node_id')}")
        if not ontology.get("aliases") or not node.get("observables") or not node.get("invariants"):
            fail(f"节点机器语义字段为空：{node.get('node_id')}")
    required = {"案例范围", "成立条件", "原理", "证据与推导", "适用范围"}
    md = (PRINCIPLES / "CORE-NODES.md").read_text(encoding="utf-8")
    if len(re.findall(r"^## principle-", md, re.M)) != len(nodes):
        fail("Markdown 节点数不一致")
    for section in required:
        if len(re.findall(r"^### " + re.escape(section) + r"$", md, re.M)) != len(nodes):
            fail(f"缺少统一章节：{section}")

    jsonl = (PRINCIPLES / "CORE-NODES.jsonl").read_text(encoding="utf-8").splitlines()
    if len(jsonl) != len(nodes):
        fail("CORE-NODES.jsonl 行数不一致")
    for expected, line in zip(nodes, jsonl):
        if json.loads(line).get("node_id") != expected.get("node_id"):
            fail("JSONL 顺序与 JSON 不一致")

    index = json.loads((PRINCIPLES / "RETRIEVAL-INDEX.json").read_text(encoding="utf-8"))
    if index.get("count") != len(nodes) or len(index.get("nodes", {})) != len(nodes):
        fail("RETRIEVAL-INDEX.json 数量不一致")
    if index.get("schema_version", 0) < 4:
        fail("RETRIEVAL-INDEX.json 未升级到字段感知结构")
    if index.get("retrieval_mode") != "field-aware-lexical" or not index.get("ranking"):
        fail("RETRIEVAL-INDEX.json 缺少可解释的检索模式或权重")
    if any("field_terms" not in item for item in index.get("nodes", {}).values()):
        fail("RETRIEVAL-INDEX.json 缺少字段级检索词")
    graph = json.loads((PRINCIPLES / "PRINCIPLE-GRAPH.json").read_text(encoding="utf-8"))
    if graph.get("count") != len(nodes):
        fail("PRINCIPLE-GRAPH.json 数量不一致")
    if graph.get("schema_version", 1) >= 2:
        node_ids = {node.get("node_id") for node in nodes}
        allowed_relations = {"prerequisite", "causal", "variant", "specializes"}
        edges = graph.get("edges", [])
        if any(edge.get("from") not in node_ids or edge.get("to") not in node_ids for edge in edges):
            fail("关系图包含不存在的节点端点")
        if any(edge.get("type") not in allowed_relations for edge in edges):
            fail("关系图包含未知关系类型")
        if sum(graph.get("relation_counts", {}).values()) != len(edges):
            fail("关系图 relation_counts 与 edges 数量不一致")
        if graph.get("schema_version", 1) >= 3 and "specializes" not in graph.get("edge_semantics", {}):
            fail("关系图 schema v3 缺少 specializes 语义")
        by_type_counts = {key: len(value) for key, value in graph.get("by_type", {}).items()}
        if by_type_counts != graph.get("relation_counts", {}):
            fail("关系图 by_type 与 relation_counts 数量不一致")

    manifest_path = ROOT / "materials" / "wp-archive" / "SOURCE-MANIFEST.jsonl"
    evidence_path = PRINCIPLES / "EVIDENCE-MAP.jsonl"
    review_path = PRINCIPLES / "EVIDENCE-REVIEW.jsonl"
    source_review_path = ROOT / "materials" / "wp-archive" / "SOURCE-REVIEW.jsonl"
    if manifest_path.exists() and evidence_path.exists():
        manifest = [json.loads(line) for line in manifest_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        source_ids = {item.get("source_id") for item in manifest}
        if len(source_ids) != len(manifest):
            fail("WP 来源清单 source_id 重复")
        node_ids = {item.get("node_id") for item in nodes}
        evidence = [json.loads(line) for line in evidence_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        if any(item.get("source_id") not in source_ids for item in evidence):
            fail("证据映射引用不存在的 WP 来源")
        if any(item.get("node_id") not in node_ids for item in evidence):
            fail("证据映射引用不存在的原理节点")
        if any(item.get("verification") == "pending-manual-review" for item in evidence):
            fail("证据映射仍有未复核关系")
        if review_path.exists():
            reviews = [json.loads(line) for line in review_path.read_text(encoding="utf-8").splitlines() if line.strip()]
            if len(reviews) != len(evidence):
                fail("证据复核明细与证据映射数量不一致")
            if len({item.get("review_id") for item in reviews}) != len(reviews):
                fail("证据复核 review_id 重复")
            evidence_keys = {(item.get("node_id"), item.get("source_id")) for item in evidence}
            review_keys = {(item.get("node_id"), item.get("source_id")) for item in reviews}
            if evidence_keys != review_keys:
                fail("证据复核明细与证据映射的节点/来源关系不一致")
            allowed = {"confirmed", "confirmed-with-boundary", "code-assisted", "metadata-assisted", "plausible", "insufficient-context", "rejected", "rejected-image-reviewed", "insufficient-image-or-unreadable"}
            if any(item.get("decision") not in allowed for item in reviews):
                fail("证据复核存在未知决定")
        if source_review_path.exists():
            source_reviews = [json.loads(line) for line in source_review_path.read_text(encoding="utf-8").splitlines() if line.strip()]
            if len(source_reviews) != len(manifest):
                fail("WP 来源复核覆盖数量与来源清单不一致")
            if {item.get("source_id") for item in source_reviews} != source_ids:
                fail("WP 来源复核覆盖的 source_id 不完整")

    forbidden = [
        r"CTF大赛WP集合|WP汇总|CTF常用脚本及工具|PAYLOAD-CHEATSHEET",
        r"(?i)flag\{|https?://|p64\(|fmtstr_payload|password=|token=|secret=",
    ]
    for pattern in forbidden:
        if re.search(pattern, md):
            fail(f"核心正文包含被禁止内容：{pattern}")

    spec = importlib.util.spec_from_file_location("des_mcp", ROOT / "mcp" / "server.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    health = module.health() if hasattr(module, "health") else module._health_impl()
    if health.get("nodes") != len(nodes):
        fail("MCP 节点数不一致")
    if health.get("retrieval_mode") != "field-aware-lexical":
        fail("MCP 未启用字段感知检索")
    search = module._search_impl("RSA 部分泄露", limit=3)
    if not search.get("results"):
        fail("MCP 检索无结果")

    print(f"✓ 核心节点：{len(nodes)}")
    print(f"✓ 原理族：{len(index.get('families', {}))}")
    print(f"✓ 检索词：{len(index.get('terms', {}))}")
    if manifest_path.exists() and evidence_path.exists():
        print(f"✓ WP 来源清单与证据关系：{len(manifest)} / {len(evidence)}")
        if review_path.exists() and source_review_path.exists():
            print(f"✓ WP 逐条复核：{len(reviews)} 条关系 / {len(source_reviews)} 个来源")
    print("✓ JSON、JSONL、倒排索引、关系图、MCP 检索全部通过")


if __name__ == "__main__":
    main()
