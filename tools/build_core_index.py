#!/usr/bin/env python3
"""Build the compact retrieval layer from the principle-only corpus."""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
JSON_PATH = ROOT / "principles" / "CORE-NODES.json"
JSONL_PATH = ROOT / "principles" / "CORE-NODES.jsonl"
INDEX_PATH = ROOT / "principles" / "RETRIEVAL-INDEX.json"
GRAPH_PATH = ROOT / "principles" / "PRINCIPLE-GRAPH.json"

STOP = {
    "案例", "范围", "成立", "条件", "原理", "证据", "推导", "适用", "输入",
    "处理", "结果", "机制", "关系", "状态", "可以", "需要", "通过", "进行",
    "这个", "那个", "以及", "如果", "否则", "其中", "之后", "然后", "一个",
    "the", "and", "with", "from", "into", "this", "that", "using", "具体",
    "参数", "固定值", "材料", "题目", "构造", "source", "payload", "wp",
}

# These lexicons are deliberately small and conservative.  The graph is a
# navigation aid, not a proof engine: an edge is useful when it suggests the
# next principle to read, while the node's own conditions remain authoritative.
PREREQUISITE_WORDS = (
    "识别", "发现", "解析", "建立", "初始化", "获取", "提取", "验证", "定位",
    "观测", "指纹", "前置", "输入", "密钥", "身份", "权限", "配置", "状态",
)
DOWNSTREAM_WORDS = (
    "绕过", "利用", "控制", "执行", "升级", "泄露", "写入", "读取", "转移",
    "拼接", "链", "构造", "预测", "重建", "突破", "注入", "逃逸", "提权",
    "串", "跨层", "覆盖", "错位", "变成", "转成", "形成", "导致", "造成",
)
CAUSAL_WORDS = (
    "导致", "造成", "转成", "升级", "串成", "形成", "依赖", "前置", "从而",
    "使", "覆盖", "错位", "泄露", "绕过", "跨层", "链",
)


def title_tokens(value: str) -> set[str]:
    """Specific title tokens used for typed edges (less noisy than full text)."""
    return {item for item in tokens(value) if len(item) >= 2 and item not in STOP}


def has_any(value: str, words: tuple[str, ...]) -> bool:
    return any(word in value for word in words)


def tokens(value: str) -> set[str]:
    text = str(value or "").lower()
    out = set(re.findall(r"[a-z][a-z0-9_+#.-]{1,}", text))
    for seg in re.findall(r"[\u4e00-\u9fff]+", text):
        if len(seg) <= 6 and seg not in STOP:
            out.add(seg)
        out.update(seg[i:i + 2] for i in range(len(seg) - 1))
    return {x for x in out if len(x) > 1 and x not in STOP}


def node_text(node: dict) -> str:
    ontology = node.get("ontology", {}) or {}
    values = [node.get("title"), node.get("family"), node.get("explanation")]
    values += [ontology.get("domain"), ontology.get("family"), ontology.get("aliases", [])]
    values += node.get("conditions", []) or []
    values += [node.get("scope"), node.get("derivation"), node.get("applicability")]
    values += [node.get("retrieval_summary"), node.get("mechanism")]
    for key in ("preconditions", "observables", "invariants", "derivation_steps", "failure_modes", "applicable_when", "not_applicable_when"):
        values += node.get(key, []) or []
    return " ".join(str(x) for x in values if x)


def field_values(node: dict) -> dict[str, list[str]]:
    ontology = node.get("ontology", {}) or {}
    def as_list(value) -> list[str]:
        if value is None:
            return []
        if isinstance(value, list):
            return [str(item) for item in value if str(item).strip()]
        return [str(value)] if str(value).strip() else []
    return {
        "title": as_list(node.get("title")),
        "family": as_list(node.get("family")),
        "aliases": as_list(ontology.get("aliases")),
        "summary": as_list(node.get("retrieval_summary")),
        "conditions": as_list(node.get("preconditions", node.get("conditions"))),
        "observables": as_list(node.get("observables")),
        "invariants": as_list(node.get("invariants")),
        "failure_modes": as_list(node.get("failure_modes")),
        "applicability": as_list(node.get("applicable_when", node.get("applicability"))),
    }


def build(check: bool = False) -> None:
    data = json.loads(JSON_PATH.read_text(encoding="utf-8"))
    nodes = data.get("nodes", [])
    if data.get("count") != len(nodes):
        raise SystemExit("CORE-NODES.json count 与 nodes 长度不一致")

    lines = [json.dumps(node, ensure_ascii=False, separators=(",", ":")) for node in nodes]
    index = {
        "schema_version": 4,
        "retrieval_mode": "field-aware-lexical",
        "ranking": {
            "title": 5.0,
            "aliases": 3.5,
            "summary": 4.0,
            "observables": 3.0,
            "invariants": 2.8,
            "conditions": 2.0,
            "failure_modes": 1.7,
            "applicability": 1.2,
        },
        "count": len(nodes),
        "source": "CORE-NODES.json",
        "jsonl": "CORE-NODES.jsonl",
        "fields": [
            "node_id", "title", "family", "conditions", "explanation", "evidence",
            "derivation", "applicability", "ontology", "preconditions", "observables",
            "invariants", "mechanism", "derivation_steps", "failure_modes",
            "applicable_when", "not_applicable_when", "retrieval_summary",
        ],
        "nodes": {},
        "families": defaultdict(list),
        "terms": defaultdict(list),
    }
    node_terms = {}
    for line_no, node in enumerate(nodes, 1):
        node_id = node["node_id"]
        terms = tokens(node_text(node))
        node_terms[node_id] = terms
        fields = field_values(node)
        field_terms = {name: sorted(tokens(" ".join(values))) for name, values in fields.items()}
        keywords = sorted(terms, key=lambda x: (-len(x), x))[:32]
        index["nodes"][node_id] = {
            "line": line_no,
            "title": node["title"],
            "family": node["family"],
            "keywords": keywords,
            "aliases": fields["aliases"],
            "retrieval_summary": node.get("retrieval_summary", ""),
            "field_terms": field_terms,
        }
        index["families"][node["family"]].append(node_id)
        for term in terms:
            index["terms"][term].append(node_id)

    # Lists are sorted for deterministic diffs and fast intersection in MCP.
    index["families"] = {k: v for k, v in sorted(index["families"].items())}
    index["terms"] = {k: v for k, v in sorted(index["terms"].items())}

    # A compact typed graph makes follow-up retrieval useful for more than
    # lexical similarity.  `related` is kept for backwards compatibility;
    # `edges` adds conservative prerequisite, causal, variant and
    # general-to-specialized suggestions.
    # The edges are inferred from the published mechanism text and are not a
    # substitute for reading the node's own conditions.
    postings = defaultdict(set)
    for node_id, terms in node_terms.items():
        for term in terms:
            postings[term].add(node_id)
    related = {}
    family_of = {n["node_id"]: n["family"] for n in nodes}
    for node_id, terms in node_terms.items():
        candidates = Counter()
        for term in terms:
            for other in postings[term]:
                if other != node_id and family_of[other] == family_of[node_id]:
                    candidates[other] += 1
        ranked = []
        for other, shared in candidates.items():
            if shared < 2:
                continue
            union = len(terms | node_terms[other])
            ranked.append((shared / max(union, 1), shared, other))
        ranked.sort(reverse=True)
        related[node_id] = [other for _, _, other in ranked[:6]]

    by_id = {n["node_id"]: n for n in nodes}
    title_term_map = {n["node_id"]: title_tokens(n.get("title", "")) for n in nodes}
    family_nodes = defaultdict(list)
    for n in nodes:
        family_nodes[n["family"]].append(n["node_id"])

    edges: list[dict] = []
    edge_keys: set[tuple[str, str, str]] = set()

    def add_edge(source: str, target: str, relation: str, weight: float, reason: str) -> None:
        if source == target:
            return
        key = (source, target, relation)
        if key in edge_keys:
            return
        edge_keys.add(key)
        edges.append({
            "from": source,
            "to": target,
            "type": relation,
            "weight": round(max(0.0, min(1.0, weight)), 3),
            "reason": reason,
        })

    # Variant edges: same mechanism family, with a meaningful title overlap.
    # Keep both directions so clients can expand from either variant.
    for family, ids in family_nodes.items():
        for node_id in ids:
            current = title_term_map[node_id]
            ranked = []
            for other in ids:
                if other == node_id:
                    continue
                shared = current & title_term_map[other]
                if len(shared) < 2:
                    continue
                union = current | title_term_map[other]
                score = len(shared) / max(len(union), 1)
                ranked.append((score, len(shared), other))
            ranked.sort(key=lambda item: (-item[0], -item[1], item[2]))
            for score, shared_count, other in ranked[:4]:
                add_edge(node_id, other, "variant", score,
                         f"同属 {family}，标题机制词重叠 {shared_count} 个")

    # Specialisation edges: a shorter mechanism contract is a useful parent
    # when a longer title adds one or more concrete boundary qualifiers.  The
    # direction is general -> specialised and is intentionally sparse.
    for family, ids in family_nodes.items():
        for source_id in ids:
            source_terms = title_term_map[source_id]
            if len(source_terms) < 3:
                continue
            candidates = []
            for target_id in ids:
                if target_id == source_id:
                    continue
                target_terms = title_term_map[target_id]
                if not source_terms < target_terms:
                    continue
                shared = len(source_terms)
                extra = len(target_terms - source_terms)
                if shared < 3 or extra < 1 or extra > 8:
                    continue
                score = min(0.92, 0.58 + shared * 0.06 + min(extra, 3) * 0.04)
                candidates.append((score, extra, target_id))
            candidates.sort(key=lambda item: (-item[0], item[1], item[2]))
            for score, extra, target_id in candidates[:2]:
                add_edge(source_id, target_id, "specializes", score,
                         f"同属 {family}，下游标题在共同机制词上增加 {extra} 个边界限定")

    # Prerequisite edges: an observation/initialisation principle can be read
    # before a downstream bypass/control principle when the two share a family
    # or at least one specific title term.  Limits keep the graph sparse.
    for target in nodes:
        target_id = target["node_id"]
        target_title = str(target.get("title", ""))
        if not has_any(target_title, DOWNSTREAM_WORDS):
            continue
        target_terms = title_term_map[target_id]
        candidates = []
        for source_id in family_nodes[target["family"]]:
            if source_id == target_id:
                continue
            source_title = str(by_id[source_id].get("title", ""))
            if not has_any(source_title, PREREQUISITE_WORDS):
                continue
            shared = target_terms & title_term_map[source_id]
            if not shared and source_id not in related.get(target_id, []):
                continue
            score = 0.55 + min(0.35, len(shared) * 0.08)
            candidates.append((score, len(shared), source_id))
        candidates.sort(key=lambda item: (-item[0], -item[1], item[2]))
        for score, shared_count, source_id in candidates[:3]:
            reason = "同族前置观察与下游机制" if not shared_count else f"共享 {shared_count} 个机制词的前置观察"
            add_edge(source_id, target_id, "prerequisite", score, reason)

    # Causal edges: causal wording in the target indicates a state transition
    # worth exposing.  Prefer same-family neighbours, then lexical neighbours.
    for target in nodes:
        target_id = target["node_id"]
        target_text = " ".join(str(target.get(key, "")) for key in ("title", "explanation", "derivation"))
        if not has_any(target_text, CAUSAL_WORDS):
            continue
        target_terms = title_term_map[target_id]
        candidate_ids = list(related.get(target_id, []))
        if len(candidate_ids) < 3:
            candidate_ids.extend(family_nodes[target["family"]])
        candidates = []
        for source_id in set(candidate_ids):
            if source_id == target_id:
                continue
            shared = target_terms & title_term_map[source_id]
            source_title = str(by_id[source_id].get("title", ""))
            source_ready = has_any(source_title, PREREQUISITE_WORDS)
            if not shared and not source_ready:
                continue
            score = 0.5 + min(0.4, len(shared) * 0.1) + (0.05 if source_ready else 0.0)
            candidates.append((score, len(shared), source_id))
        candidates.sort(key=lambda item: (-item[0], -item[1], item[2]))
        for score, shared_count, source_id in candidates[:2]:
            reason = "目标文本明确描述状态因果转移"
            if shared_count:
                reason += f"，共享 {shared_count} 个机制词"
            add_edge(source_id, target_id, "causal", score, reason)

    relation_counts = Counter(edge["type"] for edge in edges)
    by_type = defaultdict(list)
    for edge in edges:
        by_type[edge["type"]].append(edge)
    by_type = {key: value for key, value in sorted(by_type.items())}

    graph = {
        "schema_version": 3,
        "count": len(nodes),
        "edge_semantics": {
            "prerequisite": "from 是建议先阅读的输入、状态或边界观察；to 是依赖该观察的下游机制",
            "causal": "from 是可能的状态原因；to 是文本中描述的结果或跨层影响",
            "variant": "同一原理族内具有相同机制词但边界或实现不同的变体",
            "specializes": "from 是较短的通用机制契约；to 在其上增加具体边界、状态或实现限定",
        },
        "related": related,
        "edges": edges,
        "by_type": by_type,
        "relation_counts": dict(sorted(relation_counts.items())),
    }
    index["families"] = dict(index["families"])
    index["terms"] = dict(index["terms"])

    if check:
        existing_jsonl = JSONL_PATH.read_text(encoding="utf-8").splitlines()
        existing_index = json.loads(INDEX_PATH.read_text(encoding="utf-8"))
        existing_graph = json.loads(GRAPH_PATH.read_text(encoding="utf-8"))
        if existing_jsonl != lines or existing_index != index or existing_graph != graph:
            raise SystemExit("核心检索产物已过期，请运行 python3 tools/build_core_index.py")
        print(f"✓ 核心检索产物有效：{len(nodes)} 个节点")
        return

    JSONL_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")
    INDEX_PATH.write_text(json.dumps(index, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    GRAPH_PATH.write_text(json.dumps(graph, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
    print(f"生成核心检索层：{len(nodes)} 个节点，{len(index['terms'])} 个检索词，{len(related)} 个关系节点，关系边 {len(edges)} 条（{dict(sorted(relation_counts.items()))}）")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    build(args.check)


if __name__ == "__main__":
    main()
