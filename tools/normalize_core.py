#!/usr/bin/env python3
"""Final normalization pass for the principle-only publication layer."""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRINCIPLES = ROOT / "principles"
JSON_PATH = PRINCIPLES / "CORE-NODES.json"
MD_PATH = PRINCIPLES / "CORE-NODES.md"
INDEX_PATH = PRINCIPLES / "CORE-INDEX.md"


def clean_title(value: str) -> str:
    text = str(value or "")
    text = re.sub(r"(?:第\s*)?(?:[一二三四五六七八九十百]+|\d+)\s*(?:道|题|题目)", "", text)
    text = re.sub(r"\b(?:Polaris|Mini[- ]?Venom|Arr3stY0u|F1ux|Chamd5|WriteUp|WP)\b", "", text, flags=re.I)
    text = re.sub(r"（[^（）]*(?:内置|复用|战队|题|比赛|赛事|工具|脚本|来源|WP|WriteUp)[^（）]*）", "", text, flags=re.I)
    text = re.sub(r"\([^()]*?(?:内置|复用|战队|题|比赛|赛事|工具|脚本|来源|WP|WriteUp)[^()]*?\)", "", text, flags=re.I)
    text = re.sub(r"\b(?:sage|z3|pwntools)\s*(?:内置|模板|脚本)?\b", "数学求解器", text, flags=re.I)
    replacements = {
        "固定值": "参数", "外部地址": "外部服务", "输入值": "输入",
        "leak": "泄露", "xor": "异或", "double-free": "双重释放",
        "ret_addr": "返回地址", "libc": "运行库", "main_arena": "分配器状态",
    }
    for old, new in replacements.items():
        text = text.replace(old, new)
    text = text.replace("g运行库", "glibc")
    text = re.sub(r"(?i)\bCrypto\s+RSA\b", "RSA", text)
    text = re.sub(r"(?i)\bnum\d+\b", "公开参数", text)
    text = re.sub(r"(?i)\bisAdmin\b", "权限字段", text)
    text = re.sub(r"(?i)\bpow\([^)]*\)", "幂运算", text)
    text = re.sub(r"(?i)\bgcd\([^)]*\)", "最大公因数", text)
    text = re.sub(r"(?i)\binvert\([^)]*\)", "模逆", text)
    replacements2 = {
        "command": "命令字段", "user": "用户字段", "path": "路径字段",
        "cipher": "密文", "key": "密钥材料",
    }
    text = re.sub(r"(?i)\b(?:command|user|path|cipher|key)\b", lambda m: replacements2[m.group(0).lower()], text)
    text = re.sub(r"\bX\.参数\s+证书\s+t0\b", "证书参数", text)
    text = re.sub(r"\bvuln=-1\b", "负值边界", text)
    text = text.replace(".command", ".命令字段").replace("常量", "状态值")
    text = re.sub(r"\s*，进而\s*", "，", text)
    text = re.sub(r"\s*[/+]+\s*", " 与 ", text)
    text = re.sub(r"\s*:\s*", "：", text)
    text = re.sub(r"\s+", " ", text).strip(" -:;；,，。:：()[]{}")
    return text


def signature(text: str) -> str:
    text = re.sub(r"参数|外部服务|数学求解器", "", text.lower())
    words = set(re.findall(r"[a-z][a-z0-9_+#.-]{1,}", text))
    for seg in re.findall(r"[\u4e00-\u9fff]+", text):
        words.update(seg[i:i + 2] for i in range(len(seg) - 1))
    return " ".join(sorted(words))


def is_publishable(title: str) -> bool:
    if len(title) < 10 or len(title) > 240:
        return False
    if "题" in title and "问题" not in title:
        return False
    banned = ("比赛", "赛事", "战队", "WriteUp", "WP", "CTF", "项目", "来源", "题解", "截图")
    if any(x.lower() in title.lower() for x in banned):
        return False
    if "工具" in title or "脚本" in title:
        return False
    if any(ch in title for ch in "'\"`{}[]"):
        return False
    return True


def build() -> None:
    original = json.loads(JSON_PATH.read_text(encoding="utf-8"))["nodes"]
    merged = {}
    for node in original:
        title = clean_title(node.get("title", ""))
        if not is_publishable(title):
            continue
        key = signature(title)
        if not key:
            continue
        current = merged.get(key)
        if current is None:
            current = dict(node)
            current["title"] = title
            merged[key] = current
        else:
            current["support"] = current.get("support", 1) + node.get("support", 1)
            if len(title) > len(current["title"]):
                current["title"] = title

    nodes = list(merged.values())
    nodes.sort(key=lambda n: (-n.get("support", 1), n.get("family", ""), n.get("title", "")))
    for number, node in enumerate(nodes, 1):
        node["node_id"] = f"principle-{number:04d}"
        old_explanation = node.get("explanation", "")
        tail = old_explanation.split("。可迁移的核心是：", 1)[-1]
        node["explanation"] = f"{node['title']}。可迁移的核心是：{tail}"
        node["evidence"] = (
            f"抽象证据：该节点保留了“{node['title']}”对应的输入—处理—结果关系；"
            "固定常量和题目上下文已经移除，关系需要在目标环境单独验证。"
        )
        node["confidence"] = "high" if node.get("support", 1) >= 4 else "medium" if node.get("support", 1) >= 2 else "review"

    JSON_PATH.write_text(json.dumps({"count": len(nodes), "nodes": nodes}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    lines = [
        "# 核心原理库", "",
        f"当前版本共 {len(nodes)} 个去重原理节点。正文只保留可迁移机制，不包含 WP、Payload、脚本、来源文件或题目结果。", "",
        "每个节点统一为：案例范围、成立条件、原理、证据与推导、适用范围。", "",
    ]
    for node in nodes:
        lines += [
            f"## {node['node_id']} · {node['title']}", "",
            "### 案例范围", "", node.get("scope", f"{node['family']} 机制族中的可迁移边界与状态关系"), "",
            "### 成立条件", "", "- " + "\n- ".join(node.get("conditions", [])), "",
            "### 原理", "", node["explanation"], "",
            "### 证据与推导", "", node["evidence"], node.get("derivation", ""), "",
            "### 适用范围", "", node.get("applicability", ""), "",
        ]
    MD_PATH.write_text("\n".join(lines), encoding="utf-8")
    counts = Counter(node["family"] for node in nodes)
    INDEX_PATH.write_text("\n".join([
        "# 核心原理索引", "", f"节点数：{len(nodes)}", "",
        "| 原理族 | 节点数 |", "|---|---:|",
        *[f"| `{family}` | {count} |" for family, count in sorted(counts.items())], "",
        "正文入口：[CORE-NODES.md](CORE-NODES.md)",
        "机器数据：[CORE-NODES.json](CORE-NODES.json) · [CORE-NODES.jsonl](CORE-NODES.jsonl)",
        "检索索引：[RETRIEVAL-INDEX.json](RETRIEVAL-INDEX.json)",
        "关联图：[PRINCIPLE-GRAPH.json](PRINCIPLE-GRAPH.json)", "",
        "2026 研究台账：[2026-RESEARCH-LEDGER.md](2026-RESEARCH-LEDGER.md)", "",
    ]) + "\n", encoding="utf-8")
    print(f"归一化核心节点：{len(original)} → {len(nodes)}")


if __name__ == "__main__":
    build()
