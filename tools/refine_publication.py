#!/usr/bin/env python3
"""Refine the principle publication layer without restoring raw WP material.

The first quality pass established the five-field shape.  This pass addresses
the remaining publication problems: repeated contracts, tool/challenge labels
in principle text, a few obvious family drifts, and the distinction between
curated corpus trust and optional source traceability.  Node IDs are preserved
so offline audit relations remain stable.
"""

from __future__ import annotations

import importlib.util
import json
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRINCIPLES = ROOT / "principles"
CORE = PRINCIPLES / "CORE-NODES.json"
CORE_MD = PRINCIPLES / "CORE-NODES.md"
CORE_INDEX = PRINCIPLES / "CORE-INDEX.md"

QUALITY = ROOT / "tools" / "quality_pass.py"
spec = importlib.util.spec_from_file_location("quality_pass", QUALITY)
quality_pass = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(quality_pass)

NOISE_REPLACEMENTS = [
    (r"(?i)Frida\s+hook", "运行时插桩拦截"),
    (r"(?i)Frida", "运行时插桩"),
    (r"(?i)IDApython\s+patch", "反汇编补丁"),
    (r"(?i)IDAPython", "反汇编自动化"),
    (r"(?i)IDA", "反汇编分析器"),
    (r"(?i)GDBServer|gdbserver", "远程调试接口"),
    (r"(?i)GDB|gdb\s+attach", "调试器观测"),
    (r"(?i)Burp", "HTTP 客户端"),
    (r"(?i)sqlmap", "自动化查询探测"),
    (r"(?i)pwntools", "交互式验证程序"),
    (r"(?i)requests", "HTTP 客户端"),
    (r"(?i)docker\s+run", "容器启动参数"),
    (r"(?i)GitHack", "版本控制元数据重建"),
    (r"(?i)Resource\s+Hacker", "资源检查器"),
    (r"(?i)HackBar", "请求构造器"),
    (r"(?i)Proxifier", "代理转发器"),
    (r"(?i)docker[- ]compose|docker daemon|\bdocker\b", "容器运行时"),
    (r"(?i)seccomp-tools", "沙箱观测器"),
    (r"(?i)\bPTRACE_[A-Z_]+\b|\bSYS_PTRACE\b", "进程跟踪操作"),
    (r"(?i)(?<![A-Za-z0-9_])ptrace(?![A-Za-z0-9_])", "进程跟踪接口"),
    (r"(?i)(?<![A-Za-z0-9_])mprotect(?![A-Za-z0-9_])", "内存权限变更"),
    (r"(?i)(?<![A-Za-z0-9_])execve(?![A-Za-z0-9_])", "进程执行调用"),
    (r"(?i)\bSigreturnFrame\b", "信号上下文恢复"),
    (r"(?i)\bSROP\b", "信号返回控制"),
    (r"(?i)\bsource\s+code\b", "实现代码"),
    (r"(?i)\bsource\s+点\b", "分配入口"),
    (r"(?i)[_]source\b", "来源字段"),
    (r"(?i)\b恢复\s+source\b", "恢复实现"),
    (r"(?i)\bsource\b", "实现"),
    (r"(?i)\bwarm[- ]?up\b", "预热场景"),
    (r"(?i)\bwriteup\b|\bwp\b", "机制分析"),
    (r"(?i)\bCTF\b", "隔离评测"),
    (r"比赛|赛事", "评测场景"),
    (r"战队", "实现方"),
    (r"题解", "机制分析"),
    (r"题目", "目标实现"),
    (r"旗标", "结果标记"),
    (r"(?i)\bpayload\b", "输入材料"),
]

KNOWN_ANCHORS = [
    "movfuscation", "tcache", "fastbin", "glibc", "uaf", "oob", "off-by-one", "rop",
    "srop", "canary", "vtable", "syscall", "rsa", "aes", "des", "ecdsa", "dsa",
    "coppersmith", "lattice", "lll", "nonce", "oracle", "ssti", "ssrf", "xss", "xxe",
    "jwt", "pickle", "phar", "fastjson", "prototype", "preinstall", "npm", "wasm",
    "frida", "ptrace", "githack", "git", "csp", "waf", "websocket", "dns", "http",
    "提示", "模型", "agent", "rag", "供应链", "缓存", "签名", "随机", "编码", "协议",
    "控制流", "虚拟机", "堆", "栈", "内存", "文件", "上传", "解析", "路径", "注入",
    "认证", "会话", "权限", "生命周期", "边界", "取证", "隐写", "合约", "nft",
    "长度", "校验", "有符号", "比较", "回绕",
]

GENERIC_LATIN = {
    "args", "call", "code", "data", "file", "function", "input", "key", "load", "output",
    "param", "path", "read", "request", "response", "return", "shell", "system", "value",
    "write", "php", "java", "web", "sql", "http", "https", "bit", "byte", "char", "type",
    "url", "user", "source", "result", "check", "add", "new", "get", "set", "use",
    "edit", "q1", "pwn", "stage", "question", "number", "night", "gload", "printb",
}


def sanitize(text: str) -> str:
    value = str(text or "")
    for pattern, replacement in NOISE_REPLACEMENTS:
        value = re.sub(pattern, replacement, value)
    value = re.sub(r"(?i)flag\{[^}]*\}|\bflag\b", "结果标记", value)
    value = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b", "目标地址", value)
    value = re.sub(r"(?i)\b(?:execve|setcontext|mprotect|system)\([^)]*\)", "控制转移调用", value)
    value = re.sub(r"(?i)\bp64\([^)]*\)|\bfmtstr_payload\([^)]*\)", "控制数据编码", value)
    value = re.sub(r"\s+", " ", value).strip()
    value = re.sub(r"\s*([,，。；;：:])\s*", r"\1", value)
    return value.strip(" -:;；,，。:：()[]{}")


def corrected_family(family: str, title: str) -> str:
    cleaned = sanitize(title)
    family = quality_pass.infer_family(family, cleaned)
    t = cleaned.lower()

    # Obvious cross-domain drifts found by the audit.  These are deliberately
    # narrow so a web application using AES, for example, remains web.auth.
    if family == "web.sqli" and re.search(r"movfuscation|white.?box|dfa|差分故障", t, re.I):
        return "crypto.oracle"
    if family.startswith("binary") and re.search(r"npm|prettier|preinstall|供应链|runner|publish|cache.?poisoning", t, re.I):
        return "supply-chain.cache"
    if family.startswith("crypto.rsa") and re.search(r"大模型|llm|prompt|adversarial|提示", t, re.I):
        return "ai.prompt-security"
    if family.startswith("crypto.oracle") and re.search(r"xs[- ]?leak|http.?smuggling|font-face|前端", t, re.I):
        return "web.parser"
    if family.startswith("web.race") and re.search(r"android|frida|ptrace|反调试|移动端", t, re.I):
        return "reverse.obfuscation"
    if family.startswith("web") and re.search(r"反调试|线程注入|createprocess|livekd|离线.*dmp", t, re.I):
        return "reverse.obfuscation"
    if family == "mobile.runtime" and re.search(r"git|githack|实现|路径泄露", t, re.I):
        return "web.file-boundary"
    if family == "web.parser" and re.search(r"pickle|unserialize|反序列化|__wakeup", t, re.I):
        return "web.deserialization"

    if family.startswith("general"):
        extra_rules = [
            # Remaining boundary cases are mapped by their observable
            # mechanism, not by the product or challenge name.
            ("binary.kernel", r"MmTrack|PTE_TRACKER|页框|scatterlist"),
            ("web.logic", r"Q1|opnum|authorization.*缓存|endsWith|继承属性"),
            ("binary.heap", r"safe.?linking|tcache"),
            ("binary.memory", r"u32|长度检查|长度校验|有符号|地址.*泄露|func_ptr|signed char|double.*long|浮点|tuple.*头|scatterlist|偏移.*写|Netatalk|safe.?linking|数组下标|负数"),
            ("binary.loader", r"稳定泄露.*地址|运行库|elfbase|func_ptr"),
            ("binary.kernel", r"MmTrack|PTE_TRACKER|页框|scatterlist|内核"),
            ("binary.control-flow", r"pwn02|wrap.*解码|服务端.*执行|可执行未授权"),
            ("binary.heap", r"safe.?linking|tcache|堆"),
            ("reverse.obfuscation", r"Enigma|动态调试|dump|nop|fake_memory|mincore|自毁|kill_func|反调试"),
            ("reverse.constraint", r"逐步变换|assert.*中间值|可逆变换|初始赋值"),
            ("reverse.static-analysis", r"完整还原.*APT|CVE|固件|函数|调用链"),
            ("reverse.static-analysis", r"__LINE__|Soufflé|宏|规则位置"),
            ("web.command", r"IoT.*web|CGI|Throwable|format string|sprintf|命令|解释器"),
            ("web.auth", r"authorization|未授权|认证|鉴权|verified|登录"),
            ("web.auth", r"impersonation|authentication level|冒充|身份级别"),
            ("web.logic", r"opnum|缓存.*授权|数组下标|继承属性|endsWith"),
            ("web.parser", r"截断|原型|endsWith|继承属性|解析"),
            ("web.race", r"ReDoS|延迟|窗口内|竞态|并发"),
            ("crypto.random", r"内部状态|bit 输出|样本.*恢复|PRNG|随机"),
            ("crypto.lattice", r"GRS|对偶码|列乘子|恢复 α"),
            ("blockchain.contract", r"Move|Sui|coin|balance|transfer"),
            ("protocol.network", r"NS 递归|放大|DNS|NTP|网络"),
            ("ai.prompt-security", r"多轮对话|越狱|EDR|fileless malware"),
            ("network.pivot", r"APT 全链路|横向|域"),
            ("algorithm.search", r"ECS|Transform|状态推进|游戏"),
            # AI/model and evaluation mechanisms
            ("ai.agent-evaluation", r"推理|int8|int32|batch|模型.*性能|吞吐|token|评测"),
            ("ai.prompt-security", r"llm|prompt|提示|模型|agent|rag"),
            # Data/algorithmic invariants (keep these ahead of generic crypto
            # and parser matches so a named system does not become a boundary
            # bucket merely because the write-up used unusual terminology).
            ("algorithm.search", r"kabsch|svd|fisher.?yates|置换|洗牌|排序|partition|parquet|upsert|数据湖|时间戳|并行|church|lambda|函数.*迭代"),
            ("blockchain.contract", r"合约|nft|dex|solidity|web3"),
            ("blockchain.lifecycle", r"settlebet|mintfee|升级|生命周期|swap.*删除|reentr|重入|回调"),
            ("cloud.identity", r"s3|iam|云|默认凭据|元数据服务"),
            ("ctf.challenge-quality", r"挑战时间|机会限制|build.*环节|信安国赛|模拟工控|得分规则|round.*排序"),
            ("ctf.competition-integrity", r"开局|凭据交接|密码错过|比赛流程|复盘"),
            ("forensics.binary-format", r"取证|日志|pcap|注册表|bitlocker|磁盘"),
            ("forensics.identity", r"溯源|厂商识别|actor|监控厂商"),
            ("forensics.multi-artifact", r"umount|历史审计|恢复.*文件|linux_find_file|多.*证据"),
            ("crypto.constraint", r"同义词|替换密码|qword|差值|约束|多项式|哈希|hash|可逆|恢复.*原文|恢复.*bit|大整数|加减乘除|md5"),
            ("crypto.signature", r"签名|验签|ecdsa|dsa|nonce"),
            ("crypto.random", r"随机|种子|lcg|伪随机"),
            ("crypto.rsa", r"rsa|模数|因子|素数|coppersmith|共模|pad.*高位|p,q|恢复 p"),
            ("crypto.block", r"encrypt|decrypt|aes|des|分组|cbc|ecb|轮函数|unpad|密钥"),
            ("crypto.oracle", r"oracle|响应时间|字符匹配|差分故障|白盒"),
            ("protocol.network", r"http|dns|tcp|udp|websocket|协议|握手"),
            ("protocol.compression", r"压缩|gifsicle|ean-8|校验位"),
            ("reverse.static-analysis", r"cve|固件|函数|调用链|cfg|graphviz|smali|pyc|loc_|def-use|angr|静态分析|实现.*暴露"),
            ("reverse.constraint", r"真码|假码|校验和|置换|可逆推|target.*数组|反推|动态.*生成"),
            ("reverse.obfuscation", r"反调试|花指令|混淆|脱壳|自修改|frida"),
            ("reverse.vm", r"虚拟机|字节码|opcode|解释器"),
            ("binary.kernel", r"内核|bpf|syscall|ioctl|页表"),
            ("binary.privilege", r"提权|suid|root|polkit|沙箱逃逸"),
            ("binary.control-flow", r"rwx|nx|virtualprotect|控制转移|exit|_io|rop|返回地址"),
            ("binary.loader", r"\.so|导入表|加载|运行库|elfbase|运行库基址"),
            ("binary.sandbox", r"sendfile|connect|sandbox|oom|超时|空库|资源限制"),
            ("web.auth", r"认证|鉴权|权限|会话|jwt|cookie|token"),
            ("web.file-boundary", r"文件|路径|目录|上传|下载|备份|githack"),
            ("web.error-disclosure", r"错误|报错|回显|phpinfo|环境变量|版本信息|信息泄露"),
            ("web.race", r"竞态|race|空字符串|并发|限流|阻塞"),
            ("web.sqli", r"sql|information_schema|注释|花括号|引号|字段"),
            ("web.xss", r"<script>|脚本注入|跨站"),
            ("web.command", r"命令|代码执行|解释器|shell|rce|后门"),
            ("web.parser", r"解析|边界|编码|过滤|waf|规范化"),
            ("binary.heap", r"堆|malloc|tcache|uaf|fastbin|unlink"),
            ("binary.stack", r"栈|rop|返回地址|canary|ret|fmt"),
            ("binary.memory", r"内存|越界|oob|指针|任意读写|溢出"),
            ("crypto.stream", r"xor|异或|rc4|密钥流|流密码"),
            ("encoding.carrier", r"编码|base64|ascii|hex|字符表|位串"),
            ("stego.media", r"隐写|lsb|频域|降噪|透明色|图像|隐藏文本"),
            ("supply-chain.cache", r"github actions|cache poisoning|缓存投毒|pull_request_target|发布流程"),
        ]
        for target, pattern in extra_rules:
            if re.search(pattern, t, re.I):
                return target
    return family


def mechanism_anchor(title: str, family: str) -> str:
    text = sanitize(title).lower()
    found: list[str] = []
    family_terms = set(family.lower().replace(".", " ").split()) | {family.lower()}
    for item in KNOWN_ANCHORS:
        if item.lower() in text and item not in found:
            found.append(item)
    # Keep a short Chinese mechanism phrase as a second anchor.  Family-level
    # words such as “边界” or “随机” are useful for retrieval but too broad to
    # differentiate contracts; the phrase makes conditions and derivations
    # reflect the node's actual mechanism rather than only its taxonomy.
    for segment in re.findall(r"[\u4e00-\u9fff]{3,}", text):
        if segment in {"目标实现必须", "机制族中的可迁移边界与状态关系", "环境变化后必须重新验证"}:
            continue
        phrase = segment[:12]
        if phrase not in found:
            found.append(phrase)
        if len(found) >= 4:
            break
    for item in re.findall(r"[a-z][a-z0-9_.+#-]{2,}", text):
        if item not in GENERIC_LATIN and item not in family_terms and item not in found:
            found.append(item)
    if found:
        return "、".join(found[:4])
    short = re.sub(r"[，。；：:()（）]+", " ", sanitize(title)).strip()
    return short[:28] or family


def unique_condition(family: str, title: str) -> str:
    anchor = mechanism_anchor(title, family)
    return f"目标实现必须能独立观测到“{anchor}”对应的输入—状态关系，去掉固定名称、地址或评测常量后仍应成立。"


def unique_evidence(base: str, title: str, family: str) -> str:
    anchor = mechanism_anchor(title, family)
    return f"{base} 节点特有检查：围绕“{anchor}”记录一个正向样本和一个去除该条件后的反例。"


def unique_derivation(base: str, title: str, family: str) -> str:
    anchor = mechanism_anchor(title, family)
    base = sanitize(base)
    return f"{base} 针对“{anchor}”再做一次替换输入或改变状态顺序的对照；只有关系保持时才可迁移。"


def unique_applicability(old: str, family: str, title: str) -> str:
    anchor = mechanism_anchor(title, family)
    value = sanitize(old)
    # Make the publication pass idempotent.  Older runs may already contain
    # the generated suffix (even more than once); retain only any genuinely
    # source-specific applicability sentence before rebuilding the contract.
    value = value.split("；仅当", 1)[0].strip("； ")
    if not value or "具有相同输入" in value or "机制族中的" in value or value.startswith("适用于 "):
        value = f"适用于 {family} 中与该机制共享输入、状态和信任边界的实现"
    return f"{value.rstrip('。')}；仅当“{anchor}”对应的边界关系、版本和权限前提一致时迁移，环境变化后必须重新验证。"


def ensure_contract_unique(value, title: str, seen: set[str], label: str):
    """Avoid accidental template collisions without adding opaque IDs.

    A repeated contract is made distinct with the node's own mechanism title,
    which is useful to a reader and remains semantic rather than numerical.
    """
    key = json.dumps(value, ensure_ascii=False, sort_keys=True) if isinstance(value, (dict, list)) else str(value)
    if key not in seen:
        seen.add(key)
        return value
    marker = sanitize(title)
    if isinstance(value, list):
        candidate = list(value) + [f"{label}区分锚点：{marker}"]
    else:
        candidate = f"{value}；{label}区分锚点：{marker}"
    candidate_key = json.dumps(candidate, ensure_ascii=False, sort_keys=True) if isinstance(candidate, (dict, list)) else str(candidate)
    suffix = 2
    while candidate_key in seen:
        if isinstance(candidate, list):
            candidate = list(value) + [f"{label}区分锚点：{marker}-{suffix}"]
        else:
            candidate = f"{value}；{label}区分锚点：{marker}-{suffix}"
        candidate_key = json.dumps(candidate, ensure_ascii=False, sort_keys=True) if isinstance(candidate, (dict, list)) else str(candidate)
        suffix += 1
    seen.add(candidate_key)
    return candidate


def _domain(family: str) -> str:
    """Return the coarse domain used by the machine-facing ontology."""
    return family.split(".", 1)[0] or "general"


def _family_semantics(family: str) -> tuple[list[str], str, list[str], str]:
    """Return observable signals, invariant, failure modes and exclusion.

    These are deliberately mechanism-level contracts.  They are not a second
    copy of the write-up and do not contain a fixed payload; they tell a
    retriever what to look for and when the principle should be rejected.
    """
    if family == "web.parser":
        return (
            ["多层解析后的长度、重复字段或编码结果", "路由、缓存、权限或消息边界的差异"],
            "同一输入在每一层都必须归一化为同一语义和边界",
            ["所有解析层采用同一规范化规则", "差异只存在于展示而不改变后续状态"],
            "不存在跨代理、网关、缓存或后端的解析契约差异时不适用",
        )
    if family in {"web.auth", "web.session"}:
        return (
            ["身份、对象、权限和会话新鲜度的绑定结果", "重放、替换字段或跨对象使用后的权限变化"],
            "身份、资源对象、完整性和新鲜度必须在同一授权事实中原子绑定",
            ["签名、过期和对象绑定均在服务端完成", "重放或跨对象使用不改变授权结果"],
            "凭据已由不可伪造的服务端状态、对象绑定和新鲜度共同约束时不适用",
        )
    if family in {"web.file-boundary", "web.upload"}:
        return (
            ["规范化路径、存储位置、最终处理器和访问权限", "读取、写入或执行边界的改变"],
            "安全检查使用的资源表示必须与最终访问或解释使用的表示一致",
            ["路径和类型在同一规范化结果上检查", "存储、访问与执行权限彼此隔离"],
            "输入无法影响资源标识、处理器或存储边界时不适用",
        )
    if family in {"web.deserialization", "web.template", "web.expression"}:
        return (
            ["输入类型、语法树、可见上下文和生命周期回调", "数据渲染与副作用执行的差异"],
            "不可信数据只能形成受限数据结构，不能跨越类型、调用或生命周期边界",
            ["类型约束先于构造和执行", "模板上下文与可调用对象集合均为最小权限"],
            "输入只被当作纯数据且没有可达的解释器或行为回调时不适用",
        )
    if family in {"web.sqli", "web.command", "web.ssrf"}:
        return (
            ["输入到最终解释器、请求目标或命令语义的转换", "真/假、响应、时间或副作用差异"],
            "外部数据必须在进入解释器或连接器前保持数据语义，不得重新成为控制语法",
            ["采用结构化参数并固定最终目标", "编码、转义和权限检查覆盖最终解释层"],
            "输入无法到达解释器、连接器或可观测副作用时不适用",
        )
    if family == "binary.stack":
        return (
            ["栈帧布局、返回路径、保护值和调用约定", "泄露、写入与控制转移前后的寄存器差异"],
            "返回路径、保护值和调用约定必须与实际栈帧状态一致，任一缺口才可能改变控制流",
            ["保护值和地址均不可观测", "写入无法到达控制数据或调用约定不满足"],
            "栈上控制数据、保护值和返回路径均被完整隔离时不适用",
        )
    if family == "binary.heap":
        return (
            ["分配顺序、对象邻接、元数据、释放状态和再次使用点", "重叠、悬空引用或间接调用目标的变化"],
            "分配器元数据、对象生命周期和实际引用必须对同一块内存保持一致",
            ["分配器校验、生命周期和引用计数均一致", "释放后引用不可达且元数据不可由外部状态改写"],
            "对象生命周期和分配器元数据始终由同一可信状态维护时不适用",
        )
    if family.startswith("binary"):
        return (
            ["对象布局、生命周期、边界值、保护状态和控制流变化", "崩溃、读写、寄存器或调用目标的差异"],
            "检查所依据的尺寸、指针和生命周期必须与实际访问或间接调用使用的状态一致",
            ["边界、生命周期和保护状态在同一状态转移中保持一致", "控制数据不可由外部输入间接重解释"],
            "所有访问均经过一致边界、生命周期和控制流完整性约束时不适用",
        )
    if family.startswith("crypto"):
        return (
            ["公开量、未知量、随机性、状态复用和独立验证结果", "候选空间、方程秩或统计偏差的变化"],
            "可观测关系提供的信息量必须达到唯一解或可验证候选的阈值",
            ["未知量熵仍高于泄露信息量", "候选不能由独立样本、公钥或完整性关系复核"],
            "没有可复用状态、可观测泄露或足够约束时不适用",
        )
    if family.startswith("reverse"):
        return (
            ["静态控制流、受控执行轨迹、状态变量和输入输出关系", "替换常量或输入后的路径与状态差异"],
            "表面混淆可以变化，但真实状态机、输入输出约束和终止条件必须保持",
            ["只看到静态相似性而没有受控执行证据", "混淆同时隐藏了状态转移和输出约束"],
            "无法观测真实执行或不存在稳定输入输出约束时不适用",
        )
    if family.startswith("protocol") or family.startswith("network"):
        return (
            ["握手、路由、字段边界、解析顺序和每一跳的实际状态", "转发、授权或响应规模的跨层差异"],
            "相邻组件必须对消息边界、身份状态和转发范围共享同一协议契约",
            ["所有组件采用相同字段边界和状态迁移", "路由与授权在每一跳重新绑定"],
            "不存在跨组件解析、路由或信任边界时不适用",
        )
    if family.startswith("ai"):
        return (
            ["外部内容、系统指令、工具参数、审批状态和最终代码动作", "污染文本与干净文本导致的权限差异"],
            "数据、指令、工具和权限必须在上下文到执行层之间保持可验证分离",
            ["外部内容只能影响低权限建议", "工具调用需要结构化参数和独立审批"],
            "模型输出不会触达工具、代码执行或高权限状态时不适用",
        )
    if family.startswith("blockchain"):
        return (
            ["地址派生、创建、使用、关闭、重建和结算状态", "资金、权限与实例生命周期的残留关系"],
            "资源实例、资金状态和权限清理必须在同一生命周期契约内同步完成",
            ["关闭操作清除所有可复用状态", "资金池、调用者和实例标识始终绑定"],
            "没有可重建生命周期或外部回调无法影响状态时不适用",
        )
    if family.startswith("supply-chain"):
        return (
            ["查找键、来源地址、完整性校验、归档内容、解包权限和执行钩子", "缓存或依赖替换后的加载结果"],
            "每次来源转换都必须保留同一身份、完整性和权限约束",
            ["命名空间、签名和构建产物彼此绑定", "缓存命中不跳过完整性和权限校验"],
            "不存在外部依赖、缓存或动态加载边界时不适用",
        )
    if family.startswith("forensics") or family.startswith("stego") or family.startswith("encoding"):
        return (
            ["载体格式、顺序、采样、编码规则和独立重组结果", "改变排序或规范化后的完整性差异"],
            "真实信号必须在固定格式、顺序和完整性不变量下可重复重组",
            ["只依赖单一工具的偶然输出", "重组结果无法通过独立格式或完整性校验"],
            "没有稳定载体约束或无法独立验证重组结果时不适用",
        )
    if family.startswith("algorithm"):
        return (
            ["候选空间、反馈信号、状态更新和终止条件", "缩小候选后在独立输入上的结果"],
            "搜索反馈必须与目标状态保持可验证的单调或约束关系",
            ["反馈与目标状态无关", "候选缩小只是样本过拟合且无法独立复核"],
            "没有可观测反馈或候选空间不可约束时不适用",
        )
    return (
        ["输入、状态变化、边界判断和结果差异", "关闭单一前置条件后的可重复变化"],
        "输入、状态、边界检查和结果之间的关系必须在替换实例后保持",
        ["只观察到一次结果而没有状态或边界证据", "改变成立条件后结果仍完全不变"],
        "不存在可观测状态边界或无法独立验证结果时不适用",
    )


def build_machine_contract(family: str, title: str, conditions: list[str],
                           explanation: str, derivation: str,
                           applicability: str) -> dict:
    """Build the machine-readable semantic layer beside the five prose fields."""
    anchor = mechanism_anchor(title, family)
    raw_identifiers = re.findall(r"(?i)\b[a-z][a-z0-9_]{3,}\b", title)
    if any("_" in item or item.lower() in {"create_function", "call_user_func", "pcntl_exec", "load_extension", "processbuilder"}
           for item in raw_identifiers):
        anchor = "、".join(raw_identifiers[:3])
    # The machine layer should not overfit to implementation identifiers that
    # happened to occur in a source title.  Keep the human title intact, but
    # collapse obvious field/function names into a semantic observation anchor.
    anchor = re.sub(r"(?i)\b(?:key_manage|quote_report|state_trans|adjust_pointer|user_substring)\b", "状态字段验证", anchor)
    anchor = re.sub(r"(?i)\b(?:create_function|call_user_func|pcntl_exec|load_extension|exec_sync|processbuilder)\b", "动态调用入口", anchor)
    anchor = re.sub(r"(?i)\b(?:rop|gadget|one_gadget|ret|canary)\b", "控制数据与保护状态", anchor)
    anchor = re.sub(r"(?i)\b(?:php|python|java|javascript|android|linux|windows|rust|v8)\b", "运行时边界", anchor)
    anchor = re.sub(r"(?i)\b[a-z][a-z0-9_]{3,}_[a-z0-9_]{2,}\b", "实现字段", anchor)
    anchor = re.sub(r"\s+", " ", anchor).strip()
    anchor = "、".join(dict.fromkeys(item.strip() for item in anchor.split("、") if item.strip()))
    observables, invariant, failure_modes, exclusion = _family_semantics(family)
    aliases = [item.strip() for item in re.split(r"、|，|,", anchor) if item.strip()]
    aliases.append(family)
    # Keep aliases short and mechanism-focused; the full title is indexed only
    # as the title field so a case-shaped identifier is not double-weighted.
    deduped_aliases = list(dict.fromkeys(item for item in aliases if len(item) >= 2))[:8]
    retrieval_summary = (
        f"{family}｜{title}｜信号：{'；'.join(observables)}｜"
        f"前提：{'；'.join(conditions[:2])}｜不变量：{invariant}"
    )
    return {
        "ontology": {
            "domain": _domain(family),
            "family": family,
            "level": "mechanism",
            "aliases": deduped_aliases,
        },
        "preconditions": list(conditions),
        "observables": [f"{item}；围绕锚点“{anchor}”确认" for item in observables],
        "invariants": [f"{invariant}；本节点锚点为“{anchor}”"],
        "mechanism": explanation,
        "derivation_steps": [
            "先确认输入、状态与信任边界，再记录可观察信号",
            sanitize(derivation),
            "替换一个实例或关闭一个前提，检查不变量是否仍保持",
        ],
        "failure_modes": [f"{item}；对应锚点“{anchor}”" for item in failure_modes],
        "applicable_when": [sanitize(applicability)],
        "not_applicable_when": [f"{exclusion}；应先排除“{anchor}”之外的替代解释"],
        "retrieval_summary": retrieval_summary,
    }


def curated_confidence(nodes: list[dict]) -> dict[str, str]:
    """Mark the corpus owner's screened material as the publication basis.

    The WP archive is a derivation input selected by the project owner, not a
    paper-style claim that needs independent reproduction per node.  The
    optional evidence map remains available for traceability, but it must not
    downgrade a principle merely because one source relation was not
    mechanically mapped.
    """
    return {node["node_id"]: "curated" for node in nodes}


def render_markdown(nodes: list[dict]) -> None:
    lines = [
        "# 核心原理库", "",
        f"当前版本共 {len(nodes)} 个去重原理节点。正文只保留可迁移机制，不包含 WP、Payload、脚本、来源文件或题目结果。", "",
        "每个节点统一为：案例范围、成立条件、原理、证据与推导、适用范围。", "",
    ]
    for item in nodes:
        lines += [
            f"## {item['node_id']} · {item['title']}", "",
            "### 案例范围", "", item.get("scope", f"{item['family']} 机制族中的可迁移边界与状态关系"), "",
            "### 成立条件", "", "- " + "\n- ".join(item.get("conditions", [])), "",
            "### 原理", "", item["explanation"], "",
            "### 证据与推导", "", item["evidence"], item.get("derivation", ""), "",
            "### 适用范围", "", item.get("applicability", ""), "",
        ]
    CORE_MD.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    # Keep the public language rebuild in one place.  The earlier implementation
    # appended generic family contracts to source-shaped titles; v4 rewrites
    # the same stable node inventory around mechanism boundaries and evidence.
    from rewrite_principles_v4 import rebuild
    rebuild()
    return

    # Legacy implementation retained below only as a historical reference.
    # It is unreachable so future publication runs cannot recreate the old
    # "锚点/目标实现必须" template language.
    data = json.loads(CORE.read_text(encoding="utf-8"))
    nodes = data.get("nodes", [])
    confidence = curated_confidence(nodes)
    seen_titles: set[str] = set()
    seen_conditions: set[str] = set()
    seen_evidence: set[str] = set()
    seen_derivation: set[str] = set()
    seen_applicability: set[str] = set()
    for node in nodes:
        old_title = str(node.get("title", ""))
        family = corrected_family(node.get("family", "general.boundary"), old_title)
        title = sanitize(old_title)
        # Remove branch labels emitted by an earlier run.  The loop handles
        # both a neutral family branch and the final numeric disambiguator.
        while True:
            stripped = re.sub(r"（[^）]*分支(?:-[^）]+)?）$", "", title)
            if stripped == title:
                break
            title = stripped
        title = quality_pass.mechanism_title(family, title)
        title = sanitize(title)
        if title in seen_titles:
            # mechanism_title intentionally collapses case wording into a
            # reusable contract. Preserve uniqueness with a neutral mechanism
            # branch label, not a raw WP name or a payload string.
            title = f"{title}（{family}分支）"
            if title in seen_titles:
                title = f"{title}（分支-{node['node_id'].split('-')[-1]}）"
        seen_titles.add(title)
        node["family"] = family
        node["title"] = title
        node["scope"] = f"{family} 机制族中的可迁移边界与状态关系"
        group = quality_pass.family_group(family)
        core = sanitize(quality_pass.FAMILY_CORE.get(group, quality_pass.FAMILY_CORE["general"]))
        _, derivation = quality_pass.specific_contract(family, title)
        derivation = sanitize(derivation)
        node["explanation"] = (
            f"{title}。{core}具体判断应围绕：{derivation}"
        )
        base_conditions = quality_pass.specific_conditions(family, title)
        node["conditions"] = ensure_contract_unique(
            list(base_conditions[:2]) + [unique_condition(family, title)], title, seen_conditions, "条件"
        )
        evidence, derivation = quality_pass.specific_contract(family, title)
        node["evidence"] = ensure_contract_unique(
            f"证据契约：{unique_evidence(evidence, title, family)}", title, seen_evidence, "证据"
        )
        node["derivation"] = ensure_contract_unique(
            unique_derivation(derivation, title, family), title, seen_derivation, "推导"
        )
        node["applicability"] = ensure_contract_unique(
            unique_applicability(node.get("applicability", ""), family, title), title, seen_applicability, "适用范围"
        )
        machine = build_machine_contract(
            family,
            title,
            node["conditions"],
            node["explanation"],
            node["derivation"],
            node["applicability"],
        )
        node.update(machine)
        node["confidence"] = confidence[node["node_id"]]

    CORE.write_text(json.dumps({"count": len(nodes), "nodes": nodes}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    render_markdown(nodes)
    families = Counter(node["family"] for node in nodes)
    CORE_INDEX.write_text("\n".join([
        "# 核心原理索引", "", f"节点数：{len(nodes)}", "",
        "| 原理族 | 节点数 |", "|---|---:|",
        *[f"| `{family}` | {count} |" for family, count in sorted(families.items())], "",
        "正文入口：[CORE-NODES.md](CORE-NODES.md)",
        "机器数据：[CORE-NODES.json](CORE-NODES.json) · [CORE-NODES.jsonl](CORE-NODES.jsonl)",
        "检索索引：[RETRIEVAL-INDEX.json](RETRIEVAL-INDEX.json) · [PRINCIPLE-GRAPH.json](PRINCIPLE-GRAPH.json)", "",
    ]) + "\n", encoding="utf-8")
    print(f"发布层精修完成：{len(nodes)} 个节点；原理族 {len(families)}；整理状态 {Counter(node['confidence'] for node in nodes)}")


if __name__ == "__main__":
    main()
