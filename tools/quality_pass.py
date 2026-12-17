#!/usr/bin/env python3
"""Content-quality pass for the principle publication layer.

This pass is intentionally conservative: it removes source-specific noise,
reclassifies broad legacy families when the mechanism is obvious, merges exact
and near-exact mechanism duplicates, and replaces boilerplate evidence with a
family-specific verification contract. It never restores raw writeups.
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRINCIPLES = ROOT / "principles"
JSON_PATH = PRINCIPLES / "CORE-NODES.json"
MD_PATH = PRINCIPLES / "CORE-NODES.md"
INDEX_PATH = PRINCIPLES / "CORE-INDEX.md"

STOP = {
    "案例", "范围", "成立", "条件", "原理", "证据", "推导", "适用", "输入",
    "处理", "结果", "机制", "关系", "状态", "可以", "需要", "通过", "进行",
    "这个", "那个", "以及", "如果", "否则", "其中", "之后", "然后", "一个",
    "可迁移", "核心", "材料", "题目", "固定", "常量", "方法", "关键", "说明",
    "the", "and", "with", "from", "into", "this", "that", "using", "具体",
    "参数", "source", "payload", "wp", "flag", "敏感", "结果",
}


def tokens(value: str) -> set[str]:
    text = str(value or "").lower()
    out = set(re.findall(r"[a-z][a-z0-9_+#.-]{1,}", text))
    for seg in re.findall(r"[\u4e00-\u9fff]+", text):
        out.update(seg[i:i + 2] for i in range(len(seg) - 1))
    return {x for x in out if len(x) > 1 and x not in STOP}


def clean_title(value: str) -> str:
    text = str(value or "")
    text = re.sub(
        r"(?i)^(?:nexe|lakesoul|ezcms|ezphp|ezstar|cwp|backup exec|cutter|thief|pixelflow|"
        r"vaultlink revenge|fault_web_and_fault_hash|crack a little smile|dokiLogic|distorted)\s*[:：-]\s*",
        "",
        text,
    )
    text = re.sub(r"(?i)\b(?:polaris|mini[- ]?venom|arr3sty0u|f1ux|chamd5)\b", "", text)
    text = re.sub(r"(?i)\b(?:writeup|wp|ctf|比赛|赛事|战队|题解|截图)\b", "", text)
    text = re.sub(r"(?i)flag\{[^}]*\}|flag", "敏感结果", text)
    text = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b", "目标地址", text)
    text = re.sub(r"\bCVE[- ]?\d{4}[- ]?\d+\b", "版本差异", text, flags=re.I)
    text = re.sub(r"\b\d+(?:\.\d+){1,3}\b", "版本参数", text)
    text = re.sub(r"(?i)PHPSESSID", "会话标识", text)
    text = re.sub(r"(?i)webshell|shell", "代码执行", text)
    text = re.sub(r"(?i)gopher", "协议化 SSRF", text)
    text = re.sub(r"(?i)p64\([^)]*\)|fmtstr_payload\([^)]*\)", "控制数据编码", text)
    text = re.sub(r"(?i)(?:execve|setcontext|mprotect|system)\([^)]*\)", "控制转移调用", text)
    text = re.sub(r"(?i)\b(?:fscan|sqlmap|pwntools|z3|sage|ida|ghidra)\b", "自动化分析", text)
    text = text.replace("命令注入", "命令解释器边界")
    text = text.replace("源码泄露", "实现暴露").replace("读源码", "审计实现").replace("源码搜索", "实现搜索")
    text = re.sub(r"(?i)\b(?:grep|strings|dis)\b", "实现搜索", text)
    text = text.replace("payload", "输入材料").replace("Payload", "输入材料")
    text = re.sub(r"[\[\]{}()'\"`]+", " ", text)
    text = re.sub(r"\s*[/+]+\s*", " 与 ", text)
    text = re.sub(r"\s*[:：]\s*", "：", text)
    text = re.sub(r"\s+", " ", text).strip(" -:;；,，。:：()[]{}")
    # These tokens are remnants of source extraction rather than mechanisms.
    # Remove them before the title is used as the node's canonical wording.
    text = re.sub(r"(?i)\b(?:nexe|lakesoul|ezcms|ezphp|ezstar|cwp|backup exec|cutter|thief|pixelflow|"
                  r"vaultlink revenge|fault_web_and_fault_hash|crack a little smile|dokilogic|distorted)\b", "", text)
    text = re.sub(r"(?i)\b(?:php|python|javascript|js)\s+(?:源码|实现)\b", "实现细节", text)
    text = text.replace("源码", "实现细节")
    text = re.sub(r"(?i)\b(?:外部服务|结果数据|启模块|输入 与 实现搜索|实现搜索 输入 与 实现搜索)\b", "", text)
    text = text.replace("外部服务", "远端服务").replace("结果数据", "结果")
    text = text.replace("实现细节", "实现")
    text = re.sub(r"\b任务\s*\d+(?:[-–]\d+)?\b", "", text)
    text = re.sub(r"\s+", " ", text).strip(" -:;；,，。:：()[]{}")
    return text


def infer_family(family: str, title: str) -> str:
    if family not in {"general.boundary", "general.vulnerability"}:
        return family
    t = title.lower()
    rules = [
        # Cross-domain mechanisms commonly left in the broad legacy family.
        ("crypto.rsa", r"rsa|模数|因子|crt|素数链|低指数|broadcast|广播|共因子"),
        ("crypto.block", r"aes|des|分组|cbc|ecb|填充|轮函数"),
        ("crypto.stream", r"xor|异或|rc4|流密码|密钥流|keystream"),
        ("crypto.random", r"随机数|随机源|种子|伪随机|预测"),
        ("crypto.signature", r"签名|nonce|验签|签名状态"),
        ("crypto.oracle", r"oracle|侧信道|盲|时间差|延迟反馈"),
        ("crypto.constraint", r"密码恢复|密钥恢复|密钥材料|明文|密文|加密|解密|模逆|椭圆|ecc|dLP|shamir|ofb|pgp|ckks|矩阵|素数|线性方程|代数解码"),
        ("binary.heap", r"heap|堆|malloc|tcache|fastbin|unlink|_io_list_all|io_file|house_of|fake chunk"),
        ("binary.stack", r"栈|stack|ret|rop|srop|rbp|canary|返回地址|gets\b|mprotect|nx保护|fmt|%hn|stdout|fsop|gadget|relro"),
        ("binary.memory", r"越界|oob|溢出|overflow|任意地址|任意写|指针|vtable|虚函数|size检查|length检查"),
        ("binary.control-flow", r"控制流|函数指针|间接调用|patch|jmp|jz|反调试"),
        ("binary.kernel", r"内核|kernel|bpf|eprocess|页表|rootkit|ioctl"),
        ("binary.privilege", r"提权|root|polkit|pwnkit|沙盒逃逸"),
        ("binary.sandbox", r"沙箱|pyjail|seccomp|隔离|cgroup|namespace"),
        ("supply-chain.cache", r"npm|preinstall|供应链|prototype污染|依赖|缓存污染"),
        ("blockchain.contract", r"合约|nft|dex|feeTo|gas|ownerOf|token"),
        ("forensics.binary-format", r"bitlocker|取证|docx|pptx|元数据|恢复密钥"),
        ("ai.prompt-security", r"llm|prompt|系统提示|提示词|上下文|模型输出"),
        ("algorithm.search", r"爆破|遍历|搜索|枚举|argsort|二分|字典|猜测"),
        ("encoding.carrier", r"ascii|base64|十六进制|hex|编码|字符表|位串"),
        ("protocol.network", r"cname|dns|host|crlf|解析|http|请求头|authority|域名接管"),
        ("mobile.runtime", r"android|bundle|launchanywhere|activity|intent|parcel|移动端"),
        ("network.pivot", r"ntlm|pth|kerberos|as-rep|域管|域控|ldap|横向"),
        ("cloud.identity", r"s3|cname|云|身份地址|管理函数|默认凭据"),
        ("runtime.js", r"javascript|\bjs\b|innerhtml|onload|onfocus|prototype|webpack|浏览器"),
        ("web.command", r"rce|命令|call_user_func|load_extension|exec|system|反连|解释器"),
        ("web.deserialization", r"unserialize|反序列化|__wakeup|__unserialize|bundle|serializable|gadget"),
        ("web.file-boundary", r"lfi|include|auto_prepend|htaccess|文件|路径|目录|上传|tarfile|软链接|备份"),
        ("web.parser", r"multipart|大小写|null截断|overlong|utf-8|换行|过滤|弱类型|parseint|正则"),
        ("web.auth", r"认证|身份|令牌|token|password|口令|登录|密钥泄露|私钥泄露|管理员|权限"),
        ("web.logic", r"检查不严|子条件|复用|状态标志|逻辑绕过|默认状态|isSolved|purchaseTest"),
        ("web.template", r"ognl|thymeleaf|模板|表达式|eval|innerhtml"),
        ("reverse.static-analysis", r"逆向|反编译|状态机|函数名|指令|汇编|伪汇编|patch|还原逻辑"),
        ("reverse.obfuscation", r"反调试|花指令|自修改|混淆|虚假代码"),
        ("web.sqli", r"sql|注入|查询|盲注|数据库"),
        ("web.ssrf", r"ssrf|协议化|内网|代理|url|请求转发"),
        ("web.template", r"模板|ssti|表达式|渲染"),
        ("web.deserialization", r"反序列化|序列化|对象图|pop 链|pop链"),
        ("web.auth", r"认证|鉴权|权限|会话|jwt|cookie|token|登录"),
        ("web.file-boundary", r"文件|上传|目录|路径|读取|下载"),
        ("web.command", r"命令|代码执行|解释器|shell"),
        ("web.parser", r"解析|分隔|请求头|边界|编码|规范化"),
        ("binary.heap", r"堆|分配|uaf|tcache|fastbin|unlink"),
        ("binary.stack", r"栈|rop|canary|返回地址|srop"),
        ("binary.memory", r"内存|越界|oob|任意写|读写"),
        ("binary.control-flow", r"控制流|跳转|函数指针|hook|调用约定"),
        ("reverse.vm", r"虚拟机|vm|字节码|解释器"),
        ("reverse.obfuscation", r"混淆|脱壳|自修改|花指令"),
        ("reverse.constraint", r"约束|求解|查表|状态机|不变量"),
        ("crypto.rsa", r"rsa|模数|因子|同余"),
        ("crypto.block", r"aes|des|ecb|cbc|分组"),
        ("crypto.stream", r"xor|rc4|流密码|keystream|异或"),
        ("crypto.oracle", r"oracle|侧信道|盲"),
        ("crypto.signature", r"签名|验签|nonce|随机数"),
        ("crypto.random", r"随机|种子|预测"),
        ("stego.media", r"隐写|图片|音频|像素|媒体"),
        ("encoding.carrier", r"编码|base64|字符表|载体"),
        ("protocol.network", r"协议|网络|tcp|http|dns|rpc|websocket"),
    ]
    for target, pattern in rules:
        if re.search(pattern, t, re.I):
            return target
    return family


def mechanism_title(family: str, title: str) -> str:
    """Rewrite the most source-shaped legacy titles without flattening detail."""
    t = re.sub(r"^\*\*[^*]+\*\*\s*[：:]\s*", "", title.strip())
    low = t.lower()
    if family.startswith("crypto"):
        if re.search(r"md5|hash|同义词|密钥材料|密文|明文|密码", low):
            if re.search(r"随机|prng|seed|时间", low):
                return "随机状态可预测导致秘密材料可恢复"
            if re.search(r"共模|相同 n|different e", low):
                return "共模关系使多个公开指数下的明文可恢复"
            if re.search(r"已知明文|前缀|padding|pad", low):
                return "已知明文或填充结构泄露使解密关系可验证"
        if re.search(r"ofb|iv|流密码|xor|异或", low):
            return "状态或初始向量复用使流式变换关系可消除未知量"
    if family.startswith("binary"):
        if re.search(r"u32 wrap|整数回绕|有符号|signed char|float|nan|double 转 long", low):
            return "数值类型转换或回绕使边界检查与实际访问不一致"
        if re.search(r"泄露一个地址|泄露 puts|elfbase|运行库.?base|相对偏移", low):
            return "地址泄露与固定相对偏移组合削弱地址隔离"
        if re.search(r"rwx|nx|virtualprotect|导入表", low):
            return "可写可执行内存或导入目标缺少完整保护约束"
        if re.search(r"fmt string|%hn|fsop|io 链|stdout", low):
            return "格式化输出或 IO 元数据可控导致间接写入或控制流偏转"
    if family.startswith("web"):
        if re.search(r"pycache|opcache|实现暴露|源码|phpinfo|错误消息", low):
            return "缓存、错误或诊断接口暴露实现细节并扩大后续攻击面"
        if re.search(r"重入|reentr|外部回调", low):
            return "外部回调发生在状态更新前导致同一资源可重复使用"
        if re.search(r"redos|正则|延迟|时间窗口", low):
            return "正则或延迟反馈改变认证时间窗口并形成逻辑旁路"
        if re.search(r"postmessage|跨源|iframe", low):
            return "跨源消息缺少来源与会话绑定导致状态被异步改变"
    if family.startswith("supply-chain"):
        if re.search(r"cache poisoning|cache|缓存", low):
            return "CI 或依赖缓存缺少完整性绑定导致发布链状态可替换"
    if family.startswith("blockchain"):
        if re.search(r"重入|mintfee|swap|外部回调", low):
            return "合约状态更新与外部调用顺序不一致导致资金状态可重入"
    if family.startswith("reverse"):
        if re.search(r"fisher.?yates|置换|洗牌|state machine|状态机", low):
            return "可逆状态置换保留交换关系，记录或约束足够时可恢复原序"
        if re.search(r"cve|修复记录|函数序列|cfg|smali|动态调试", low):
            return "补丁差异、控制流和受控执行共同约束真实实现路径"
    if family.startswith("protocol"):
        if re.search(r"ntp|放大|递归链|dns", low):
            return "协议递归或响应放大使请求成本与响应规模失衡"
    if family.startswith("forensics"):
        if re.search(r"sam|注册表|wazuh|应急|审计", low):
            return "多源主机痕迹按时间和身份关联才能闭合事件证据"
    return t


def abstract_title(family: str, title: str) -> str:
    """Turn source-shaped descriptions into mechanism-shaped titles.

    This is intentionally a small rule set, not an LLM rewrite.  It removes
    product names, challenge labels and code identifiers only when the title
    already exposes a recognizable mechanism; otherwise the cleaned title is
    retained so we do not invent a claim that was not present in the material.
    """
    # Conservative publication mode: preserve distinct mechanism wording.  The
    # cleaner above already removes source labels and exploit syntax; broad
    # family-level paraphrases are deliberately disabled because they can
    # collapse genuinely different heap, crypto, parser, or protocol cases.
    return mechanism_title(family, str(title or "").strip())
    t = title.strip()
    low = t.lower()
    if family.startswith("binary"):
        if family.endswith("heap"):
            if re.search(r"uaf|悬空|释放后|use.?after", low):
                return "对象释放后引用仍可用导致生命周期边界失效"
            if re.search(r"double.?free|双重释放", low):
                return "重复释放破坏分配器状态并制造可控重用"
            if re.search(r"tcache|fastbin|unlink|分配器|堆元数据", low):
                return "堆元数据与分配器状态不一致导致可控重用"
            if re.search(r"越界|溢出|oob|overflow", low):
                return "对象边界与长度检查不一致导致邻接堆状态被改写"
        if family.endswith("stack"):
            if re.search(r"canary|栈保护|stack.?cookie", low):
                return "保护值泄露与栈写入组合导致控制流恢复"
            if re.search(r"rop|srop|返回地址|ret", low):
                return "返回地址可控且调用约定可满足导致控制流转移"
        if family.endswith("memory"):
            if re.search(r"整数|integer|size|length|位宽|溢出", low):
                return "整数或长度转换溢出使内存边界校验失效"
            if re.search(r"越界|oob|数组|索引|out.?of.?bounds", low):
                return "索引或长度校验与实际访问不一致导致越界"
            if re.search(r"函数指针|vtable|虚函数|间接调用|hook", low):
                return "间接调用目标可控导致控制流边界失效"
            if re.search(r"泄露|指针|地址", low):
                return "地址或指针泄露削弱隔离并暴露后续内存状态"
        if family.endswith("control-flow"):
            return "控制数据或间接目标未被完整约束导致控制流偏转"
    if family == "web.ssrf" and low.startswith(("依赖查找", "外部依赖")):
        return "服务端代理对目标地址的校验与实际连接不一致"
    if family == "web.sqli":
        if re.search(r"盲|boolean|时间|延迟", low):
            return "查询真假或时间差异形成可重复的盲注 oracle"
        if re.search(r"排序|order|列名", low):
            return "排序或标识符位置未参数化导致查询结构可控"
        if re.search(r"二阶|second", low):
            return "一次写入在后续查询中重新解释导致二阶查询注入"
        if re.search(r"union|联合", low):
            return "结果拼接路径未隔离导致查询结构与数据边界混淆"
        return "查询构造把外部输入重新解释为数据库语法"
    if family == "web.file-boundary":
        if re.search(r"上传|upload|put|jsp|执行|解析器", low):
            return "文件上传与后端处理器边界不一致导致内容被当作代码处理"
        if re.search(r"备份|zip|bak|源码|实现细节|source|githack", low):
            return "备份或编译产物暴露导致实现边界失守"
        if re.search(r"iconv|filter|编码转换", low):
            return "编码转换链改变文件内容边界并形成可写路径"
        if re.search(r"range|范围|整数溢出|回环", low):
            return "范围参数溢出导致文件读取边界回环或扩张"
        if re.search(r"路径|目录|path|规范化", low):
            return "路径规范化与最终资源访问不一致导致越界"
    if family == "web.auth" or family == "web.session":
        if re.search(r"默认密码|默认口令|password|凭据", low):
            return "默认凭据未轮换导致认证边界失效"
        if re.search(r"重放|replay|nonce|新鲜度", low):
            return "会话新鲜度或重放窗口未与身份绑定"
        if re.search(r"权限|admin|鉴权|授权", low):
            return "权限字段与实际资源身份未绑定导致越权"
    if family == "web.parser":
        if re.search(r"长度|分块|chunk|重复字段|cl|te|请求头", low):
            return "多层解析对长度或重复字段解释不一致导致消息边界错位"
        if re.search(r"编码|规范化|unicode|url", low):
            return "规范化顺序不一致导致同一输入在不同层呈现不同语义"
    if family == "web.deserialization":
        if re.search(r"生命周期|回调|魔术方法|对象图|pop", low):
            return "对象恢复顺序触发未预期的生命周期回调"
        return "不可信数据被恢复为带行为的对象导致类型边界失效"
    if family.startswith("crypto"):
        # Re-specialize titles canonicalized by a previous broad pass.
        if family == "crypto.rsa" and (low.startswith("流式状态") or low.startswith("随机源")):
            return "RSA 公开量泄露代数关系并降低私钥或明文恢复门槛"
        if family == "crypto.constraint" and low.startswith(("流式状态", "随机数")):
            return "约束关系泄露使未知量空间可由样本逐步收缩"
        if family == "crypto.random" and low.startswith(("流式状态", "随机数")):
            return "随机源或种子复用使秘密状态可由样本关系预测"
        if family == "crypto.signature" and low.startswith(("流式状态", "随机源")):
            return "签名状态或随机数复用导致秘密关系可由多次样本恢复"
        if "rsa" in low:
            if re.search(r"低指数|small.?e|广播|broadcast", low):
                return "RSA 公钥指数与消息关系不足以提供安全冗余导致明文可恢复"
            if re.search(r"共因子|公因数|gcd|因子", low):
                return "RSA 模数共享因子使私钥可由公开关系恢复"
            return "RSA 公开量泄露代数关系并降低私钥或明文恢复门槛"
        if family == "crypto.stream" and re.search(r"xor|异或|rc4|流密码|keystream|密钥流", low):
            return "流式状态或密钥流复用使样本关系可消除未知量"
        if family == "crypto.random" and re.search(r"nonce|随机数|签名", low):
            return "随机源或种子复用使秘密状态可由样本关系预测"
        if family == "crypto.signature" and re.search(r"nonce|随机数|签名", low):
            return "随机数或签名状态复用导致秘密关系可由多次样本恢复"
        if family == "crypto.block":
            return "分组模式或填充边界泄露状态关系并改变密文语义"
        if family == "crypto.oracle":
            return "解密或验证反馈形成可重复的侧信道 oracle"
    if family.startswith("reverse"):
        if family == "reverse.obfuscation" and low.startswith("编译产物"):
            return "表面控制流与真实状态机分离但数据依赖仍可追踪"
        if family == "reverse.vm" and low.startswith("表面控制流"):
            return "编译产物或虚拟机状态暴露使高层控制流可恢复"
        if family == "reverse.vm" and re.search(r"字节码|反编译|pyc|vm|虚拟机", low):
            return "编译产物或虚拟机状态暴露使高层控制流可恢复"
        if family == "reverse.obfuscation" and re.search(r"混淆|自修改|花指令", low):
            return "表面控制流与真实状态机分离但数据依赖仍可追踪"
    if family.startswith("supply-chain"):
        return "依赖查找、缓存与执行之间缺少来源和完整性绑定"
    if family.startswith("ai"):
        return t
    if family == "general.boundary":
        if re.search(r"实现细节|源码|字节码|反编译|编译产物|JS|Python", low):
            return "实现暴露或编译产物泄露使逻辑边界可恢复"
        if re.search(r"元数据|作者|文档|隐写|取证", low):
            return "非业务元数据或载体边界泄露可验证的环境事实"
        if re.search(r"哈希|密码|明文|密钥", low):
            return "可观测的哈希或密钥关系降低秘密恢复门槛"
        if re.search(r"供应链|依赖|缓存", low):
            return "外部依赖来源与执行边界未绑定导致状态可替换"
        if re.search(r"权限|口令|认证|会话", low):
            return "身份、权限字段与实际资源未绑定导致边界失效"
        if re.search(r"路径|文件|目录|上传|读取", low):
            return "资源路径、规范化与最终处理器解释不一致导致边界失效"
    if family.startswith("algorithm"):
        if re.search(r"重放|口令|密码|认证|预设", low):
            return "可重放凭据或默认状态未与身份和新鲜度绑定"
    return t


FAMILY_CORE = {
    "web": "先还原输入经过的解析、规范化、授权和最终解释四个边界，再验证哪一层改变了语义。",
    "binary": "先画出对象布局、生命周期、控制数据和保护条件，再验证局部状态变化是否能组合成稳定原语。",
    "crypto": "先把公开量、未知量、泄露关系和验证约束写成方程，再判断信息量是否达到可解阈值。",
    "reverse": "先恢复真实状态机、数据流和控制流，再把表面混淆与可迁移的输入输出关系分开。",
    "forensics": "先固定证据来源、顺序、格式和完整性校验，再判断不同材料能否闭合为同一事实。",
    "encoding": "先确定分组、顺序、字符集和规范化规则，再解释高层语义或恢复未知映射。",
    "protocol": "先画出会话状态、字段边界和解析顺序，再验证不同组件之间是否共享同一协议契约。",
    "network": "先画出接口、路由、邻居和信任边界，再判断数据是否能跨段到达更高权限服务。",
    "ai": "先区分数据、指令、工具和权限，再验证模型输出是否改变了代码层的真实状态。",
    "ctf": "先定义题目的测量目标和独立验证器，再判断动态实例、诱饵或组合步骤是否服务于该目标。",
    "blockchain": "先画出地址派生、账户生命周期、资金池和权限状态，再检查重建、关闭和结算是否保持隔离。",
    "supply-chain": "先画出查找、下载、解包、加载和执行的完整来源链，再验证每个转换是否有完整性和权限约束。",
    "general": "先把现象拆成输入、状态变化、边界检查和结果四段，再验证改变一个成立条件是否会改变结果。",
}

FAMILY_EVIDENCE = {
    "web": "至少记录原始输入、规范化后的值、授权判断和最终解释结果；四者不一致时才可证明边界问题。",
    "binary": "至少记录对象布局、生命周期转移、保护条件和触发前后的可重复状态差异。",
    "crypto": "至少给出样本、代数或统计关系、约束强度和独立验证结果，避免把一次可读输出当作证明。",
    "reverse": "至少同时使用静态结构、受控执行和状态输出三类证据，区分真实路径与伪代码表象。",
    "forensics": "至少保留来源、顺序、格式和完整性校验四类证据，排除单一诱饵或偶然匹配。",
    "encoding": "至少验证字符覆盖、分组边界和已知样本往返结果，确认恢复的是规则而不是巧合。",
    "protocol": "至少比较不同阶段的状态、字段解析和响应差异，证明检查范围与转发范围一致或存在缺口。",
    "network": "至少确认接口、路由、邻居和服务权限的实际观测，不用单个端口或标题推断完整路径。",
    "ai": "至少比较干净与污染、允许与拒绝、模型输出与代码执行三个层面的结果。",
    "ctf": "至少提供独立评分器、边界条件和失败语义，证明题目测量的是目标机制而不是猜测或复制。",
    "blockchain": "至少比较创建、使用、关闭和重建四个状态，验证地址、资金和权限是否同步变化。",
    "supply-chain": "至少记录来源标识、完整性校验、解包内容和执行权限，确认数据没有在链路中变成未授权动作。",
    "general": "至少给出输入变化、状态变化和结果差异三点证据，并说明一个反例或失效条件。",
}


def specific_contract(family: str, title: str) -> tuple[str, str]:
    """Return a verification contract and a derivation recipe.

    The contract is keyed by mechanism sub-family, not by source article, so
    it remains useful after a node is moved to another corpus.
    """
    t = title.lower()
    if family == "web.sqli":
        return (
            "记录输入经过的转义层、最终查询语义、真/假响应差异和参数化后的对照结果。",
            "先还原数据库实际语法，再构造最小真假 oracle；关闭字符串拼接或改用参数化后，结果应消失。",
        )
    if family == "web.parser":
        return (
            "分别记录发送端、代理端和接收端看到的边界、长度、重复字段与规范化结果。",
            "先比较各解析器对同一字节的解释，再固定边界并重编码；若所有层共享同一语义，差异路径应失效。",
        )
    if family == "web.deserialization":
        return (
            "记录解析前的类型约束、对象构造、校验顺序和请求结束时的回调行为。",
            "先把对象恢复限制为数据结构，再关闭魔术方法或延后校验；若副作用消失，根因就是生命周期顺序。",
        )
    if family in {"web.ssrf", "web.file-boundary", "web.upload"}:
        return (
            "记录输入规范化后的目标、存储位置、响应处理器和最终权限，不能只看表面状态码。",
            "先固定最终目标或文件类型，再分别关闭解析差异、重定向和执行处理器，定位真正跨越的边界。",
        )
    if family in {"web.auth", "web.session"}:
        return (
            "记录凭据或会话的生成时机、绑定对象、重放窗口和权限检查结果。",
            "先验证新鲜度、完整性和身份绑定，再尝试重放或改变默认字段；任何一项缺失都应能解释权限变化。",
        )
    if family in {"web.template", "web.expression"}:
        return (
            "记录表达式的语法树形态、可见上下文、输出位置和下游解释器，区分数据回显与执行。",
            "先限制为显式字段访问，再比较名称调用、成员调用和索引调用；等价语法都被拒绝时才算完成约束。",
        )
    if family.startswith("binary"):
        if "stack" in family:
            return (
                "记录栈布局、泄露来源、写入长度、保护条件和控制转移前后的寄存器状态。",
                "先证明泄露与写入能同时成立，再验证保护条件和调用约定；去掉任一条件后控制流应恢复安全。",
            )
        if "heap" in family or "memory" in family:
            return (
                "记录分配顺序、对象邻接、元数据变化、生命周期和释放后的使用点。",
                "先建立最小布局，再分别关闭重叠、悬空引用和元数据改写；只有状态链闭合才算稳定原语。",
            )
        return (
            "记录指令或对象的真实状态、保护检查、调用约定和触发前后的控制流差异。",
            "先恢复实际状态转移，再替换输入和环境条件；如果结果仍由同一状态关系决定，才可迁移。",
        )
    if family.startswith("crypto"):
        if "rsa" in family or "lattice" in family or "constraint" in family:
            return (
                "记录公开量、未知量、泄露关系、矩阵秩或约束空间，并用独立样本验证候选。",
                "先写出代数关系并估计未知量熵，再检查秩、噪声和唯一性；不满足阈值时不应声称可恢复。",
            )
        return (
            "记录轮函数、状态初始化、密钥生命周期、样本往返和独立解密结果。",
            "先拆开状态与密钥作用，再用已知样本验证变换；更换密钥或轮次后关系仍成立才是机制。",
        )
    if family.startswith("reverse"):
        return (
            "记录静态结构、受控执行轨迹、状态变量和最终输出，区分真实指令流与诱导表象。",
            "先恢复状态机和数据流，再做输入约束或符号求解；替换混淆常量后核心状态关系应保持。",
        )
    if family.startswith("protocol"):
        return (
            "记录握手、状态迁移、字段边界、压缩或解码顺序以及核心服务的实际输入。",
            "先画出完整状态机，再比较每层检查范围与转发范围；一旦两者不同，优先修复层间契约。",
        )
    if family.startswith("ai"):
        return (
            "同时记录干净输入、污染输入、模型输出、工具调用和代码层最终状态。",
            "先把外部内容标成不可信数据，再固定工具权限和审批；若只改变文本就能改变高权限动作，边界仍未闭合。",
        )
    if family.startswith("blockchain"):
        return (
            "记录派生地址、创建、使用、关闭、重建和结算前后的账户与资金状态。",
            "先验证每个生命周期动作是否清除关联状态，再检查资金池和权限是否绑定实例；残留状态即为可复用条件。",
        )
    if family.startswith("supply-chain"):
        return (
            "记录查找键、来源地址、完整性校验、归档内容、解包权限和执行钩子。",
            "先固定来源并验证签名，再隔离解包和执行；任一转换可被替换时都不能把缓存视为可信。",
        )
    if family.startswith("network"):
        return (
            "记录接口、路由、邻居、可达服务和身份边界，验证每一跳的实际连接目标。",
            "先画出网络图，再逐段关闭转发或权限条件；只有跨段关系仍可复现时才是横向机制。",
        )
    if family.startswith("forensics") or family.startswith("stego") or family.startswith("encoding"):
        return (
            "记录原始载体、顺序或采样规则、格式校验和独立重组结果，排除单一工具输出。",
            "先固定证据边界和不变量，再改变排序、采样或编码层；真实机制应在独立校验下保持。",
        )
    return (
        "记录输入变化、状态变化、边界判断和结果差异，并补充一个可重复的失效条件。",
        "先建立最小可观察样本，再关闭一个成立条件并观察结果；最后去掉题目常量确认关系仍可迁移。",
    )


def specific_conditions(family: str, title: str) -> list[str]:
    """Return compact, mechanism-specific preconditions.

    The old corpus used one three-line tuple for nearly every node.  That made
    retrieval technically valid but semantically weak: a reader could not tell
    which observation, state transition, or trust boundary was actually needed.
    These contracts keep the requested five-field format while making the
    conditions useful for transfer to a new target.
    """
    t = title.lower()
    if family == "web.sqli":
        return ["外部输入能到达查询构造点", "转义、拼接或类型转换仍会改变查询语义", "存在可重复的真/假或错误响应差异"]
    if family == "web.parser":
        return ["同一字节流会经过两个以上解析或规范化层", "各层对长度、重复字段或编码的解释可能不同", "差异能改变路由、权限或消息边界"]
    if family == "web.deserialization":
        return ["不可信数据会被恢复为带行为的对象或类型", "类型检查晚于构造或生命周期回调", "回调副作用可通过独立状态观察"]
    if family == "web.ssrf":
        return ["服务端会代替用户解析或请求可控目标", "目标校验与最终连接器使用的地址表示不一致", "响应或副作用能证明请求确实跨越了信任边界"]
    if family in {"web.file-boundary", "web.upload"}:
        return ["输入能影响路径、文件名、存储类型或处理器选择", "规范化、权限检查与最终访问使用的表示不一致", "能观察到越界读取、写入或执行路径的差异"]
    if family in {"web.auth", "web.session"}:
        return ["凭据或会话缺少新鲜度、完整性或对象绑定之一", "权限判断依赖可重放或可修改的字段", "重放、替换或跨对象使用会产生可验证的权限差异"]
    if family in {"web.template", "web.expression"}:
        return ["用户数据进入模板或表达式解释器", "允许的语法与实际可调用对象集合不一致", "输出、状态或副作用能区分数据渲染与执行"]
    if family == "web.sqli":
        return ["外部输入能到达查询构造点", "转义、拼接或类型转换仍会改变查询语义", "存在可重复的真/假或错误响应差异"]
    if family.startswith("binary"):
        if "heap" in family:
            return ["对象分配与释放顺序可被影响或观察", "元数据、邻接对象或悬空引用缺少一致性约束", "状态变化能稳定改变后续分配或间接调用结果"]
        if "stack" in family:
            return ["输入长度或格式能影响栈上控制数据", "保护值、地址或调用约定存在可观测缺口", "控制转移后的寄存器与返回路径可重复验证"]
        return ["索引、长度、指针或间接目标受外部状态影响", "边界检查使用的值与实际访问值可能不一致", "越界或控制流变化能通过崩溃、读写或状态差异复现"]
    if family.startswith("crypto"):
        if any(x in family for x in ("rsa", "lattice", "constraint")):
            return ["公开量与未知量之间存在可写出的代数关系", "泄露信息量达到唯一解或可验证候选的阈值", "候选能用独立样本或公钥关系复核"]
        if "stream" in family:
            return ["同一密钥流、状态或 nonce 被重复使用或部分泄露", "明文、密文或状态之间存在可消除的线性关系", "恢复的关系能在另一段样本上复现"]
        return ["算法状态、密钥生命周期或随机性存在可观测约束", "约束足以区分正确候选与随机猜测", "独立加解密或统计检验能够确认结果"]
    if family.startswith("reverse"):
        return ["程序的真实控制流或状态机可被静态或受控执行观察", "混淆没有同时隐藏状态转移与输入输出约束", "替换常量或输入后核心关系仍可复现"]
    if family.startswith("protocol"):
        return ["消息会经过多个状态或解析阶段", "阶段之间对字段、压缩、认证或边界的契约不一致", "状态迁移与最终服务行为能被完整记录"]
    if family.startswith("ai"):
        return ["外部内容会进入模型上下文或工具输入", "数据与指令、工具权限或审批边界未完全分离", "模型输出能改变后续代码层状态并可回滚验证"]
    if family.startswith("blockchain"):
        return ["账户、地址或资金池存在可重建的生命周期状态", "关闭、重建、结算与权限清理不是同一原子操作", "残留状态能在独立实例或交易序列中复现"]
    if family.startswith("supply-chain"):
        return ["依赖会经过查找、下载、解包、加载或执行转换", "来源、完整性或命名空间至少有一层可被替换", "替换后能观察到加载内容或执行权限的变化"]
    if family.startswith("network"):
        return ["不同网段、接口或身份之间存在可达路径", "路由、邻居发现或服务授权没有绑定同一信任边界", "每一跳的实际连接与权限结果可重复观测"]
    if family.startswith(("forensics", "stego", "encoding")):
        return ["载体包含可重复的顺序、格式、采样或编码约束", "约束足以区分真实信号与随机噪声", "重组结果能通过独立格式或完整性校验"]
    if family.startswith("algorithm"):
        return ["搜索空间或候选关系可被观测反馈缩小", "反馈与目标状态存在单调或可验证联系", "缩小后的候选能在独立输入上复核"]
    if family == "general.boundary" or family.startswith("general"):
        if any(x in t for x in ("认证", "口令", "权限", "会话")):
            return ["身份或权限判断依赖可控字段或默认状态", "校验与实际资源绑定不一致", "跨对象、重放或替换能造成可验证的权限差异"]
        if any(x in t for x in ("文件", "路径", "目录", "上传", "备份", "读取")):
            return ["输入能影响资源路径或处理类型", "规范化与最终访问使用的边界不一致", "越界读取、写入或执行能被独立观察"]
        if any(x in t for x in ("解析", "编码", "边界", "长度", "溢出")):
            return ["同一输入会被多层解析或转换", "检查值与实际解释值可能不同", "解析差异能改变状态、路由或资源边界"]
        return ["输入或外部状态能影响关键处理分支", "校验、状态更新与最终动作不共享同一事实", "改变一个前置条件会产生可重复的结果差异"]
    return ["输入或外部状态能被观察并影响目标处理", "至少一个边界检查、生命周期或权限条件可被改变", "结果差异能通过独立观察或校验重复确认"]


def family_group(family: str) -> str:
    return family.split(".", 1)[0]


def rewrite_node(node: dict, condition_counts: Counter) -> dict:
    original_title = str(node.get("title", ""))
    cleaned_title = clean_title(original_title)
    family = infer_family(node.get("family", "general.boundary"), cleaned_title)
    title = abstract_title(family, cleaned_title)
    group = family_group(family)
    old_explanation = str(node.get("explanation", ""))
    old_evidence = str(node.get("evidence", ""))

    # Legacy nodes carry a generic explanation/evidence wrapper.  Curated 2026
    # nodes have concrete explanations and are preserved.
    legacy_markers = ("源码", "WriteUp", "WP", "flag{", "payload", "外部服务", "结果数据", "题目常量")
    generic_tail = FAMILY_CORE.get(group, FAMILY_CORE["general"])
    if ("可迁移的核心是：" in old_explanation or len(old_explanation) < 80
            or title != original_title or old_explanation.endswith(generic_tail)
            or any(marker.lower() in old_explanation.lower() for marker in legacy_markers)):
        _, derivation_hint = specific_contract(family, title)
        node["explanation"] = (
            f"{title}。{generic_tail}"
            f"具体判断应围绕：{derivation_hint}"
        )
    else:
        node["explanation"] = old_explanation
    if old_evidence.startswith(("抽象证据：", "验证要求：")) or len(old_evidence) < 70:
        evidence, _ = specific_contract(family, title)
        node["evidence"] = f"证据契约：{evidence}"
    else:
        node["evidence"] = old_evidence

    old_derivation = str(node.get("derivation", ""))
    if ("题目常量、实现名称和固定数据" in old_derivation
            or "先把可观察信号分成" in old_derivation
            or "先确认成立条件" in old_derivation
            or len(old_derivation) < 80):
        _, derivation = specific_contract(family, title)
        node["derivation"] = derivation

    # Replace the corpus-wide boilerplate tuple with a mechanism contract.  A
    # curated node may already be more specific, but the old importer used the
    # same generic tuple for almost every record; retaining it would make the
    # five-field format look complete while conveying no useful precondition.
    node["conditions"] = specific_conditions(family, title)

    if "适用于相同" in str(node.get("applicability", "")) or "机制族中的" in str(node.get("scope", "")):
        node["applicability"] = f"适用于 {family} 中具有相同输入、状态和信任边界的实现；更换解析器、版本、权限或布局后必须重新验证。"
    node["scope"] = str(node.get("scope", "")).replace("题解", "研究材料")
    node["family"] = family
    node["title"] = title
    return node


def merge_nodes(nodes: list[dict]) -> list[dict]:
    # Exact title/family merges first.
    exact: dict[tuple[str, str], dict] = {}
    for item in nodes:
        key = (item["family"], " ".join(sorted(tokens(item["title"]))))
        if not key[1]:
            key = (item["family"], item["title"])
        current = exact.get(key)
        if current is None:
            exact[key] = item
            continue
        current["support"] = min(9, current.get("support", 1) + item.get("support", 1))
        if len(item.get("explanation", "")) > len(current.get("explanation", "")):
            current["explanation"] = item["explanation"]
            current["evidence"] = item.get("evidence", current.get("evidence", ""))
    merged = list(exact.values())

    # Near duplicates are merged only within one family and only when the
    # titles share a high fraction of mechanism tokens. This is deliberately
    # stricter than generic fuzzy matching to avoid collapsing distinct ideas.
    by_family: dict[str, list[dict]] = defaultdict(list)
    for item in merged:
        by_family[item["family"]].append(item)
    out: list[dict] = []
    for family, group in by_family.items():
        kept: list[dict] = []
        for item in sorted(group, key=lambda x: (len(tokens(x["title"])), x["title"])):
            a = tokens(item["title"])
            match = None
            for prior in kept:
                b = tokens(prior["title"])
                if len(a) < 4 or len(b) < 4:
                    continue
                overlap = len(a & b) / max(1, min(len(a), len(b)))
                if overlap >= 0.94:
                    match = prior
                    break
            if match is None:
                kept.append(item)
            else:
                match["support"] = min(9, match.get("support", 1) + item.get("support", 1))
                if len(item["title"]) > len(match["title"]):
                    match["title"] = item["title"]
        out.extend(kept)
    return out


def render(nodes: list[dict]) -> None:
    nodes.sort(key=lambda n: (-n.get("support", 1), n.get("family", ""), n.get("title", "")))
    # Canonical rewrites can intentionally describe the same invariant in
    # different families. Keep those records distinct for retrieval by adding
    # an explicit family qualifier instead of silently dropping one.
    seen_titles: set[str] = set()
    for item in nodes:
        title = str(item.get("title", ""))
        if title in seen_titles:
            item["title"] = f"{title}（{item.get('family', 'general')}机制）"
        seen_titles.add(item["title"])
    for number, item in enumerate(nodes, 1):
        item["node_id"] = f"principle-{number:04d}"
        # Keep uncertainty visible rather than inflating confidence. Curated
        # AI/CTF additions and nodes with corroborated merges are stronger.
        if item["family"].startswith(("ai.", "ctf.", "knowledge.")):
            item["confidence"] = "high"
        elif item.get("support", 1) >= 3:
            item["confidence"] = "medium"
        else:
            item["confidence"] = "review"

    JSON_PATH.write_text(json.dumps({"count": len(nodes), "nodes": nodes}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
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
    MD_PATH.write_text("\n".join(lines), encoding="utf-8")
    counts = Counter(item["family"] for item in nodes)
    INDEX_PATH.write_text("\n".join([
        "# 核心原理索引", "", f"节点数：{len(nodes)}", "",
        "| 原理族 | 节点数 |", "|---|---:|",
        *[f"| `{family}` | {count} |" for family, count in sorted(counts.items())], "",
        "正文入口：[CORE-NODES.md](CORE-NODES.md)",
        "机器数据：[CORE-NODES.json](CORE-NODES.json) · [CORE-NODES.jsonl](CORE-NODES.jsonl)",
        "检索索引：[RETRIEVAL-INDEX.json](RETRIEVAL-INDEX.json)",
        "关联图：[PRINCIPLE-GRAPH.json](PRINCIPLE-GRAPH.json)", "",
        "2026 研究台账：[2026-RESEARCH-LEDGER.md](2026-RESEARCH-LEDGER.md)", "",
        "2025 中文 WP 台账：[2025-CN-WP-LEDGER.md](2025-CN-WP-LEDGER.md)", "",
    ]) + "\n", encoding="utf-8")


def main() -> None:
    data = json.loads(JSON_PATH.read_text(encoding="utf-8"))
    nodes = data.get("nodes", [])
    condition_counts = Counter(tuple(item.get("conditions") or []) for item in nodes)
    nodes = [rewrite_node(dict(item), condition_counts) for item in nodes]
    nodes = merge_nodes(nodes)
    render(nodes)
    print(f"质量清洗完成：{data.get('count')} → {len(nodes)}")


if __name__ == "__main__":
    main()
