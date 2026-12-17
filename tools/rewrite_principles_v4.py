#!/usr/bin/env python3
"""Rebuild the public principle language from mechanism signals.

The previous publication pass made every node technically schema-complete, but
many prose fields were assembled from a shared contract and a noisy source
title.  This pass keeps the curated node inventory and stable IDs while
rewriting the visible language around mechanism families, boundary conditions,
observable evidence, and transfer limits.  It deliberately emits no payload,
flag, script, challenge name, or source-specific command.
"""

from __future__ import annotations

import importlib.util
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRINCIPLES = ROOT / "principles"
CORE = PRINCIPLES / "CORE-NODES.json"
CORE_MD = PRINCIPLES / "CORE-NODES.md"
CORE_INDEX = PRINCIPLES / "CORE-INDEX.md"

QUALITY = ROOT / "tools" / "quality_pass.py"
spec = importlib.util.spec_from_file_location("quality_pass_v4", QUALITY)
quality_pass = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(quality_pass)


FAMILY_LABELS = {
    "web": "Web 输入、解析与信任边界",
    "binary": "二进制对象、内存与控制流",
    "crypto": "密码状态、代数关系与可验证泄露",
    "reverse": "逆向状态机、数据流与运行时行为",
    "protocol": "协议消息边界与跨组件状态",
    "network": "网络路径、邻居关系与横向边界",
    "ai": "AI Agent 数据、指令与工具权限",
    "ctf": "CTF 题目设计、测评与竞赛完整性",
    "blockchain": "合约状态、账户生命周期与资金边界",
    "supply-chain": "依赖来源、缓存完整性与执行链",
    "forensics": "取证载体、时间线与交叉证据",
    "encoding": "编码载体、顺序与规范化规则",
    "stego": "隐写载体、采样规则与完整性约束",
    "algorithm": "搜索空间、反馈信号与状态约束",
    "mobile": "移动运行时、组件边界与权限状态",
    "runtime": "运行时对象、继承关系与执行边界",
    "cloud": "云身份、服务配置与权限边界",
    "identity": "身份材料、凭据生命周期与信任关系",
}


GROUP_BASE = {
    "web": (
        "输入必须能到达目标解析、授权或解释层，并且中间表示可以被观察",
        "Web 安全边界要求每一层对同一输入保持一致的语义、身份和权限",
        "输入规范化结果、授权判断与最终副作用必须能逐层对照",
    ),
    "binary": (
        "对象、指针、长度或控制数据的实际状态可以被隔离地观察",
        "边界检查、对象生命周期和实际访问必须引用同一份状态",
        "布局、状态转移和触发前后的寄存器或内存差异必须可复现",
    ),
    "crypto": (
        "公开量、样本或输出之间存在可写出的关系，并能独立验证候选",
        "可观察信息只有在约束强度超过未知量空间时才会改变秘密恢复难度",
        "样本、方程或统计关系与独立验证结果必须同时成立",
    ),
    "reverse": (
        "真实控制流、状态变量或输入输出关系可以通过静态或受控观察获得",
        "表面表示可以变化，但真实状态转移和终止条件决定程序行为",
        "静态结构、受控执行和输出状态必须相互印证",
    ),
    "protocol": (
        "同一消息会经过两个以上的解析、转发或状态处理层",
        "相邻组件必须对消息边界、身份状态和转发范围共享同一契约",
        "每一跳的字段、长度、状态和响应差异都需要单独记录",
    ),
    "network": (
        "存在可观测的接口、路由、邻居或服务权限变化",
        "跨段访问必须同时满足路径可达、身份绑定和目标授权三个条件",
        "每一跳的实际连接目标和权限结果必须独立验证",
    ),
    "ai": (
        "外部内容、系统指令、工具参数和最终动作可以分别观测",
        "数据、指令、工具和权限必须在上下文到执行层之间保持可验证分离",
        "干净输入、污染输入、模型输出和代码层状态需要成对对照",
    ),
    "ctf": (
        "题目存在可测试的目标机制、状态边界和独立验证器",
        "公平性来自目标、反馈、预算和验证规则的一致，而不是隐藏答案",
        "改变一个诱饵或捷径条件后，评分和失败语义必须仍可解释",
    ),
    "blockchain": (
        "账户、实例、资金和权限状态的生命周期可以被逐步观察",
        "资源的创建、使用、关闭和结算必须在同一生命周期契约内同步",
        "调用前后地址、余额、授权和实例状态必须交叉核验",
    ),
    "supply-chain": (
        "依赖查找、下载、缓存、解包和执行之间存在可观测转换",
        "每次来源转换都必须保留同一身份、完整性和权限约束",
        "来源标识、完整性校验、归档内容和执行权限必须逐层比对",
    ),
    "forensics": (
        "至少有两类可独立读取的载体、时间线或身份线索",
        "证据必须在来源、顺序、格式和完整性不变量下闭合",
        "单一工具的输出不能替代跨材料的交叉校验",
    ),
    "encoding": (
        "载体保留可重复的字符、分组、顺序或校验关系",
        "编码层的表示变化不能破坏底层长度、顺序和完整性不变量",
        "已知样本往返、字符覆盖和独立格式校验必须同时通过",
    ),
    "stego": (
        "媒体或文件载体仍保留可观测的统计、几何或校验结构",
        "隐藏信号必须依赖可解释的采样、顺序或变换关系",
        "逆变换后的结果必须通过格式、长度或内容校验",
    ),
    "algorithm": (
        "候选空间、反馈信号和状态更新可以被明确写出",
        "搜索反馈必须与目标状态保持可验证的约束或单调关系",
        "缩小后的候选必须在独立输入上再次验证",
    ),
    "mobile": (
        "组件调用、数据权限或运行时状态可以在隔离环境中观察",
        "组件边界、权限授予和数据流转必须与最终副作用保持一致",
        "调用链、权限状态和组件返回值需要逐步对照",
    ),
    "runtime": (
        "运行时对象、继承关系或动态加载状态可以被受控观察",
        "动态解析结果必须受到类型、来源和调用权限的共同约束",
        "对象结构、解析结果和最终行为需要独立验证",
    ),
    "cloud": (
        "云服务身份、配置或元数据接口可以被隔离读取",
        "主体、资源、凭据和租户边界必须在每次服务调用中重新绑定",
        "身份来源、策略判断和实际资源结果必须交叉核验",
    ),
    "identity": (
        "凭据、身份材料或诊断接口的生命周期可以被观察",
        "可见身份材料必须与不可伪造的主体、对象和新鲜度绑定",
        "生成、传递、使用和失效状态需要形成闭合证据链",
    ),
}


def group_for(family: str) -> str:
    return family.split(".", 1)[0] if family.split(".", 1)[0] in GROUP_BASE else "web"


def family_label(family: str) -> str:
    group = group_for(family)
    return FAMILY_LABELS.get(group, family)


def clean_source(value: str) -> str:
    text = quality_pass.clean_title(str(value or ""))
    text = re.sub(r"(?i)\b(?:nexe|lakesoul|ezcms|ezphp|ezstar|cwp|polaris|mini[- ]?venom|arr3sty0u|chamd5|f1ux)\b", "", text)
    text = re.sub(r"(?i)\b(?:writeup|wp|ctf|比赛|赛事|战队|题解|截图|payload|flag)\b", "", text)
    text = re.sub(r"(?i)\b(?:python|javascript|php|java|linux|windows)\s+(?:脚本|代码|源码|实现)\b", "实现", text)
    text = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b", "地址", text)
    text = re.sub(r"\b\d+(?:\.\d+){1,3}\b", "版本边界", text)
    text = re.sub(r"\b\d{2,}\b", "数值边界", text)
    text = re.sub(r"[_`'\"{}\[\]()]+", " ", text)
    text = re.sub(r"\s*[/+]+\s*", " 与 ", text)
    text = re.sub(r"\s*[:：=]+\s*", "：", text)
    text = re.sub(r"\s+", " ", text).strip(" -:;；,，。:：")
    return text


def variant_labels(raw: str, family: str) -> list[str]:
    t = clean_source(raw).lower()
    labels: list[str] = []
    patterns = [
        (r"长度|size|offset|index|范围|回绕|溢出|参数", "长度与数值边界"),
        (r"解析|编码|url|unicode|大小写|截断|规范化|过滤|waf", "解析与规范化顺序"),
        (r"权限|认证|鉴权|token|jwt|cookie|session|admin|身份", "身份与授权绑定"),
        (r"路径|文件|目录|上传|下载|归档|链接|备份", "资源与处理器边界"),
        (r"uaf|悬空|释放|生命周期|double.?free|重复释放", "对象生命周期"),
        (r"tcache|fastbin|unsorted|堆|malloc|分配器|元数据", "分配器元数据"),
        (r"栈|rop|返回地址|canary|格式化|控制流|跳转", "控制数据与调用约定"),
        (r"随机|种子|nonce|状态|复用|预测", "随机状态与复用"),
        (r"rsa|模数|素数|因子|coppersmith|格|lll|签名|明文|密文", "代数约束与信息量"),
        (r"oracle|盲|时间|延迟|侧信道|反馈", "反馈信道"),
        (r"虚拟机|字节码|opcode|解释器|vm", "解释器状态机"),
        (r"混淆|反调试|自修改|花指令|脱壳", "表面表示与真实状态"),
        (r"dns|http|tcp|udp|websocket|握手|协议|路由|代理", "跨组件协议契约"),
        (r"合约|账户|余额|重入|mint|swap|生命周期", "账户与生命周期"),
        (r"npm|依赖|缓存|ci|runner|构建|发布", "来源与完整性链"),
        (r"ai|模型|prompt|提示|agent|上下文|工具|评测", "数据与执行权限"),
        (r"隐写|像素|crc|采样|媒体|音频|图像", "载体采样与完整性"),
        (r"取证|日志|pcap|注册表|时间线|身份|文件系统", "多源证据闭合"),
    ]
    for pattern, label in patterns:
        if re.search(pattern, t, re.I) and label not in labels:
            labels.append(label)
    if not labels:
        labels.append({"web": "输入到语义的转换", "binary": "状态与边界一致性", "crypto": "关系与约束", "reverse": "状态机与数据流"}.get(group_for(family), "输入与状态边界"))
    return labels[:3]


def choose_rule(family: str, raw: str) -> dict[str, str]:
    """Return a semantic mechanism contract for one source-shaped title."""
    t = clean_source(raw).lower()
    g = group_for(family)
    rules: list[tuple[str, str, str, str, str, str, str]] = []

    if family in {"web.sqli", "web.command", "web.ssrf"}:
        rules += [
            (r"盲|时间|sleep|延迟|oracle|反馈", "反馈差异形成可验证的推理通道", "应用或服务会返回稳定的真假、时间或副作用差异", "同一输入在两种状态下产生可重复的反馈差异", "解释器反馈与业务判断之间的边界", "没有稳定反馈或独立验证时不适用"),
            (r"二阶|写入.*后|后续.*查询|再次解释", "写入阶段的数据在后续解释中改变语义", "一次写入会被另一个请求或任务重新解释", "写入值、二次读取和最终语义必须逐步对照", "持久化边界与再次解释边界", "数据只被当作不可执行的纯值时不适用"),
            (r"union|排序|列|结构|select|字段", "查询结构与数据边界未被分离", "外部值可以影响查询结构或标识符位置", "改变数据值会同时改变查询计划或返回列结构", "数据参数与语法参数的边界", "结构由固定参数化接口完整约束时不适用"),
            (r"动态|函数|call|exec|system|命令|shell|rce", "动态解释入口未限制可达的语义集合", "输入能到达动态调用、命令或脚本解释器", "固定调用目标后副作用消失，而数据值仍可正常传递", "数据到解释器的最后一次转换", "输入无法到达解释器或调用目标不可变时不适用"),
            (r"ssrf|url|代理|内网|metadata|dns|redirect|请求", "目标校验与最终连接目标的解析结果不一致", "服务端会替用户解析或请求受控目标", "记录校验前地址、重定向后地址和实际连接目标", "外部地址到内部服务的信任边界", "服务端不代发请求或目标由固定服务端状态决定时不适用"),
        ]
    if family in {"web.parser", "web.api", "runtime.js"}:
        rules += [
            (r"长度|分块|chunk|cl|te|重复字段|请求头|消息", "多层解析对消息边界的解释不一致", "同一字节流会经过两个以上解析或转发层", "比较每层看到的长度、字段和终止位置", "解析顺序与消息边界", "所有层共享同一解析契约时不适用"),
            (r"unicode|编码|url|截断|大小写|normalize|规范化|过滤|黑名单|replace", "规范化顺序差异改变同一输入的语义", "输入会在校验、存储或解释前经历不同的编码与规范化", "对照原始表示、规范化表示和最终解释结果", "校验表示与使用表示", "所有层在同一规范化结果上检查时不适用"),
            (r"csp|cors|host|origin|header|跨域|信任", "跨层信任字段未经绑定就参与安全决策", "请求头或来源字段可以影响策略、路由或权限", "替换信任字段后只观察策略与实际资源是否同步变化", "元数据到安全决策的绑定", "信任字段由服务端状态重新生成时不适用"),
            (r"类型|弱类型|float|parseint|nan|数字|比较", "类型转换失败路径与正常路径共享状态", "输入可在不同层被解释为不同类型", "分别记录原始类型、转换结果和比较分支", "类型语义与控制分支", "类型在入口处被严格固定时不适用"),
        ]
    if family in {"web.auth", "web.session", "web.access-control"}:
        rules += [
            (r"jwt|alg|jku|公钥|签名|密钥|验签", "令牌算法、密钥来源与验证策略未绑定", "验证方可接受不一致的算法、密钥或主体声明", "固定算法和服务端密钥后，伪造声明应失去作用", "令牌完整性与主体身份", "算法和密钥由服务端固定且主体重新查询时不适用"),
            (r"默认|弱密码|口令|凭据|爆破|枚举|小状态", "低熵凭据或小状态空间泄露认证边界", "认证状态可被有限候选覆盖且反馈可区分", "比较成功、失败和限速分支的差异", "候选空间与反馈信道", "凭据熵、限速和反馈均充分时不适用"),
            (r"权限|admin|idor|对象|资源|越权|授权", "主体、对象与权限判断未形成同一授权事实", "权限字段或对象标识可脱离当前身份被替换", "交换主体或对象后只要授权结果变化即可验证绑定缺口", "身份、对象与动作三元绑定", "每次动作都由服务端重新绑定主体与对象时不适用"),
            (r"session|cookie|重放|fresh|新鲜|状态", "会话完整性依赖可预测或可重放状态", "会话标识、过期或对象绑定缺少一项", "比较原会话、重放会话和跨对象使用的状态", "会话新鲜度与对象绑定", "会话由不可伪造服务端状态原子维护时不适用"),
        ]
    if family in {"web.file-boundary", "web.upload"}:
        rules += [
            (r"路径|目录|path|规范化|traversal|range|范围|偏移", "路径或范围规范化与最终资源访问不一致", "输入能影响资源标识、范围或目录解析", "比较校验前路径、规范化路径和最终打开的资源", "资源标识与访问边界", "资源标识完全由服务端映射且无用户可控范围时不适用"),
            (r"上传|upload|mime|扩展|后缀|处理器|解析", "文件内容校验与最终处理器不一致", "同一文件会经过类型检查和另一个解释器", "交换扩展、内容和处理器后观察最终语义", "内容类型与处理器绑定", "内容只被当作不可执行数据且处理器固定时不适用"),
            (r"zip|tar|归档|symlink|链接|解包", "归档展开或链接解析越过资源根边界", "归档条目或链接在展开时可改变最终路径", "记录归档名、展开名和真实文件系统目标", "归档命名空间与文件系统边界", "展开器拒绝绝对路径、链接和越界组件时不适用"),
            (r"备份|源码|实现|缓存|git|pycache|工件", "实现工件或缓存暴露内部边界", "调试、缓存或备份文件可被外部读取", "移除工件后比较功能面与暴露信息的差异", "部署工件与运行服务边界", "部署流程不产生可访问工件时不适用"),
        ]
    if family in {"web.deserialization", "web.template", "web.expression"}:
        rules += [
            (r"wakeup|destruct|callback|gadget|生命周期|对象图|反序列化", "对象恢复顺序触发可达的生命周期行为", "不可信数据会被恢复为带行为的对象", "把恢复限制为纯数据或关闭回调后副作用应消失", "数据结构到行为回调", "输入只形成不可调用的数据结构时不适用"),
            (r"模板|ssti|ognl|spel|ejs|pug|表达式|eval", "模板上下文把数据访问扩展为可调用行为", "用户数据进入表达式解释器且上下文包含高权限对象", "限制字段访问并比较名称、成员和索引调用", "数据渲染与行为调用", "上下文仅包含纯数据且无可调用对象时不适用"),
            (r"类型|多态|反射|proxy|序列化", "类型边界被动态构造或反射行为穿透", "输入类型在恢复或调用时可以改变", "固定类型与调用集合后观察行为是否消失", "类型约束与调用集合", "类型和调用集合由服务端固定时不适用"),
            (r"过滤|黑名单|编码|unicode|大小写", "序列化表示变化绕过内容过滤", "过滤发生在一种表示而解释发生在另一种表示", "统一表示后重新执行同一过滤对照", "过滤表示与解释表示", "过滤和解释使用同一规范化结果时不适用"),
        ]
    if family == "web.logic":
        rules += [
            (r"余额|价格|购买|退款|守恒|转移|经济", "业务操作的守恒关系在状态转换中被破坏", "发放、消费、退款或转移使用不一致的计算基准", "建立操作前后资源守恒表并比较重复执行结果", "业务状态与结算状态", "所有操作在同一不可变账本上原子结算时不适用"),
            (r"cache|缓存|标志|tested|复用|默认|状态", "一次操作留下的状态被错误复用于另一条路径", "状态标志、缓存或默认值脱离原对象继续生效", "清空或重新绑定状态后比较授权与结果", "状态生命周期与使用范围", "状态在每次操作前原子重建时不适用"),
            (r"race|并发|竞态|并行|窗口", "检查与使用之间存在可利用的时间窗口", "两个并发操作共享可变状态且检查不是原子动作", "改变并发顺序并记录检查与提交的时间线", "时间顺序与状态提交", "检查、使用和提交由同一原子操作保护时不适用"),
        ]
    if family.startswith("binary"):
        rules += [
            (r"uaf|悬空|释放后|生命周期|double.?free|重复释放", "对象生命周期与实际引用不一致", "对象释放或重用后仍存在可达引用", "记录分配、释放、重用和引用访问的完整顺序", "生命周期状态与引用关系", "释放后引用不可达且分配器维护唯一所有权时不适用"),
            (r"tcache|fastbin|unsorted|堆|malloc|分配器|metadata|元数据|overlap|fake chunk", "分配器元数据与对象布局不一致", "分配顺序、块边界或元数据可影响后续重用", "先固定最小布局，再关闭重叠、元数据变化和悬空引用", "分配器状态与对象边界", "分配器元数据和对象生命周期均由可信状态维护时不适用"),
            (r"栈|stack|rop|srop|返回地址|canary|格式化|printf|控制流|ret", "控制数据与调用约定未被完整保护", "输入能影响返回路径、保护值或间接调用目标", "比较保护状态、栈布局和控制转移前后的寄存器", "控制数据与调用约定", "控制数据、保护值和返回路径均不可达时不适用"),
            (r"越界|oob|溢出|overflow|长度|索引|指针|任意读|任意写|vtable", "边界检查使用的值与实际访问状态不一致", "长度、索引、指针或类型转换可被外部状态影响", "对照检查值、实际地址和访问后的相邻状态", "尺寸语义与实际访问", "边界、类型和生命周期在同一状态中原子校验时不适用"),
            (r"内核|kernel|bpf|ioctl|页表|syscall|驱动", "用户可控状态跨越内核或驱动信任边界", "内核接口将用户数据映射为地址、长度或控制状态", "记录用户态输入、内核解释和权限变化", "用户态到特权态的状态转换", "接口只接受不可变的结构化数据且执行权限固定时不适用"),
            (r"沙箱|sandbox|seccomp|容器|namespace|jail|逃逸", "隔离策略与实际可达资源不一致", "受限进程仍可观察或调用未被策略覆盖的资源", "逐项关闭文件、网络、进程和加载能力并比较边界", "策略覆盖范围与真实资源", "策略和资源访问由同一最小权限状态原子约束时不适用"),
            (r"地址|泄露|基址|plt|got|loader|运行库|导入", "地址关系泄露削弱了布局随机化", "存在可验证的地址输出和稳定的相对偏移关系", "比较泄露来源、相对偏移和独立地址校验", "地址观测与隔离边界", "没有地址观测且布局关系每次独立随机时不适用"),
        ]
    if family.startswith("crypto"):
        rules += [
            (r"rsa|模数|因子|素数|coppersmith|连分数|共模|指数", "公开代数关系把未知量空间压缩到可验证范围", "公开量之间存在可写出的同余、因子或低熵关系", "估计未知量熵、关系秩和候选唯一性", "公开关系与未知量空间", "关系不足以达到唯一解或独立验证阈值时不适用"),
            (r"签名|ecdsa|dsa|nonce|验签", "签名随机状态复用使秘密关系可由多次样本恢复", "多次签名共享或部分泄露同一随机状态", "比较随机状态差异、代数约束和独立验签结果", "签名状态与秘密材料", "随机状态独立且无可观测偏差时不适用"),
            (r"随机|种子|prng|lcg|预测|状态", "随机源或种子复用使内部状态可被预测", "输出样本暴露足够的状态关系或低熵种子", "用未参与推导的样本验证预测状态", "随机输出与内部状态", "熵源独立且状态不可观测时不适用"),
            (r"xor|异或|rc4|流|keystream|密钥流", "密钥流或状态复用使样本关系消除未知量", "相同密钥流、初始状态或线性变换作用于多段数据", "比较样本间可消除的关系并用独立格式校验", "状态复用与样本关系", "每段数据使用独立状态且无复用时不适用"),
            (r"aes|des|cbc|ecb|填充|轮函数|分组", "分组模式或填充边界泄露状态关系", "模式、填充或验证反馈把局部状态暴露为可区分结果", "改变一个块或验证条件并观察后续块的差异", "块边界与验证反馈", "模式、填充和验证均为独立不可区分状态时不适用"),
            (r"oracle|盲|侧信道|时间|padding|故障|功耗", "反馈或侧信道把秘密状态映射为可区分输出", "服务或设备响应在秘密相关条件下存在稳定差异", "控制噪声并在独立样本上复核差异", "秘密状态与观测信道", "响应与秘密状态统计独立时不适用"),
            (r"格|lll|lattice|约束|矩阵|方程|求解", "约束关系泄露使未知量空间逐步收缩", "样本、泄露位或结构关系足以构造低维约束", "检查约束秩、噪声和候选的独立验证", "约束强度与未知量熵", "约束秩不足或噪声超过容忍范围时不适用"),
        ]
    if family.startswith("reverse"):
        rules += [
            (r"虚拟机|字节码|opcode|解释器|vm", "解释器状态机暴露了高层输入输出关系", "指令集合、状态寄存器和终止条件可被恢复", "分别验证单条指令、状态转移和最终输出", "字节码状态与高层语义", "没有稳定状态机或输出不可复核时不适用"),
            (r"混淆|反调试|自修改|花指令|脱壳|hook|插桩", "表面控制流与真实状态机分离但数据依赖仍可追踪", "混淆改变表示而未同时隐藏输入输出约束", "替换混淆常量或执行环境并比较真实状态", "表面表示与真实数据流", "混淆同时隐藏状态转移且无受控观测时不适用"),
            (r"约束|求解|校验|可逆|状态|置换|迷宫", "可逆状态关系把未知输入约束到有限候选", "每一步变换或校验都可被形式化表示", "逐步替换输入并检查中间不变量和终态", "状态转移与终止条件", "变换不可逆且没有独立约束时不适用"),
            (r"补丁|cve|静态|调用链|数据流|函数|反编译", "实现差异与数据流共同约束真实行为路径", "程序结构或补丁差异可以被静态和动态交叉观察", "比较修改前后路径并用受控输入确认分支", "代码表示与行为路径", "没有可比实现或无法观察路径时不适用"),
        ]
    if family.startswith("protocol") or family.startswith("network"):
        rules += [
            (r"dns|递归|放大|udp|响应|反射", "请求成本与响应规模的协议关系失衡", "服务会代发或放大与请求不成比例的响应", "比较请求、递归路径、响应规模和源地址绑定", "请求资源与响应资源", "响应规模受严格配额且源地址不可伪造时不适用"),
            (r"http|请求头|authority|host|websocket|握手|代理|解析", "相邻组件对消息边界或会话状态的解释不一致", "消息会经过多个代理、网关或协议状态机", "逐跳记录字段、长度、状态和最终副作用", "组件间协议契约", "所有组件共享同一解析器和状态机时不适用"),
            (r"路由|横向|邻居|arp|域|kerberos|ntlm|身份", "可达路径与身份授权边界没有同步收紧", "主机或服务之间存在可观测的转发与凭据关系", "逐段验证路由、身份和目标权限", "路径可达与身份授权", "网络分段和主体授权原子绑定时不适用"),
        ]
    if family.startswith("ai"):
        rules += [
            (r"提示|prompt|上下文|越狱|泄露|注入", "数据与指令边界被上下文混合打破", "外部文本可改变系统指令或工具选择", "比较标记为数据和标记为指令的同一内容", "上下文来源与指令优先级", "模型输出不触达高权限状态时不适用"),
            (r"评测|基准|速度|token|batch|精度|轨迹", "最终结果不能单独代表策略或迁移能力", "评测目标、预算和验证器允许表面捷径", "分离策略、轨迹、资源预算和最终结果", "能力测量与验证器", "目标、预算和验证器都独立固定时不适用"),
            (r"具身|传感|动作|物理|控制", "感知到动作的闭环误差会累积为权限或安全状态变化", "系统输出可以直接改变外部环境或执行器状态", "分别记录感知、规划、动作和反馈误差", "感知状态与动作权限", "模型输出只产生低权限建议时不适用"),
        ]
    if family.startswith("ctf"):
        rules += [
            (r"动态|实例|验证器|状态|公平", "动态状态与独立验证器比静态混淆更能保持公平", "题目实例可以变化但目标机制和反馈契约稳定", "更换实例后比较目标、反馈和评分是否等价", "实例化状态与公平边界", "变化同时改变学习目标或没有独立验证器时不适用"),
            (r"诱饵|假|ai|捷径|爬虫|反", "诱饵只有在失败语义可验证时才有测评价值", "自动化流程容易把第一条输出当成最终结果", "比较表面通过与最终状态验证的差异", "表面输出与最终证明", "诱饵影响题外系统或没有人工验证路径时不适用"),
            (r"组合|多阶段|跨模块|设计", "组合题的难点来自状态连续性而非步骤堆叠", "阶段输出构成下一阶段的输入且存在明确契约", "跳过任一阶段都应破坏后续不变量", "阶段契约与状态传递", "阶段之间没有真实状态关系时不适用"),
        ]
    if family.startswith("blockchain"):
        rules += [
            (r"重入|回调|外部调用|资金", "状态更新与外部调用顺序不一致导致生命周期可重入", "外部调用发生在资源状态提交之前", "比较更新前调用和更新后调用的余额与权限", "状态提交与外部回调", "状态先提交且回调无可变权限时不适用"),
            (r"mint|burn|swap|fee|权限|owner|授权", "账户、实例和资金权限没有在同一操作中绑定", "管理函数或资源标识可脱离当前主体被替换", "交换主体、实例和资金路径后重新核验", "账户身份与资源实例", "每个动作都由同一账本和主体原子授权时不适用"),
            (r"merkle|proof|验证|哈希", "证明路径的顺序或域分离不足以唯一绑定叶子", "验证器接受多个等价排列或未绑定的上下文", "改变叶子、顺序和域标签并比较验证结果", "证明结构与上下文绑定", "证明编码和域分离严格固定时不适用"),
        ]
    if family.startswith("supply-chain"):
        rules += [
            (r"缓存|cache|依赖|npm|preinstall|发布|构建", "依赖查找、缓存与执行缺少来源和完整性绑定", "缓存命中或安装钩子可以改变最终执行内容", "比较来源、校验、缓存命中和执行权限", "构建来源与执行身份", "来源、签名和缓存键原子绑定时不适用"),
            (r"ci|runner|oidc|secret|令牌|权限", "构建环境的身份权限超出任务边界", "不可信变更可以触达高权限构建或发布状态", "分离触发来源、令牌范围和发布动作", "触发身份与发布权限", "每个任务使用短期最小权限身份时不适用"),
        ]
    if family.startswith("forensics") or family.startswith("stego") or family.startswith("encoding"):
        rules += [
            (r"顺序|时间|元数据|多源|日志|pcap|文件系统", "多源证据只有在顺序和身份关联后才能闭合", "单份材料存在歧义但多份材料共享可验证标识", "改变一个片段后至少两个独立约束应同时失效", "证据身份、顺序与完整性", "只有单一载体且无独立校验时不适用"),
            (r"crc|校验|压缩|采样|像素|隐写|编码|字符", "载体不变量把隐藏或编码结果约束到可验证范围", "载体格式、顺序或校验仍然保留", "用独立格式校验和往返结果确认恢复规则", "载体表示与恢复规则", "恢复结果无法通过独立格式校验时不适用"),
        ]

    for pattern, title, condition, signal, boundary, exclude in rules:
        if re.search(pattern, t, re.I):
            return {"title": title, "condition": condition, "signal": signal, "boundary": boundary, "exclude": exclude,
                    "variant": variant_labels(raw, family)[0]}

    base = {
        "web": ("输入在多层处理后改变语义", "输入可到达至少一个解析或解释边界", "比较原始输入、规范化结果和最终状态", "输入语义与最终副作用", "边界由固定服务端状态原子维护时不适用"),
        "binary": ("对象状态与实际访问边界不一致", "对象、指针或控制数据受外部状态影响", "比较检查状态、实际访问和后续状态", "对象状态与访问边界", "所有状态由一致的生命周期和边界检查保护时不适用"),
        "crypto": ("可观察关系把未知量空间压缩到可验证范围", "至少存在一个可写出的公开关系", "估计约束强度并用独立样本复核", "公开关系与未知量", "关系不足以形成独立可验证候选时不适用"),
        "reverse": ("真实状态转移比表面表示更能解释结果", "存在可观察的输入、状态和输出关系", "对照静态结构、受控执行和最终输出", "表示层与真实状态机", "没有稳定状态或输出约束时不适用"),
    }.get(g, ("输入、状态和结果之间存在可验证边界关系", "至少有一个状态变化可以被独立观察", "比较成立与关闭一个条件后的结果", "输入状态与结果", "没有可观察状态差异时不适用"))
    return {"title": base[0], "condition": base[1], "signal": base[2], "boundary": base[3], "exclude": base[4],
            "variant": variant_labels(raw, family)[0]}


def unique_title(contract: dict[str, str], raw: str, family: str, seen: set[str]) -> str:
    base = contract["title"]
    labels = variant_labels(raw, family)
    candidates = [base]
    for label in labels:
        candidates.append(f"{base}（{label}）")
    if len(labels) > 1:
        candidates.append(f"{base}（{labels[0]}与{labels[1]}）")
    # If two materials collapse to the same semantic boundary, retain a
    # readable condition branch instead of leaking a case name or payload.
    candidates.append(f"{base}（{contract['variant']}边界）")
    for candidate in candidates:
        if candidate not in seen:
            seen.add(candidate)
            return candidate
    ordinal = 2
    while f"{base}（同族条件变体{ordinal}）" in seen:
        ordinal += 1
    candidate = f"{base}（同族条件变体{ordinal}）"
    seen.add(candidate)
    return candidate


def split_steps(text: str) -> list[str]:
    parts = [x.strip(" 。") for x in re.split(r"[；;。]", text) if x.strip(" 。")]
    return parts[:4] or [text]


def rebuild() -> None:
    data = json.loads(CORE.read_text(encoding="utf-8"))
    old_nodes = data.get("nodes", [])
    seen: set[str] = set()
    nodes: list[dict] = []
    for old in old_nodes:
        family = str(old.get("family") or "general.boundary")
        raw_title = str(old.get("title") or "")
        contract = choose_rule(family, raw_title)
        title = unique_title(contract, raw_title, family, seen)
        group = group_for(family)
        base_condition, base_relation, base_signal = GROUP_BASE[group]
        boundary = contract["boundary"]
        conditions = [
            contract["condition"],
            f"优先观察{contract['signal']}，并确认{base_signal}",
            f"只有当“{title}”对应的{boundary}出现可重复差异时才成立",
        ]
        explanation = (
            f"{title}关注的是{boundary}。当{contract['condition']}时，"
            f"局部状态差异会改变后续处理，具体表现为{contract['signal']}。"
            f"需要保持的不变量是：{base_relation}；因此判断重点是状态关系是否成立，"
            "而不是某个固定字符串是否出现。"
        )
        evidence = (
            f"观察：{contract['signal']}。"
            f"对照：统一或关闭“{boundary}”后，{title}对应的差异应消失；"
            "若差异仍存在，应先排除其他状态变量。"
        )
        derivation = (
            f"先固定输入、状态和信任边界；再记录{contract['signal']}；"
            f"最后只改变“{title}”的一个成立条件，检查{boundary}是否仍保持。"
        )
        exclusion = re.sub(r"(?:时)?不适用[。；。]?$", "", contract["exclude"]).strip("。； ")
        applicability = (
            f"适用于{family_label(family)}中的“{title}”机制及其同构实现；"
            f"迁移前必须重新确认{contract['condition']}。"
            f"若{exclusion}，则不适用。"
        )
        aliases = list(dict.fromkeys([title, contract["variant"], family, boundary]))[:8]
        machine = {
            "ontology": {"domain": group, "family": family, "level": "mechanism", "aliases": aliases},
            "preconditions": conditions,
            "observables": [contract["signal"], boundary],
            "invariants": [base_relation, f"{boundary}必须在替换实例后仍成立"],
            "mechanism": explanation,
            "derivation_steps": split_steps(derivation),
            "failure_modes": [contract["exclude"], "只观察到一次结果而没有独立对照"],
            "applicable_when": [applicability],
            "not_applicable_when": [contract["exclude"]],
            "retrieval_summary": f"{family}｜{title}｜前提：{conditions[0]}｜信号：{contract['signal']}｜边界：{boundary}",
        }
        node = {
            "node_id": old.get("node_id"),
            "title": title,
            "family": family,
            "scope": f"{family_label(family)}；本节点聚焦：{boundary}。",
            "conditions": conditions,
            "explanation": explanation,
            "evidence": evidence,
            "derivation": derivation,
            "applicability": applicability,
            "support": old.get("support", 1),
            "confidence": "curated",
        }
        node.update(machine)
        nodes.append(node)

    CORE.write_text(json.dumps({"count": len(nodes), "nodes": nodes}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    jsonl = "\n".join(json.dumps(node, ensure_ascii=False, separators=(",", ":")) for node in nodes) + "\n"
    (PRINCIPLES / "CORE-NODES.jsonl").write_text(jsonl, encoding="utf-8")
    render_markdown(nodes)
    families = Counter(node["family"] for node in nodes)
    CORE_INDEX.write_text("\n".join([
        "# 核心原理索引", "",
        f"当前发布层：{len(nodes)} 个机制节点；正文只保留可迁移原理，不复制 WP、Payload 或脚本。", "",
        "| 原理族 | 节点数 |", "|---|---:|",
        *[f"| `{family}` | {count} |" for family, count in sorted(families.items())], "",
        "正文入口：[CORE-NODES.md](CORE-NODES.md)",
        "机器数据：[CORE-NODES.json](CORE-NODES.json) · [CORE-NODES.jsonl](CORE-NODES.jsonl)",
        "检索索引：[RETRIEVAL-INDEX.json](RETRIEVAL-INDEX.json) · [PRINCIPLE-GRAPH.json](PRINCIPLE-GRAPH.json)", "",
        "每个节点均按：案例范围 → 成立条件 → 原理 → 证据与推导 → 适用范围读取。", "",
    ]) + "\n", encoding="utf-8")
    print(f"原理语言重建完成：{len(nodes)} 个节点；{len(families)} 个原理族；唯一标题 {len(seen)}")


def render_markdown(nodes: list[dict]) -> None:
    lines = [
        "# 核心原理库", "",
        f"当前发布层共 **{len(nodes)} 个机制节点**，按原理族组织。这里不复制 WP、Payload、脚本或题目结果；材料只负责帮助抽象，正文只保留可迁移关系。", "",
        "节点固定采用五段式：案例范围、成立条件、原理、证据与推导、适用范围。阅读时先看成立条件，再看证据和不适用边界。", "",
    ]
    for node in nodes:
        lines += [
            f"## {node['node_id']} · {node['title']}", "",
            "### 案例范围", "", node["scope"], "",
            "### 成立条件", "", "- " + "\n- ".join(node["conditions"]), "",
            "### 原理", "", node["explanation"], "",
            "### 证据与推导", "", node["evidence"], "", node["derivation"], "",
            "### 适用范围", "", node["applicability"], "",
        ]
    CORE_MD.write_text("\n".join(lines), encoding="utf-8")


if __name__ == "__main__":
    rebuild()
