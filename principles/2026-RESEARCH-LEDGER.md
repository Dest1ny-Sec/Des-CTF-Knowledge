# 2026 研究导入台账

这份台账只记录本次增量原理的公开出处与审计范围，不属于 MCP 正文层，也不会被检索器当作题解、Payload 或脚本读取。正文只保留从这些材料中抽出的机制节点。

## 赛事题解与设计复盘

- [GoPWNIt CTF 2026 完整题解索引](https://github.com/nomadrai/GoPWNIt-CTF-Writeup/blob/main/WRITEUPS.md)：覆盖 44 道题；导入重点是多阶段分析、证据验证和动态实例。
- [Huntress CTF 2026: AI Arena 技术题解集](https://github.com/LotusNinjaG2G/huntress-ctf-2026-writeups/blob/main/TECHNICAL_WRITEUPS.md)：覆盖 189 道挑战、三种模式和按队伍变化的结果；导入重点是静态分析、检查点、实例化与工具反馈。
- [CSCTF 2026 Total Warfare 题解](https://github.com/MFisher14/2026-CSCTF-Writeups)：覆盖 108 道题；导入重点是业务逻辑、边界不一致、动态结果和 AI/取证题的证据链。
- [DEDSEC 2026 设计者视角题解](https://murugnn.github.io/dedsec2026-writeup/)：说明诱饵、运行时重建、非标准隐写和多技术组合；导入重点是抗捷径设计，不复制旗标或实现细节。
- [KPMG CTF 2026 SecureBot Support](https://www.sohankanna.com/walkthroughs/securebot-support-ai-llm)：展示系统提示、输出过滤和结构化复述之间的边界；导入重点是“提示词不是访问控制”和“语义等价泄露”。
- [DEF CON AI CTF 的多阶段提示注入复盘](https://adversa.ai/blog/solving-defcon-ai-ctf-with-ai-red-teaming-agent/)：展示多阶段守卫、变换型泄露与防护缝隙；导入重点是分层边界和独立验证。
- [Breaking an AI Guard](https://jakubczak.dev/blog/breaking-ai-guards/)：以三层 AI 守卫解释秘密隔离、输出过滤、spotlighting 和工具最小权限；导入重点是层间转换与代码级控制。
- [Black Hat India 2026 官方 CTF](https://ctf.blackhat-india.com/)：公开说明 Anti-AI 题、动态旗标、平台监控与规则边界；导入重点是实例化、公平性和过程治理。

## AI 出题、AI 评测与反制研究

- [ICOA 2026 官方规则书](https://icoa2026.au/assets/downloads/rulebook-en.pdf)：区分 AI4CTF 与 CTF4AI，覆盖 LLM、检索、分类器、AI 取证和对抗机器学习；导入重点是赛道拆分、同模型同预算和多目标评分。
- [AgentLSD: Evaluating AI Security Agents Under Adversarial Task Contamination](https://arxiv.org/abs/2609.19140)：用假旗标、误导提示、诱饵端点和隐藏线索构造成对实验；导入重点是任务污染、目标劫持和轨迹指标。
- [Capture the Flags: Family-Based Evaluation of Agentic LLMs](https://arxiv.org/abs/2602.05523)：提出语义保持变换的题族和 Evolve-CTF；导入重点是表面变化下的机制泛化。
- [AI In Cybersecurity Education](https://arxiv.org/abs/2603.21551)：比较人机协作、自治 Agent 和混合模式；导入重点是工具交互、提示质量与可追踪提交。
- [Understanding Human-AI Collaboration in Cybersecurity Competitions](https://arxiv.org/abs/2602.20446)：研究人类逐步把更大子任务交给 Agent 的过程；导入重点是上下文瓶颈和过程评估。
- [THCON 2026: Chain of Thought F***s everybody](https://filestore.fortinet.com/fortiguard/research/ctf-ai.pdf)：总结多项赛事中的 AI 治理、诱饵和 AI 原生题设计；导入重点是反爬局限、伪旗标、硬件交互和面向 AI 的题目。
- [We generated half of a national CTF with AI](https://www.worldprogramming.org/posts/we-generated-half-of-a-national-ctf-with-ai-here-is-what-five-audits-and-a-live-replay-found-zmprox)：记录 AI 生成题目的多轮审计、实战回放、每队实例化和 Anti-LLM 题；导入重点是生成后人工审计、动态状态和上线前回归。

## 导入边界

- 仅抽取机制、成立条件、证据推导和适用范围。
- 不导入旗标、凭据、Payload、脚本、题面原文、真实服务地址或可直接复制的利用链。
- 需要版本、实例或赛事背景的内容，只作为原理适用范围的限制，不进入正文标题。
- 本台账用于后续复核和增量更新；MCP 默认只加载 `CORE-NODES.jsonl`、`RETRIEVAL-INDEX.json` 和 `PRINCIPLE-GRAPH.json`。

## 用户提供材料

- 第三届“长城杯”网数智安全大赛题解材料：提炼文件边界、内网分段、沙箱接口、动态分析、表驱动约束和自定义编码原理。
- 2026 阿里 CTF 题解材料：提炼 RPC 授权、请求边界、移动样本、流式变换、RAG 投毒和链上状态生命周期原理。
- 第十届强网杯网络安全大赛题解材料：提炼批量索引错位、缓存状态污染、反序列化生命周期、协议走私、表达式逃逸、供应链缓存和数据库转义差异原理。

上述材料只进入机制抽象层；原文中的地址、账号、凭据、旗标、命令、利用代码和附件均未复制到仓库。

## 2026 中文赛事与公众号增量

本轮继续检索公开中文题解、微信公众号转载摘要和官方开源题解，只把新机制整理进 `materials/2026-wp-intake/PRINCIPLES.json`，不把原文和脚本复制进核心层：

- [LitCTF 2026 Web 方向公众号题解摘要](https://github.com/doudou0308/ctf-wiki/blob/master/Wiki/ctf/summary--litctf-2026-web-wp.md)：宽字节解析、Mako 语义绕过、Go 二进制 JWT 密钥、文档预览文件边界、Actuator/heapdump 密钥暴露。
- [LitCTF 2026 官方题目与题解仓库](https://github.com/ProbiusOfficial/LitCTF2026)：AI 出题、动态平台、容器资源、Crypto/Reverse/Web/Misc 机制和题目回放结构。
- [2026 御网杯 Writeup](https://lfischl.space/2026/05/30/2026CTF/2026%E5%BE%A1%E7%BD%91%E6%9D%AFwp/)：PNG 终止标记尾部载体、LCG 低位流、RSA 仿射相关消息、容器与编码边界。
- [第十届强网杯 2026 题解合集](https://github.com/ThanatosXingYu/qwb2026s10_writeups) 与 [公众号转载文章](https://cn-sec.com/archives/5565408.html)：多轨媒体时序隐写、RFB/Tight 状态、RDPDR 文件重组、批量执行器错位、zkRSA、NTRU 自相关、动态键盘取证。
- [HGAME 2026 WriteUp](https://www.xiaozonglin.cn/hgame-2026-writeup/)：默认参数边界、对象字段与身份状态不一致、原型链污染。
- [奶龙杯 2026 Pwn 题解](https://jishuzhan.net/article/2089240168434647041)：静态链接资源密度、调用约定与栈对齐、受限字符串复制和多阶段干扰识别。
- [第四届黄河流域公安院校赛 WP](https://www.gm7.org/archives/116886)：诱饵校验与真实校验分离、IAT Hook、JWT ECDSA 数学有效性、跨层认证链。
- [QCTF 2026 Pwn 题解](https://cn-sec.com/archives/5620352.html)：字符串终止符导致的部分覆盖、VM/沙箱边界和受限控制流。
- [TSCTF-J2026 Writeup](https://www.cnblogs.com/ch0kk4ku/p/23306302)：图像语义搜索、远程交互线索和多模态证据组合。
- [LitCTF 2026 个人题解](https://blog.azkanna.cn/posts/litctf/litctf/)：SSTV 音频载体、动态二维码定位点和多帧重建。
- [2026 年山东省某市网络安全职业技能大赛 WP](https://cn-sec.com/archives/5405013.html)：编译器特定伪随机实现识别、重复密钥异或和逆向中的实现指纹。
- [CPCTF 2026 / BIGC CTF Writeups](https://bigcctf.cn/)：模数复用 GCD、PRNG 退化状态、PDF 多层对象、前端字体语义和业务不变量等跨方向题解索引。
- [破阵·巅峰 2026 四道题解](https://codechina.net/article/weixin_33935636/395157)：预览路径到文件边界、源码读取和多阶段信息收集的判断链。
- [2026 PolarCTF 春季赛 Misc 公众号转载](https://cn-sec.com/archives/5126149.html)：JPEG/PNG 终止边界、Base64 与二维码的复合载体和日志/文件层分析。
- [第五届钓鱼城杯 2026 公众号题解转载](https://zone.ci/secarticles/wx/554599.html)：环上求逆、RANSAC、带错误点有理函数、CRT 组合、低位长度校验、两阶段栈迁移、UAF 生命周期和部分宽度写入。
- [2026 山城杯 CTF WP](https://xz.aliyun.com/news/93432)：初始化阶段自解密、LFSR 状态链、自定义 VM 符号执行与多层约束恢复。

本轮新增 51 个机制候选，全部按“案例范围—成立条件—原理—证据与推导—适用范围”重写；来源链接只保留在本台账，不要求原理与单篇 WP 一一对应。
