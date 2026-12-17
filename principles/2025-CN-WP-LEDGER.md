# 2025 中文 CTF WP 导入台账

本台账记录公开中文题解的检索和原理化范围。正文只保存从这些材料中提炼出的机制，不复制原文、代码、旗标、凭据或固定 Payload。

## 已整理来源

| 来源 | 覆盖内容 | 已提取的机制 |
|---|---|---|
| [第五届长城杯 CCB2025](https://blog.qingchenyou.asia/CTF-WriteUP/ccb_wp/index.html) | AI、Web、数据安全 | 训练集触发与控制样本、评测器替身边界、路径规范化、RC4 流量重组 |
| [星芒杯 2025](https://cn-sec.com/archives/4760713.html) | Web、Crypto、Misc | 动态函数分派、字符集往返、文件读取过滤链、JWT 算法绑定、已知明文参数恢复、ECDSA nonce 复用 |
| [京麒 CTF 2025](https://cn-sec.com/archives/4112546.html) | Web、Java | 反序列化类型缓存、JDK 运行库类型面、包装流文件写入 |
| [御网杯 2025 高职组](https://cn-sec.com/archives/4258115.html) | Misc、Crypto、流量、应急 | 多态文件、二维码几何恢复、USB URB 解析、分层编码、前端约束拆分、多源取证 |
| [PolarCTF 2025 冬季赛](https://cn-sec.com/archives/4761447.html) | Misc、Crypto | 多层编码顺序约束、对称变换的样本验证 |
| [重庆市大学生信息安全竞赛 2025](https://cn-sec.com/archives/5061881.html) | Crypto、Misc、Reverse | RSA 参数关系、格式约束和逆向还原，用于补充已有机制的交叉材料 |
| [2025 强网杯部分题解](https://wx.secv.cc/archives/13264) | Misc、Web、Crypto、Reverse、Pwn | SpEL、JWT、RSA、逆向和堆机制的候选检索线索，待补充可读原文后再提升置信度 |
| [第三届长城杯 CISCN 2025 部分题目 WP](https://www.gm7.org/archives/26927) | Web、Crypto、Reverse、AI、流量 | SQL 绕过、反序列化、模板注入、固定 nonce、RSA 分解、AI NaN 后门等候选交叉线索 |
| [强网杯 S9 RealWorld 题解](https://www.ctfiot.com/283579.html) | RealWorld、TrustSQL、Pwn | 数据库导入边界、版本差异和现场验证约束，作为后续专题材料 |
| [0xGame 2025 Week1](https://zeeklog.com/0xgame2025-week1-wpquan-web-misc-reverse-pwn-crypto-osint) | Web、Misc、Reverse、Pwn、Crypto、OSINT | 多模块链路、协议字段和跨类别状态传递的公开线索 |
| [LilCTF 2025 官方题目与题解仓库](https://github.com/Lil-House/LilCTF-2025/tree/main/challenges) | Blockchain、Crypto、Misc、Pwn | 开源题目/容器结构、上传解压边界、题目源代码作为可复现证据 |
| [LilCTF 2025 选手题解](https://blog.candlest.cc/blog/ctf/lilctf-2025) | Web、Reverse、Crypto | 模板渲染黑名单、运行时 XOR/字符表、标准算法外层变换 |
| [LilCTF 2025 Web 题解索引](https://blog.xrntkk.top/) | Web、Java | ZIP 解压路径检查、模板渲染与黑名单边界、RASP/依赖版本差异 |
| [LitCTF 2025 校内赛道](https://idocdown.com/app/articles/blogs/detail/16161) | Misc、Web、Crypto、Reverse、Pwn | 伪加密、SSTI、弱口令、RSA 退化参数、RC4 外层变换、Pickle/XOR |

## 处理规则

1. 只把“成立条件、根因、可观察证据、失效条件、适用范围”写入核心节点。
2. 单篇 WP 不影响原理进入发布层；只要材料已经由项目方筛选并能提炼出可迁移机制，就按原理、成立条件和适用范围整理。
3. 固定地址、账号、密钥、旗标、脚本和 Payload 不进入正文层。
4. 多来源只用于去重、补充边界和发现机制变体，不是原理进入发布层的硬性门槛。
5. 页面不可读、只有摘要或只有最终结果的来源只保留在台账，不强行生成节点。

## 本批导入

本批新增 27 个机制候选，清洗后保留 25 个独立节点，覆盖 AI 评测投毒、路径解析、流量重组、动态分派、JWT 算法绑定、ECDSA nonce、Java 反序列化、文件多态、二维码几何、USB URB、分层编码、模板边界、RSA 退化参数和跨模块 CTF 设计。导入后由 `tools/quality_pass.py` 再做分类、去重和证据契约重写。
