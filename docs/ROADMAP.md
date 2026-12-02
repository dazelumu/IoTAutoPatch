# 固件修复通用化路线图

## 最终目标

Project Vuln Repair 的长期目标是做一个面向绝大多数 IoT 固件的大模型自动漏洞修复系统：用户提供固件包、可复现 PoC 和必要的验收信息后，系统能自动完成固件识别、文件系统提取、架构识别、隔离重托管、漏洞复现、证据查询、补丁生成、候选部署、回归验证和报告输出，尽量减少手工提取 rootfs、手工适配启动脚本和手工分析架构的工作。

这是一个工程目标，不是当前已经完成的能力。每扩展一类固件，都必须补齐运行时、架构、协议、诊断、doctor、植入、回滚和真实端到端证据，不能只因为 CPU 架构或文件名相似就宣称支持。

## 当前真实能力边界

### 已经有真实闭环证据的范围

当前已有十一个完成真实端到端修复验证的案例。前三个使用 DIR-825 系列的 MIPS32
big-endian `sbin/httpd`；第四个使用 GO-RT-AC750 的 `htdocs/cgibin`；第五、六个使用
DAP-1620 的 MIPS32 little-endian `sbin/lighttpd` 和 lighttpd 加载的
`lib/mod_graph_auth.so`；第七个使用 DCS-5020L 的 MIPS32 little-endian
`bin/alphapd`；第八个和第九个使用 DCS-960L 的 MIPS32 big-endian per-request CGI
`web/cgi-bin/hnap/hnap_service`（两条独立漏洞路径）；第十个使用 DIR-865L 的
MIPS32 little-endian per-request CGI `htdocs/cgibin`，经 49152 端口 SOAP 访问；第十一个使用 DCS-935L 的 MIPS32 big-endian per-request CGI `web/cgi-bin/localrecording/setconf.cgi`：

- 设备/固件：D-Link DIR-825 B 2.03、DIR-825 B1 2.09EUb09beta03、D-Link GO-RT-AC750 A1 1.01b03、D-Link DAP-1620 A1 1.03b08、D-Link DCS-5020L A1 1.15b12、D-Link DCS-960L A1 1.09b02、D-Link DIR-865L A1 1.00B24、D-Link DCS-935L A1 1.10B01；
- CVE：CVE-2025-6291、CVE-2024-57595、CVE-2025-10666、CVE-2024-27683、CVE-2025-2621、CVE-2025-2620、CVE-2019-10999、CVE-2024-44589、CVE-2024-48168、CVE-2018-6530 与 CVE-2026-13545；
- CPU/ABI：MIPS32 big-endian / little-endian，o32；
- 目标服务：DIR-825 使用 `sbin/httpd`，GO-RT 使用 `htdocs/cgibin`，DAP-1620 使用
  `sbin/lighttpd` 及其加载的 `lib/mod_graph_auth.so`，DCS-5020L 使用 `bin/alphapd`，
  DCS-960L 使用 per-request CGI `hnap_service`，DIR-865L 使用 per-request CGI `htdocs/cgibin`，DCS-935L 使用 per-request CGI `setconf.cgi`；
- 访问协议：80 端口受限 ASCII HTTP；包含 GET/HEAD、表单 POST + 多步认证、
  HNAP `SOAPAction` 与 XML body、HNAP challenge-response session，DCS 的
  Basic Auth 查询参数渲染两步，以及 DIR-865L 在 49152 端口的 SOAP POST；
- 漏洞类型：CVE-2025-6291、CVE-2025-10666、CVE-2024-27683、CVE-2019-10999、CVE-2024-44589 与 CVE-2024-48168 为致命内存破坏路线，CVE-2024-57595、CVE-2018-6530 与 CVE-2026-13545 为 OS 命令注入；
- 修复路线：FirmAE diagnostic-only analysis / intake，再由 `native-proot-mips32be` / `native-proot-mips32le` 权威重托管和验收；
- 模型：智谱 GLM-5.3 的 OpenAI 兼容接口；
- 结果：真实 run 均达到 `validated_candidate`；前三项独立 verify 为
  `verified_with_cleanup_warnings`，GO-RT、两条 DAP-1620、DCS-5020L、DCS-960L、DIR-865L 和 DCS-935L 案例为
  `verified`。

完整证据矩阵和解释边界见 [SUPPORTED_FIRMWARE.md](SUPPORTED_FIRMWARE.md)。

这证明的是路线 A 在七个受控样本上可运行，不证明任意固件、任意 MIPS 固件或任意栈溢出漏洞已经可修复。

CVE-2024-57595 案例已完成六步表单 PoC、真实模型定位、wrapper 修复、4/4 最终测试和独立 verify；清理警告仅涉及 root 持有的临时目录删除权限。详见 [../cases/dlink/dir825b-2.03/cve-2024-57595/README.md](../cases/dlink/dir825b-2.03/cve-2024-57595/README.md)。

CVE-2025-10666 案例在 0.3.2 中完成长 `countdown_time` 状态污染链复现、`0x00410618` fresh 注册、runtime marker、wrapper 修复、首轮 4/4 测试、回滚复现和独立重部署 6/6 测试。详见 [../cases/dlink/dir825b1-2.09eu/cve-2025-10666/README.md](../cases/dlink/dir825b1-2.09eu/cve-2025-10666/README.md)。

CVE-2024-27683 案例在 0.3.2 中完成长 `SOAPAction` HNAP 崩溃复现、下游候选反证、`hnap_main:getenv` 源头容量证明、`0x00411f8c` 返回边界归一化、3/3 最终测试和独立 `verified`。详见 [../cases/dlink/go-rt-ac750-a1-1.01b03/cve-2024-27683/README.md](../cases/dlink/go-rt-ac750-a1-1.01b03/cve-2024-27683/README.md)。

CVE-2025-2621 案例在 0.3.2 中完成 MIPS32LE 自动接入、`?uid=` 源头恢复、`0x00412814`
容量 wrapper、2/2 轮内测试、回滚复现和独立 3/3 测试，独立 verify 为 `verified`。详见
[../cases/dlink/dap-1620-a1-1.03b08/cve-2025-2621/README.md](../cases/dlink/dap-1620-a1-1.03b08/cve-2025-2621/README.md)。

CVE-2025-2620 案例在 0.3.2 开发线上完成 lighttpd 加载的 `lib/mod_graph_auth.so`
DSO 修复：PIC/`ET_DYN` 植入、`0x00002364` source 边界归一化、2/2 轮内测试、回滚复现
和独立 3/3 测试，独立 verify 为 `verified`。详见
[../cases/dlink/dap-1620-a1-1.03b08/cve-2025-2620/README.md](../cases/dlink/dap-1620-a1-1.03b08/cve-2025-2620/README.md)。

CVE-2019-10999 案例在 0.3.3 中完成独立轻量 web daemon `bin/alphapd` 修复：
认证 GET `WEPEncryption` 查询参数复现、`0x00444538` fresh 注册、16 字节栈槽容量、
source predicate wrapper、1 轮修复、回滚复现和独立 3/3 测试，独立 verify 为
`verified`。详见
[../cases/dlink/dcs-5020l-a1-1.15b12/cve-2019-10999/README.md](../cases/dlink/dcs-5020l-a1-1.15b12/cve-2019-10999/README.md)。

CVE-2024-44589 案例在 0.3.3 中完成 per-request CGI `hnap_service` 修复：
未认证 HNAP `Login` 请求 `<Action>` 复现、`0x00404154` fresh 注册、按数据形状识别
的 XML 字段来源、32,596 字节栈容量、实测 84,600 字节触发长度、source predicate
wrapper、1 轮修复、回滚复现和独立 3/3 测试，独立 verify 为 `verified`。详见
[../cases/dlink/dcs-960l-a1-1.09b02/cve-2024-44589/README.md](../cases/dlink/dcs-960l-a1-1.09b02/cve-2024-44589/README.md)。

CVE-2024-48168 案例在同一固件、同一目标 ELF 上完成第二条独立路径：异常值是
`soap:Body` 子元素的元素名而非 `<Action>` 文本，落在认证前分发器的
`0x00402324`。目的地址是分发器的 caller 参数，控制器沿唯一调用者回溯一层
在 `main` 帧确定 716 字节容量；source predicate wrapper 1 轮修复，独立 verify
为 `verified`。该案例还修复了 Python PoC 权威计划加载、caller_argument 容量
解析、nomination lock 与 handler coverage 互锁、sink probe 首轮误探四项控制器
缺陷。详见
[../cases/dlink/dcs-960l-a1-1.09b02/cve-2024-48168/README.md](../cases/dlink/dcs-960l-a1-1.09b02/cve-2024-48168/README.md)。

### 已实现但仍需真实验证的扩展基础

- 封闭式 runtime / architecture / protocol capability registry；
- `mips32le` 架构后端与 `native-proot-mips32le` 权威 runtime：DAP-1620 的
  `sbin/lighttpd` CVE-2025-2621、lighttpd 加载的 `lib/mod_graph_auth.so`
  CVE-2025-2620 和 DCS-5020L 的 `bin/alphapd` CVE-2019-10999 已完成真实 GLM 修复
  闭环和独立 verify；PIC/`ET_DYN` DSO 植入也已在真实样本上验证；
- FirmAE compatibility/analysis 的受控 root wrapper、诊断导入和报告绑定；
- Greenhouse diagnostic-only adapter 契约和安全边界；DIR-825 样本的官方容器 rehost 冒烟已通过；
- Firmwell diagnostic-only Docker wrapper 和非权威诊断报告契约；DIR-825 样本的当前成功契约真实 rehost 冒烟已通过；
- `repair doctor` 的 runtime、架构、协议三层能力判断；
- 通用 session 进程/隧道逻辑、runtime 装载逻辑与 DIR-825 profile 分层；
- `repair boot-plan` 的只读常见目标、init 线索和 ELF 架构候选推断；
- 受限 HTTP 表单 POST、Cookie 捕获/重放、声明式多步请求和空文件 marker 验收；
- 诊断账本、只读查询和不可信证据标记；
- schema 化 intake、rootfs 物化和目标身份绑定。

这些是通用化基础设施，不等于新固件已经可用。

### 当前明确不支持或未验证

- MIPS32 little-endian 已完成后端、runtime、自动接入、doctor ready、PoC baseline、真实模型修复和独立 verify 验证；ARM32、AArch64、x86 或其他架构未验证；
- 未验证这十一个已验证样本之外的品牌、机型和目标服务；
- 已注册的受限 POST/auth/多步协议仅在 CVE-2024-57595、CVE-2025-10666 和
  CVE-2019-10999 场景完成真实闭环；HNAP `SOAPAction` 协议仅在
  CVE-2024-27683、CVE-2024-44589 和 CVE-2024-48168 的声明请求中完成真实闭环；
  49152 端口 SOAP 多端口协议仅在 CVE-2018-6530 的声明请求中完成真实闭环；
  HNAP session 已完成真实 `/HNAP1/Login` 路由验证和单元测试，但尚无完成
  challenge-response 登录的真实修复案例；HTTPS、multipart、任意 header/body
  和私有协议仍未支持；
- 未验证堆溢出、UAF、格式化字符串、整数溢出等其他漏洞类型的完整修复闭环；
- 未验证 Greenhouse/Firmwell 产物在其他固件上的 rehost，以及二者产物进入真实模型修复的完整闭环；
- 未验证控制器自建 QEMU runtime 的通用启动能力；
- 未验证真实硬件；
- 不承诺对所有固件都能成功提取、启动或修复。

## 技术路线

### 路线 A：FirmAE 诊断与 intake，本机权威 runtime 验收（当前路线）

FirmAE 只做 compatibility/analysis，导出转换后的映像和元数据；控制器校验产物、物化 rootfs、生成 case，然后使用自己的 `native-proot-mips32be` 运行时完成复现、定位、补丁、回滚和验收。

优点是安全边界清楚，当前 DIR-825 已有真实证据。限制是权威 runtime 和架构后端仍只有 MIPS32BE，FirmAE 的提取结果也必须通过控制器自己的身份与安全校验。

### 路线 B：Greenhouse / Firmwell diagnostic-only 适配（已接入，修复闭环待验证）

Greenhouse 与 Firmwell 作为外部诊断/rehost 源，只提供受控观察结果。它们不能直接授予 `validated_candidate`，所有输出仍要绑定固件 SHA、目标身份和报告 schema，并进入不可信诊断账本。默认尝试顺序是 FirmAE → Greenhouse → Firmwell；只有后端明确确认 rehost 成功才被选中，三者都失败时才进入新 profile/适配设计。

DIR-825 样本已完成真实容器 rehost 和“导出 → 私有 rootfs → 权威 case → doctor”准备链验证。剩余条件是把 Greenhouse/Firmwell 生成的 case 送入真实模型修复闭环，在其他固件上对照审查输出契约，并把启动产物与 profile/runtime 能力持续对齐。

### 路线 C：控制器自建受控 QEMU runtime（长期路线）

为减少对 FirmAE 提取和启动行为的绑定，控制器最终需要能为更多架构生成受控 QEMU/PRoot 启动环境：自动选择机器类型、内核、网络转发、init/target 启动、admin RPC、目标退出归因和事务回滚。

这条路线难度最高，但它是“绝大多数固件通用”的关键组成部分。它不能绕过能力注册表和 doctor；每个 runtime 都必须先证明隔离性、可观测性和确定性，再参与权威验收。

## 分阶段计划

| 阶段 | 目标 | 关键交付 | 明确不做的事 |
|---|---|---|---|
| P0：DIR-825 基线 | 保持 GET/HEAD 崩溃、表单多步 marker 与长值状态写入三条真实闭环稳定 | 0.3.0 文档/目录基线、路线 A 向导、0.3.2 启发式证据链 | 不把 DIR-825 经验夸大为通用支持 |
| P1：输入与诊断泛化 | 让“固件包 + PoC”成为常规输入 | 固件格式识别、品牌/架构线索归一化、BootPlan 候选、FirmAE 报告兼容层、失败原因分类、诊断对照 | 不授权未验证 runtime 修复 |
| P2：架构族扩展 | 从 MIPS32 BE/LE 扩展到常见 IoT 架构 | MIPS32LE 已完成真实闭环；继续补 ARM32、AArch64 后端，ELF/ABI/调用序列/重定向/编译契约和测试 | 不支持没有交叉编译与回滚证明的架构 |
| P3：runtime 泛化 | 降低单固件手工适配 | 参数化 native runtime、数据化 profile、控制器自建 QEMU 路线、启动资产生成、网络/存储隔离模板 | 不为了启动成功放弃身份绑定和事务回滚 |
| P4：协议与服务泛化 | 覆盖常见管理面和服务面协议 | HTTP headers/body/POST/auth、HTTPS、UPnP、私有 TCP/UDP 协议驱动与录制回放 | 不允许模型自由生成任意网络脚本 |
| P5：漏洞类型扩展 | 从栈溢出扩展到更多缺陷 | 堆破坏、UAF、格式化字符串、整数溢出、注入类语义验收和证据查询 | 不把仅能复现崩溃等同于漏洞语义证明 |
| P6：批量评测 | 度量通用化成功率 | 固件语料、成功/失败分层统计、成本模型、失败库、回归基准 | 不只挑选成功样本宣传 |

## 每类新固件的完成标准

一类固件只有同时满足以下条件，才能从“实验样本”升级为“已支持”：

1. 原始固件、提取产物、rootfs、目标 ELF 和 PoC 有稳定 SHA/身份绑定；
2. 至少一个注册 runtime 能隔离启动目标并记录目标退出；
3. 注册架构后端能解析 ELF、分析调用点、编码重定向并交叉编译植入体；
4. 注册协议驱动能确定性编码请求并解析完整响应；
5. doctor 能明确报告 ready 或 unsupported 的原因；
6. PoC 能复现可归因故障，固定功能检查通过；
7. 模型定位必须产生本会话新鲜 `register_patch_site` 证据；
8. 候选部署、回滚、重部署和生成测试全部通过；
9. `repair verify` 不调用模型也能复验；
10. 至少一次真实端到端 run 达到 `validated_candidate`，并记录失败样本和成本。

## 优先扩展顺序

1. **ARM32 常见 IoT 固件：** 扩大设备覆盖面，检验调用约定、重定向和 runtime 模板泛化；
2. **AArch64 新一代设备：** 验证 64 位 ABI、地址空间和编译契约；
3. **独立轻量 HTTP 服务：** alphapd 已通过 DCS-5020L / CVE-2019-10999 完成一个真实样本；继续在同类 daemon 上检验 auto profile 和 runtime 模板泛化，不把单样本扩大为服务类型支持；
4. **HTTP POST/auth/多步管理面：** 巩固 DIR-825 B 2.03 / CVE-2024-57595 命令注入与 DIR-825 B1 2.09EU / CVE-2025-10666 状态污染链两条受限表单 POST 闭环，再扩展到更多设备；
5. **UPnP/私有 TCP 协议：** 再进入非纯 HTTP 服务；
6. **堆破坏/UAF 等内存漏洞：** 在定位证据和语义验收更强后扩展；
7. **Greenhouse 与路线 C runtime：** 与架构扩展并行推进，但不得提前授予权威。

## 成功指标

- 输入侧：用户不再手工提取 rootfs 的固件比例；
- 启动侧：doctor 能给出明确原因的自动启动成功率；
- 复现侧：PoC 可归因复现率和误归因率；
- 定位侧：新鲜位点注册率、平均模型查询数和重定位率；
- 修复侧：`validated_candidate` 比例、回滚成功率、引入新故障率；
- 成本侧：每样本模型调用次数、token 用量、CPU 时间和人工干预次数；
- 安全侧：原始固件 SHA 漂移次数、越界提取拒绝率、私有路径泄漏次数。

所有指标必须同时报告失败样本和成功样本，不能只用成功案例代表整体能力。
