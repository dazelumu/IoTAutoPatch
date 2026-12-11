# 通用化演进路线图

Project Vuln Repair 的演进目标是实现“固件包 + 声明式 PoC → 自动化提取、重托管、漏洞复现、只读定位、补丁生成与多维独立验证”的跨厂商通用修复链路。所有新增固件或能力类别都必须通过确定性测试与真实端到端闭环双重验证。

## 当前基线与边界（0.3.4）

### 已验证闭环范围
截至 **0.3.4**，已完成 **11 个**真实端到端修复与强化版独立 `repair verify`（覆盖 8 个 D-Link 固件）：
- **架构与形态**：MIPS32 BE/LE（o32 ABI），涵盖常驻主程序、加载 DSO（`ET_DYN` `lib/mod_graph_auth.so`）与 per-request CGI（`cgibin`、`hnap_service`、`setconf.cgi`）。
- **协议与漏洞**：80 端口 GET/HEAD（含长 URI `PATH`）、多步认证表单 POST、Basic Auth、HNAP `SOAPAction`/XML 与 49152 端口 SOAP POST；覆盖栈溢出（含状态污染与跨调用者栈槽回溯）与 `system`/`popen` 命令注入。
- **质量与验证保障**：全包已完成无环 Mixin 化拆分与静态架构硬门禁；验证层覆盖 `PATH`、超长 XML 标签、容量边界回填、shell 绕过变异、共现参数旁路探测、结构不变量及连续无重启稳定性检查。

详细证据见 [已验证固件清单](SUPPORTED_FIRMWARE.md)。

### 已落地基础设施（待拓展更多跨厂商验证）
- 封闭式 runtime / architecture / protocol 能力注册表与 `repair doctor` 准入控制；
- 级联提取（SHRS → FirmAE → Greenhouse → Firmwell）与 `boot-plan` / `boot-trial` 自动设备接入；
- lighttpd FastCGI（`fastcgi.server` + `bin-path`）生命周期支持与未对齐访存 `qemu-user` 源码构建方案；
- `http-ascii-hnap-session-port80` challenge-response 登录驱动；
- Source–Copy–Sink–Capacity 证据图、Repair IR 与按字节窗口绑定的源边界容量探测工具链。

### 暂不支持与当前限制
- ARM32、AArch64、x86 等非 MIPS32 架构；
- HTTPS、multipart 上传、任意 HTTP 报文与非 HTTP TCP/UDP 协议；
- 堆溢出、UAF、格式化字符串与整数溢出漏洞闭环；
- 动态污点分析对全部分支自动产出跨字段 `sibling_migration` 目标；
- 物理硬件设备端实际验证。

## 三条接入演进路线

- **路线 A（内置/FirmAE 提取 + 原生运行）**：SHRS / FirmAE 负责解密解包与结构提示，控制器物化私有 rootfs 并在 `native-proot-mips32be/le` 内完成权威验证与植入；
- **路线 B（容器级联补位）**：Greenhouse / Firmwell 作为受控容器级联补位，通过不可信诊断账本与 Boot Trial 进入控制器；
- **路线 C（全栈自主重托管）**：逐步摆脱对外部提取工具的依赖，由控制器直接统筹常见解压格式、标准服务启动模型与跨架构 QEMU 运行时。

## 分阶段推进计划

| 阶段 | 核心目标 | 关键准出指标 |
|---|---|---|
| **P0 架构与验证基线（0.3.4 已达成）** | 完成代码解耦治理、静态架构门禁与多维正确性验证补全 | 全包 `<2000` 行/0 循环/0 跨私有导入；11/11 案例 `repair verify` 与强化检查通过 |
| **P1 兄弟参数流与覆盖率提升** | 补全静态跨参数数据流追踪，降低 `argument_flow_empty` 比例 | `partial` 状态案例进一步收敛至完整 `sibling_migration` `full` 级验收 |
| **P2 协议与新漏洞形态** | 完成 HNAP session 认证闭环；引入格式化字符串模板、响应差分验收与模板参数定位 | 新增跨厂商非崩溃/非标 CGI 目标闭环验证 |
| **P3 架构族扩展（ARM32 / AArch64）** | 对齐 ELF 解析、调用约定、trampoline 编码与 freestanding 交叉编译契约 | 完整通过植入、回滚与重部署集成测试后注册启用 |
| **P4 规模化基准评测** | 面向参考数据集建立自动化分级统计与回归追踪面板 | 明确区分成功闭环率与能力缺失阻塞项，不掩盖失败原因 |
