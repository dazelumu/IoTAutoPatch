# Project Vuln Repair 技术架构（0.6.0）

`project-vuln-repair 0.6.0` 采用统一的**双平面自主 Agent + 确定性工具集**架构，面向无源码 IoT 固件执行漏洞定位、规则约束修补与三维可靠性验证。控制器掌控隔离重托管、PoC 复现、权威静态事实、补丁交叉编译植入、三维验证门禁与回滚签封；AI Agent 在多轮原生 `tool_calls` 会话中自主推理、调用工具、读取反例并迭代修正，不直接访问宿主机文件系统或裁定验证通过。

## 1. 端到端控制流

```text
原始固件 / rootfs
  └─▶ triage & intake（shrs → firmae → greenhouse → firmwell；安全物化私有 rootfs）
        └─▶ boot-plan / boot-trial（只读推断 + 受控启动与 readiness 验证 → auto-profile.json）
              └─▶ doctor（校验模型、namespace、runtime、架构、协议、profile 与目标 ELF）
                    └─▶ reproduce & baseline-checks & generate-tests（隔离复现故障签名 + 基线正常检查）
                          └─▶ AgenticFirmwareWorkflow（AutonomousRepairAgent ⇄ 16 工具 AciToolBus）
                                ├─ Design-1：get_fault_context / consult_managed_rules /
                                │           commit_root_cause_attribution / load_expert_skill
                                ├─ Design-2：find_xrefs_and_callgraph / decompile_function /
                                │           analyze_cfg_and_paths / send_probe_request /
                                │           trace_runtime_sites / inspect_site_contract
                                ├─ 补丁合成：stage_candidate_patch（Checked-C 原语或自定义 freestanding C）
                                ├─ Design-3：verify_symbolic_diff（angr+Z3 差分符号验证）
                                │           verify_klaus_guided_fuzz（二进制 AWRP 引导 Fuzz）
                                │           verify_equivalence_matrix（四分区等价类矩阵）
                                └─ 反例回传迭代，三维全绿后 commit_final_verification
                                      └─▶ finalize（回滚复崩 → 重部署复验 → explainability-report.md/.json）
                                            └─▶ 独立离线 repair verify --run
```

## 2. 双平面职责分离与安全不变量

| 平面 | 核心模块 | 职责边界 |
|---|---|---|
| **认知决策平面** | `model.py`、`agent_runtime.py`、`agent_workflow.py` | 完整多轮对话、原生 OpenAI `tools`/`tool_calls`、SSE 流式分片拼装、指数退避重试、滑动窗口上下文压缩；自主决定工具调用顺序、查阅规则、解释反例并生成候选补丁 |
| **确定性工具与宿主平面** | `aci_tools.py`、`managed_skills.py`、`loop.py`、`site_probe.py`、`implant.py` | 执行 16 个正交原子工具、权威锁定 `static_destination_capacity`（拒绝放大上界，允许收紧）、有证据剔除未确认误报汇点、强制 `SKILL.md` 契约门禁（前置工具/原语白名单/活返回值/割集完备）、隔离部署与回滚签封 |

身份与安全不变量：
- **静态身份**：原始固件 SHA256、物化目标二进制/DSO SHA256、PoC 计划及固定功能检查摘要全程绑定；
- **进程与故障身份**：PID、启动时间戳、`cmdline`、可执行映射路径与 SHA256。崩溃类漏洞仅采信非自愿致命信号（`SIGSEGV`、`SIGABRT`、`SIGBUS`、`SIGILL`、`SIGFPE`）；命令注入仅采信预声明 guest 绝对路径 `marker` 的差分存在；非崩溃 HTTP 语义违规由 `semantic_oracle` 基于基线差分裁定；
- **变更与脱敏边界**：baseline → candidate → rollback 全程保留 SHA256 账本；`intake` 禁止提取设备节点、socket、`setuid/setgid` 或越界符号链接；发往模型的证据经脱敏，排除本机路径、密钥与 Cookie。

## 3. 分层与能力注册表

所有外部能力均收敛在封闭注册表内，未注册组合在 `doctor` 阶段显式拒绝：

| 层级 | 模块路径 | 支持能力 |
|---|---|---|
| 架构后端 | `repair_tool/arch/`（`ArchitectureBackend` v2 + `platforms.py` + `ir_dataflow.py`） | `mips32be`、`mips32le`（o32，规范 `lw $t9; jalr`、PIC `split_t9_jalr`、`direct_jal`、56B 第 5–6 栈参转发）；`mips64n32be`（ELF32 MIPS64 N32 BE，`.rela.text` 与 96B `sd`/`ld` trampoline）；`arm32le`（EABI5/EABI4/软浮点 OABI，PLT/PIC、`-fPIC` `R_ARM_GOTOFF32` Xref、`direct_bl`、AAPCS 6 参 trampoline 及 `ET_DYN` 尾段植入）；`aarch64le`（AAPCS64，ELF64 与 17 字 `direct_bl` trampoline）；`text_file` 受控文本策略替换 |
| 权威运行时 | `repair_tool/firmware/runtimes/` + `runtime.py` | `native-proot-mips32be`、`native-proot-mips32le`、`native-proot-mips64n32be`、`native-proot-arm32le`、`native-proot-aarch64le`（独立 user/net/pid/mount namespace + PRoot + QEMU user + UDP/TCP 隔离转发）；另有 `firmae`/`greenhouse`/`firmwell` 仅作只读提取来源 |
| 会话隔离 | `repair_tool/firmware/session/` | Linux namespace 生命周期、Unix socket 私有 HTTP 隧道（`sun_path > 103B` 自动回退短临时目录）、命名空间隔离 `SOCK_DGRAM` UDP 通道与进程清理 |
| 协议与载体 | `protocol.py`、`generic_protocols.py`、`network_protocols.py`、`udp_protocol.py`、`carrier_path.py` | 12 类封闭协议驱动：`http-generic`、`rtsp-ascii-port554`、`udp-snmp-v2c-get-port161`、`udp-netbios-port137`、`udp-dhcp-port67`、`udp-l2tp-port1701`、`udp-ascii-ssdp-msearch-port1900` 及 5 类 HTTP/HNAP/SOAP 驱动；统一递归 `CarrierPath` |
| 设备适配与环境合成 | `repair_tool/firmware/profiles/` | 内置兼容 profile、`GenericDaemonSupervisor`（TCP/UDP readiness 探针、常驻 daemon / `per-request-cgi` / lighttpd FastCGI / TeamF1 `pfrm2.0`）、`boot_plan_rules.py` 静态规则库、`env_synthesis.py`（`DT_NEEDED`、`defaultvalue.gz` XMLDB 种子、`base_rootfs` 挂载）、`nor_shim.py`（排除 ARM OABI）与 `text-policy` |

### 自动设备接入（`BootPlan` 与 `auto-device-profile-v1`）

采用 `adapter: auto` 时，系统通过 `boot_plan.py`、`boot_plan_rules.py` 与 `boot_plan_extensions.py` 对 rootfs 做数据驱动静态只读扫描，识别 Web 服务、`rtspd`、`snmpd`、Vendor init 参数（`runcgi` 前缀、`fastcgi.server`、lighttpd 模块目录、`pfrm_lighttpd_launch_evidence`）、CGI 符号链接别名及依赖库路径，生成 `auto-device-profile-v1`；`boot-trial` 前后由 `env_synthesis.py` 在隔离副本上按需合成运行环境（源 rootfs 只读），实测 readiness 与目标进程身份后标记为 `verified`。

## 4. 三大核心设计（Design-1 / Design-2 / Design-3）

### 4.1 Design-1：受管规则编排与 Checked-C 归因（`cve_attribution.py`、`managed_skills.py`、`patch_primitives.py`）
- 内置 9 份 `repair_tool/firmware/skills/**/SKILL.md` 作为唯一规则事实源（`L1_discovery` 1 份、`L2_remediation` 7 份覆盖 `CWE-787/125/78/22/79/134/287`、`L3_verification` 1 份），支持外部 YAML/Markdown 目录覆盖与 `repair skills` 查询/蒸馏。
- `enforce_skill_contract` 实施硬性门禁：检查前置必调工具、允许原语集合、活返回值禁用 `const_return` 以及多汇点割集覆盖完备性。
- `patch_primitives.py` 提供 9 类声明式原语：`bounds_guard`、`charset_guard`、`allowlist_charset_guard`、`bounded_copy`、`bounded_append`、`formatted_bounds_guard`、`auth_gate`、`const_return`、`path_traversal_guard`，同时也允许 Agent 提交受控自定义 freestanding C 补丁。

### 4.2 Design-2：Endpoint 影响范围分析与修复割集（`binary_decompiler.py`、`impact_scope.py`、`dynamic_debugger.py`）
- **主力反编译**：`binary_decompiler.py` 优先调用缓存化的 `angr` Decompiler（处理 `ET_DYN` 重定位与 `normalize_func_meta` 嵌套解包），并用 `radare2 afvj` 补充栈变量；失败时自动回退 `radare2 pdc`。
- **Xref 与跨函数 BFS**：`arm32.py` 支持两步 GCC `-fPIC` `R_ARM_GOTOFF32` 字符串引用追踪；`impact_scope.py` 沿多跳内部 callee 构建 `trigger_paths`（含 CFG 分支统计与 NVRAM 中转标注），过滤纯字面量参数调用（`unlikely_local_only`），计算 `common_dominator` 与 `multi_sink_cutset`（按 `confirmed > derived`、`hop_depth` 优先级排序）。
- **权威容量与误报剔除**：`aci_tools.py` 记录 `static_destination_capacity` 并强制钳位 Agent 上报容量；支持 `inspect_site_contract(exclude_from_cutset=True)` 仅在无直接源证据、非运行时命中且非崩溃点时剔除派生误报并重算割集。

### 4.3 Design-3：三维可靠性验证与可解释报告
1. **安全性 — 差分符号验证（`symbolic_diff.py`）**：
   - 基线 vs 候选 ELF 在 `redirect_vaddr` 处核验 4 字节真实接管差分（兼容 MIPS32 `split_t9_jalr`）；
   - `angr+Z3` 执行编译植入的 `repair_entry` 机器码（`0xAA` canary 检测越界与 NUL 终止，兼容 `bounded_copy`/`bounded_append` 返回 `1` 语义，支持 `CWE-78/22/79/134` 非空间证明），并辅以 `z3-solver` BitVec SMT 求解 off-by-one、格式前缀膨胀、有符号整数绕过与未修兄弟汇点。
2. **无副作用与彻底性 — 二进制 AWRP 引导 KLAUS Fuzz（`klaus_fuzz.py`）**：
   - 静态对比补丁前后，从基线 `post_call_vaddr`（其次 `redirect_vaddr + redirect_span`）反汇编下游指令提取真实寄存器/内存读写依赖对（`awrp_pairs`）与立即数阈值；
   - 按 `-energy` 优先队列投递 4 类靶向载荷（阈值贴边、编码绕过、伴生字段、强制拦截下游压力）及 Agent 红队载荷，依据响应指纹演化变异并分类失败根因回传给 Agent；报告输出确定性 `SURVIVED` / `BYPASSED`（`esil-awrp-fuzzer` / `awrp-guided-fuzzer`）。
3. **功能完整 — 四分区等价类矩阵与签封（`equivalence_cases.py`、`equivalence.py`、`verify.py`）**：
   - 将 `site_contracts` 静态容量桥接至等价类证据，覆盖 `benign_boundary_class`、`sibling_context_class`、`malicious_attack_class`、`co_occurring_context_class` 四大分区，输出 `EQUIVALENT` / `REGRESSED` 与覆盖级别（如 `4-partition-full`）；
   - 通过 `verify_patch_invariants`（ELF32/ELF64）、3 轮无重启稳定性检查及回滚复崩 + 重部署复验后落盘 `explainability-report.md/.json`。

## 5. 编译植入与多点跳转（`arch/*_implant.py`、`implant.py`、`propose.py`）

- 提案经 `propose.py` 校验：单次最多 `MAX_EDITS = 8` 处编辑，按实际 `[redirect_vaddr, redirect_vaddr + redirect_span)` 区间检测重叠（支持 ARM32 4B `direct_bl` / MIPS32 4B `direct_jal` 相邻 8B/12B 连续汇点）；
- 源码经 `clang -O0 -ffreestanding -fno-stack-protector` 编译并通过指令/重定位验证，按 ELF 类型选择段内空洞、页隔离追加 `PT_LOAD` 或 `ET_DYN` RX 尾部植入；
- `implants` 记录显式持久化 `repair_entry_vaddr`、`redirect_vaddr`、`redirect_span` 与 `post_call_vaddr` 供符号验证与 KLAUS AWRP 提取精确引用；对 `text_file` 目标由 `text_patcher.py` 执行白名单正则替换与回滚校验。
