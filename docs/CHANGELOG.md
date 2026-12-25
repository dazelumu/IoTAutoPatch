# 变更记录

本文件保留压缩后的版本历史。详细过程证据与旧发布包保存在被忽略的本机归档中，不进入团队源码树。

## 0.6.0 - 2026-12-25

- **统一双平面自主 Agent 架构重构（移除旧编排模式）**：
  - 移除 `legacy` / `dual_plane` 切换、`repair.firmware_orchestrator`、`--orchestrator` 与 `repair probe-source`；全部 `repair run` 统一由 `AgenticFirmwareWorkflow`（`repair_tool/firmware/agent_workflow.py`）与 `AutonomousRepairAgent`（`agent_runtime.py`）驱动，`loop.py`（`1,526` 行）精简为确定性隔离宿主（仅继承 `site_probe.SiteProbeMixin`）。
  - 删除 22 个遗留状态机模块与 13 个旧测试文件，全包收敛为 **`120` 个模块 / `57,592` 行**，静态架构门禁 0 违规。
- **P0 + P1 去包装与核心加固**：
  - **原生流式工具调用与容错（`model.py`、`agent_runtime.py`、`agent_workflow.py`）**：`ModelClient.receive()` 按 `index` 拼装流式 SSE `delta.tool_calls`；`ask_chat()` 增加瞬时 HTTP/网络/超时/JSON 异常指数退避重试并将失败记入 `model-calls.json`；`WorkingMemory` 支持原生 `assistant(tool_calls)` / `role: "tool"` 历史与单轮多工具执行。
  - **Design-1（`cve_attribution.py`、`managed_skills.py`、`patch_primitives.py`）**：`SKILL.md`（9 份）作为内置规则唯一事实源，新增 `repair cve-analyze` 与 `repair skills`，扩展 `bounded_append`、`formatted_bounds_guard`、`allowlist_charset_guard` 原语；硬门禁聚焦前置工具、原语白名单、活返回值与多汇点割集完备性。
  - **Design-2（`binary_decompiler.py`、`arm32.py`、`impact_scope.py`、`aci_tools.py`）**：`binary_decompiler.py` 改为优先使用带缓存的 `angr-decompiler`（`radare2 pdc/afvj` 回退）；`arm32.py` 支持两步 GCC `-fPIC` `R_ARM_GOTOFF32` 字符串 Xref；`impact_scope.py` 收紧纯字面量参数过滤；`aci_tools.py` 权威锁定 `static_destination_capacity`（拒绝放大上界，允许收紧）并支持有证据剔除未确认派生汇点。
  - **Design-3（`symbolic_diff.py`、`klaus_fuzz.py`、`aci_tools.py`）**：`symbolic_diff.py` 结合 `angr+Z3` 二进制切片符号执行（`0xAA` canary 越界与 NUL 终止、修复 `bounded_copy`/`bounded_append` 返回 `1` 误杀、新增 `CWE-78/22/79/134` 非空间证明）与 `z3-solver` BitVec SMT 求解；`klaus_fuzz.py` 实测提取基线下游 ESIL AWRP 配对并启用 `-energy` 优先队列与响应指纹演化，消除报告 `` `n/a` ``。
- **遗留问题收口与 MIPS32 对齐**：
  - `impact_scope.py` 公开 `normalize_func_meta()` 并修复 4 处 `containing_function` 嵌套字典漏解包（`binary_decompiler.py` 同步解包 `func_start_hint`）；`compute_repair_cutset` 按 `(confirmed 优先, hop_depth, function_start, site)` 排序。
  - `propose.py` 将 `MAX_EDITS` 提至 `8`，并用真实 `[redirect_vaddr, redirect_vaddr + redirect_span)` 重叠校验替代硬编码 `< 16`。
  - `aci_tools.py` / `agent_workflow.py` / `loop.py` / `equivalence_cases.py` 将 `site_contracts` 静态容量桥接至等价类证据（兼容 `{"$a0", "r0", "x0", "rdi"}` 与 `primitive.max_len`），`07_dsr-150n` E2E 升至 **`4-partition-full`**。
  - `implant.py` 显式持久化 `repair_entry_vaddr`、`redirect_vaddr`、`redirect_span`、`post_call_vaddr`；`symbolic_diff.py` 差分对比 `redirect_vaddr`（兼容 MIPS32 `split_t9_jalr`）；`klaus_fuzz.py` 按 `post_call_vaddr` 提取下游 AWRP。
  - `loop.py` 修复 Linux `AF_UNIX` `sun_path > 103B` 自动回退短临时目录。
- **文档对齐、发布边界与仓库清理**：
  - 删除已失效的 `scripts/repair_planning_replay.py` 与无关脚本 `scripts/glm_reset_cards.py`；修正 `scripts/package.py` 排除 `cases/**/source/` 与 `__pycache__/`；清理缓存目录及旧 `dist/` 历史压缩包；将全套说明文档同步至 `0.6.0` 现状。
- **测试状态说明**：
  - 已在 WSL 通过基线全量回归 `1,166 passed, 0 failed, 2 skipped`、遗留收口 10 文件定向回归 `177 passed`，以及零配额模拟 Agent 驱动的真实 ARM32LE `07_dsr-150n` E2E（`doctor`/`run`/`inspect`/`verify` 全部 `rc=0`，`UNSAT` / `SURVIVED` / `EQUIVALENT 4-partition-full`）。
  - **真实远程大模型 API（含 MIPS32 DIR-825 与 31 例历史案例）在 `0.6.0` 下尚未测试。**

## 0.5.1 - 2026-12-20

- **P0–P3 通用能力与网络协议扩展**：
  - P0：`arch/ir_dataflow.py` 新增 `ir_analyze_post_call_return_usage` 并在 `mips32_dataflow.py` / `propose.py` 暴露 `return_value_usage`。
  - P1：`patch_primitives.py` 新增 `path_traversal_guard` 与增强 `auth_gate`；`equivalence_cases.py` 支持协同兄弟字段自动提取与 `inapplicable` 判定。
  - P2：新增 `profiles/nor_shim.py`（显式排除 ARM OABI）与 `env_synthesis.py` `graft_readonly_base_rootfs`（可选 `firmware.base_rootfs`）。
  - P3：新增 `firmware/scope_diagnosis.py` 与 `scripts/batch_triage_dlink.py`；新增 `network_protocols.py`（`udp-netbios-port137`、`udp-dhcp-port67`、`udp-l2tp-port1701`）。
- **新增 3 例历史闭环（累计 31 例 `validated`）**：
  - `41_DAP-2230 103rc018 / CVE-2024-28436`（`sbin/atp`，`20261217-212117-ec21ade8`，`full`）；
  - `DIR-825 C1 3.00b32 / CVE-2026-7068`（`sbin/nmbd`，`udp-netbios-port137`，`20261220-184624-6a94226c`，`full`）；
  - `DIR-895L A1 1.02b07 / CVE-2026-86295`（`usr/sbin/udhcpd`，`udp-dhcp-port67`，`20261219-170524-b4549728`，`full`）。

## 0.5.0 - 2026-12-16

- 新增 `mips64n32be` 后端（`arch/mips64n32.py`、`native-proot-mips64n32be`）、`aarch64le` 后端（`arch/aarch64*.py`、`native-proot-aarch64le`）、统一 `MicroIR`（`arch/ir_dataflow.py`）、`ARM32 EABI4` 与软浮点 `OABI` 识别。
- 新增 `generic_protocols.py`（`http-generic`、`rtsp-ascii-port554`、`udp-snmp-v2c-get-port161`）、`carrier_path.py`、`boot_plan_rules.py`、`env_synthesis.py`（含 `seed_xmldb_default_config`）、`container_fs.py`（CramFS LE / `1QS8` tar.gz）及泛化 `semantic_oracle.py`（`auth_boundary_violation` / `info_disclosure_violation` / `violation_regex` / `safe_statuses`）。
- 完成 4 例闭环归档（累计 28 例）：`DCS-5020L / CVE-2018-18441`、`DIR-865L / CVE-2018-6529`、`GO-RT-AC750 / CVE-2024-27684`、`DIR-655 / CVE-2019-13562`。

## 0.4.0 - 2026-12-16

- 完成架构后端契约解耦（`arch/platforms.py`、`arch/mips32_implant.py`）、新增 `arm32le` 后端与 `native-proot-arm32le` 运行时、支持 TeamF1 `pfrm2.0` lighttpd 启动链及 JSON 嵌入字段等价验证。
- 完成 2 例 ARM32LE `ET_DYN` DSO 闭环（累计 24 例）：`DSR-150N / CVE-2024-57376`、`DSR-250N / CVE-2024-57376`，并确认 `DCS-7410 / CVE-2013-1599` 阴性门禁。
- 精简 `docs/` 文档体系并完成 22 例历史案例脱敏归档。

## 0.3.5 - 2026-12-14

- 新增 `semantic_oracle.py`、`udp_protocol.py`（UDP 1900 SSDP）、`text_patcher.py`（非 ELF 文本策略修复）、双 SquashFS 提取、56B 第 5–6 栈参数转发 Trampoline、`csman_shim.py` 与 `http-ascii-hnap-session-port80`。
- 实测闭环扩展至 22 例 `validated` 与 8 条 `absent` 阴性门禁。

## 0.3.4 - 2026-12-11

- 将原 `16,173` 行单体 `loop.py` 拆分为门面 + 9 个无环 Mixin 与辅助模块，建立 `audit_package.py` 与 `tests/test_architecture_guards.py` 静态硬门禁。
- 强化多维等价性验证（`PATH`、`xml_tag_name`、共现参数探测、两遍最小化、ELF 不变量与 3 轮连续稳定性检查），修复 PIC `split_t9_jalr` 延迟槽重放缺陷；完成核心 11 例复验与 WSL `1532 passed, 3 skipped` 全量回归。

## 0.3.2 - 0.3.3（早期历史摘要）

- `0.3.3`（2026-11-13 ~ 2026-12-02）：新增内置 `shrs` 解密提取、`scripts/qemu-user-unaligned/` 未对齐访存补丁、MIPS32LE `ET_DYN` DSO 修复链路、多端口 SOAP 协议与 HNAP session 协议，累计完成早期 11 个真实闭环基础。
- `0.3.2`（2026-10-31）：新增 `mips32le` 后端与 `native-proot-mips32le` 运行时、追加 RX `PT_LOAD` 植入布局，奠定自动接入与结构化修复校验基础。
