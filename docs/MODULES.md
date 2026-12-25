# 模块说明、架构门禁与开发规范（0.6.0）

本文档说明 `repair_tool` 的代码分层、关键模块接口、静态架构约束、本地开发与测试流程以及 CLI 退出码映射。全包模块行数、函数清单及复杂度由 `python -B scripts/audit_package.py --write` 导出至 `docs/audit/package-audit.json`（当前共 **120** 个模块文件、**57,592** 行源码）。

## 0. 统一自主 Agent 架构核心模块（0.6.0）

| 模块 | 职责与主要导出 |
|---|---|
| `firmware/agent_runtime.py` | 多轮自主工具调用运行时 `AutonomousRepairAgent`、滑窗压缩 `WorkingMemory`（支持原生 `assistant(tool_calls)` / `role: "tool"` 历史）、`parse_agent_tool_calls` 与 `parse_agent_tool_call` |
| `firmware/agent_workflow.py` | 统一自主编排入口 `AgenticFirmwareWorkflow` 与 `render_explainability_report` |
| `firmware/site_probe.py` | 位点地址解析、跨架构 `PATCH_SITE_HIT` 探针与部署/回滚宿主混入 `SiteProbeMixin` |
| `firmware/cve_attribution.py` | CVE 根因归因、Checked-C 10 类违规映射与数据集分析引擎（`repair cve-analyze`） |
| `firmware/managed_skills.py` | 单一事实源加载 `firmware/skills/**/SKILL.md`（9 份专家卡）、YAML 扩展、`enforce_skill_contract` 硬门禁与 `distill_skill_markdown` |
| `firmware/binary_decompiler.py` | 缓存化 `angr-decompiler` 主力反编译（`ET_DYN` 重定位、`containing_function` 嵌套解包），`radare2`（`pdc`/`afvj`）回退及 ESIL/CFG 提取（`agfj`/`pdj`） |
| `firmware/dynamic_debugger.py` | 共享 `deliver_sandbox_observation`、通用沙盒探针与运行时命中位点追踪 |
| `firmware/impact_scope.py` | `normalize_func_meta`、`extract_capacity_bytes`、供应商无关的 Endpoint 多跳/NVRAM 中继分析、纯字面量过滤、按 `confirmed > derived` 排序的 `compute_repair_cutset` 与 `find_xrefs_and_callgraph` |
| `firmware/symbolic_diff.py` | 三级差分符号验证（`angr+Z3` 机器码符号执行 -> `z3-smt` -> `constraint-fallback`）：`redirect_vaddr` 字节差分、`0xAA` canary 越界/NUL 检查、替换原语与 `CWE-78/22/79/134` 非空间证明 |
| `firmware/klaus_fuzz.py` | 基于基线 `post_call_vaddr` 的 ESIL AWRP 配对提取、4 类靶向种子、`-energy` 优先队列与响应指纹反馈演化 Fuzz（输出 `SURVIVED`/`BYPASSED`） |
| `firmware/aci_tools.py` | 16 个正交原子工具 `AciToolBus`（含原生 OpenAI `tools` JSON Schema）、静态容量钳位、有证据剔除误报、向 `_equiv_probe` 传递 `site_contracts` 与 4 分区等价类矩阵（输出 `EQUIVALENT`/`REGRESSED`） |

## 1. 包内分层总览

```text
cli.py                       命令行入口：doctor / run / inspect / verify / triage / intake / rehost / boot-plan / boot-trial / probe-site / export-signature / impact / skills / cve-analyze
  ├─ workflow.py             源码级（非固件）修复工作流（与 firmware/ 严禁互导）
  └─ firmware/               固件修复闭环
       ├─ agent_workflow.py  统一自主修复编排入口 AgenticFirmwareWorkflow
       ├─ loop.py            精简确定性会话宿主 FirmwareWorkflow（1,526 行，继承 SiteProbeMixin）
       ├─ Agent 与三维验证   agent_runtime / aci_tools / managed_skills / cve_attribution /
       │                     binary_decompiler / dynamic_debugger / impact_scope / symbolic_diff / klaus_fuzz / site_probe
       ├─ 接入与配置         triage / intake / case / triage_adapters/ / diagnostics_intake / diagnostics_ledger / scope_diagnosis
       ├─ 会话与运行时       rehost / capabilities / runtime / runtimes/ / profiles/（boot_plan / boot_plan_rules / env_synthesis / nor_shim）/ session/
       ├─ 协议与 Oracle      protocol / generic_protocols / network_protocols / udp_protocol / carrier_path / http / http_multi_step / semantic_oracle / format_string / plan / reproduce
       ├─ 调查与原语         query / evidence / patch_primitives / propose
       └─ 验证、植入与文本   verify / baseline_checks / equivalence / equivalence_cases / tests / implant / deployment / text_patcher / reporting / manifest / vuln_signature / version_impact
arch/                        架构注册与后端：names / platforms / ir_dataflow / registry / compiler / mips32* / mips64n32 / arm32* / aarch64*
基础设施                     config / credentials / errors / paths / storage / model / contracts / execution / tracing
```

## 2. 基础设施层

- **`config.py`、`credentials.py`、`errors.py`**：`load_config`（静默兼容 25 个已废弃 `repair.*` 键）、各接入子命令 config 加载、`validate_model_config`、`model_secret`（先读非空 `model.api_key`，否则读取 `api_key_env` 指定变量）、`public_config` 脱敏及统一异常 `RepairError`。
- **`storage.py`、`paths.py`**：安全路径校验（`contains_or_equals`、`resolve_under`、`safe_file`）与同目录临时文件原子写入 `save_json`、快照与哈希工具。
- **`model.py`、`contracts.py`、`execution.py`、`tracing.py`**：流式 SSE 模型请求 `ModelClient.ask` / `ask_chat`（`delta.tool_calls` 按 `index` 拼装与瞬时故障指数退避重试，失败记录写入 `model-calls.json`）、日志脱敏 `redact_data`、契约校验与源码工作流执行器。

## 3. 架构后端（`repair_tool/arch/`）

| 模块 | 职责与主要导出 |
|---|---|
| `platforms.py` | 统一平台与 ELF 机器码元数据（`ArchitecturePlatform`、`classify_elf_identity`、`architecture_for_elf_bytes`、`runtime_architectures`） |
| `registry.py`、`names.py` | `ArchitectureBackend` v2 契约、注册与后端解析（`architecture_backend`、`backend_for_target_bytes`） |
| `ir_dataflow.py` | 跨架构轻量中间表示 `MicroIR`（`MicroOp`、`AbiSpec`、`MIPS32_O32_ABI`、`MIPS64_N32_ABI`、`ARM32_AAPCS_ABI`、`AARCH64_AAPCS64_ABI`、栈槽与调用后返回值活性分析） |
| `compiler.py` | 架构无关 freestanding C 交叉编译入口（`compile_c_object`） |
| `mips32*.py` | `mips32be` / `mips32le` 后端：`mips32.py`、`mips32_encoding.py`、`mips32_dataflow.py`、`mips32_implant.py` |
| `mips64n32.py` | `mips64n32be` 后端：`Mips64N32ElfAnalysis`、`Mips64N32BigEndianBackend` |
| `arm32*.py` | `arm32le` 后端：`arm32.py`（支持两步 GCC `-fPIC` `R_ARM_GOTOFF32` 字符串 Xref）、`arm32_encoding.py`、`arm32_dataflow.py`、`arm32_implant.py` |
| `aarch64*.py` | `aarch64le` 后端：`aarch64.py`、`aarch64_encoding.py`、`aarch64_implant.py` |

`firmware/` 层禁止直接导入具体架构模块（如 `arch.mips32*`、`arch.arm32*` 或 `arch.aarch64*`），统一经由 `arch/registry.py` 与 `arch/platforms.py` 调用。

## 4. 固件接入与会话层

- **`triage.py`、`intake.py`、`case.py`、`scope_diagnosis.py`、`triage_adapters/`**：内置 `shrs`、`squashfs`（含 `sasquatch -p 1` 重试与 `container_fs.py` CramFS LE/`1QS8` tar.gz 提取）及受控 `firmae` / `greenhouse` / `firmwell` 级联适配；`scope_diagnosis.py` 确定性拦截裸机 RTOS、缺基础库增量包与未注册架构。
- **`rehost.py`、`capabilities.py`、`runtime.py`、`runtimes/`、`session/`**：管理 `SessionSupervisor`、`SessionLock`、Unix socket HTTP 隧道、命名空间 `SOCK_DGRAM` UDP 转发、`ELFCLASS32`/`ELFCLASS64` 可执行映射装载器，以及 5 类权威 runtime。
- **`profiles/`**：`boot_plan.py` / `boot_plan_rules.py` / `boot_plan_extensions.py` 数据驱动只读扫描；`env_synthesis.py` 按需合成 `DT_NEEDED`、`defaultvalue.gz` XMLDB 种子与 `base_rootfs` 挂载；`nor_shim.py`（排除 ARM OABI）；`daemon_runtime.py` 与 `generic_daemon.py` 封装多架构 QEMU/GDB 包装器与 TCP/UDP readiness 探针。

## 5. 协议、调查、规划与验证核心模块

- **协议与载体**：`protocol.py`（12 类封闭驱动）、`generic_protocols.py`（`http-generic`、`rtsp-ascii-port554`、`udp-snmp-v2c-get-port161`）、`network_protocols.py`（`udp-netbios-port137`、`udp-dhcp-port67`、`udp-l2tp-port1701`）、`udp_protocol.py`、`carrier_path.py`、`http.py`、`http_multi_step.py`、`plan.py`、`reproduce.py`。
- **只读调查与位点探测**：`query.py`、`evidence.py`、`site_probe.py`、`binary_decompiler.py`、`dynamic_debugger.py`、`impact_scope.py`。
- **修复原语与提案校验**：`patch_primitives.py`（9 类声明式 `PatchPrimitive`）、`propose.py`（`MAX_EDITS = 8` 与真实 `[redirect_vaddr, redirect_vaddr + redirect_span)` 重叠校验）。
- **验证、植入与文本修补**：`verify.py`、`baseline_checks.py`、`equivalence_cases.py`（含 `primitive.max_len` 容量回填）、`equivalence.py`、`semantic_oracle.py`、`format_string.py`、`tests.py`、`implant.py`（显式写入 `repair_entry_vaddr`、`redirect_vaddr`、`redirect_span`、`post_call_vaddr`）、`deployment.py`、`text_patcher.py`、`reporting.py`、`vuln_signature.py`、`version_impact.py`。

## 6. 精简后的 FirmwareWorkflow 宿主

`0.6.0` 已移除 22 个遗留状态机模块与 9 个旧阶段 Mixin，将 `firmware/loop.py`（`1,526` 行）精简为确定性隔离会话、部署、回滚与独立验证宿主（仅继承 `site_probe.SiteProbeMixin`）；`deploy_and_verify` / `_collect_equivalence_evidence` 接收 `site_contracts` 静态容量并支持 `{"$a0", "r0", "x0", "rdi"}` 帧容量识别；`prepare()` 与 `_verification_session()` 处理 `AF_UNIX` `sun_path > 103B` 自动回退短临时目录。

## 7. 强制架构门禁

以下静态与结构门禁由 `tests/test_architecture_guards.py`、`tests/test_docs.py` 与 `scripts/audit_package.py` 自动强制执行：
1. **单文件规模限制**：全包所有模块 `<= 2,000` 行；`firmware/loop.py <= 1,850` 行，`firmware/profiles/boot_plan.py <= 1,200` 行；
2. **零运行时循环依赖**：含函数内延迟导入，Tarjan SCC 不得存在强连通环；
3. **零跨模块私有导入**：禁止 `from ... import _xxx`；
4. **单向分层与架构隔离**：`workflow.py` 与 `firmware/` 互不导入，下层 `firmware/` 模块不得反向导入 `loop.py`，且 `firmware/` 不得直接导入具体 `arch.mips32*`/`arm32*`/`aarch64*`；
5. **公开接口文档全覆盖**：所有公开类/函数/方法须带完整类型标注与 docstring（`--check-docs` 通过且 `undocumented-public.txt` 保持为空）。

## 8. 开发环境与测试约定

- **日常开发与定向验证**：Windows 仅用于静态编辑与纯 Python 测试；涉及 ELF 编译、PRoot/QEMU、Unix socket 与固件生命周期的改动，必须打包并通过 `scripts/package.py` 增量更新部署至 WSL 固定安装目录（`~/tools/project-vuln-repair/`）后运行对应测试；
- **提交前标准检查**：
  ```bash
  python -B scripts/audit_package.py --write --check-docs --check-arch
  python -B scripts/package.py
  python -B scripts/package.py --check
  ```
- **全量回归节奏**：每个版本号更新并完成部署后在安装目录 `.venv` 下运行一次 `python -m pytest -q`；同版本内小修仅运行受影响模块的定向测试。

## 9. 历史重构治理状态

`0.3.4` 架构治理拆分了原 `16,173` 行的单体 `loop.py`；`0.4.0` 阶段 0 将 MIPS32 植入原语收口至 `arch/`；`0.5.0` 将 `boot_plan.py` 拆出规则表 `boot_plan_rules.py` 并建立统一 `MicroIR` 与 `PatchPrimitive`；`0.6.0` 完成向统一双平面自主 Agent 架构的单轨重构（`140 → 120` 文件）。

## 10. 状态码与错误

`RepairError.status` 保存失败原因。下表列出 `cli.exit_code` 的映射和源码中直接声明的错误。未识别的状态返回 2。诊断类子命令另外按命令自己的成功条件返回 0 或 2。

`backend_disabled`、`needs_build_change` 显式映射到 2，`adaptation_required` 显式映射到 3。`tests/test_docs.py` 核对表中各项与 CLI 的实际返回值，并检查显式映射均已入表。

| 退出码 | 修复状态 |
|---|---|
| 0 | `patched_and_survived`、`validated_candidate` |
| 2 | `backend_disabled`、`baseline_checks_failed`、`binding_failed`、`budget_exceeded`、`build_failed`、`build_information_required`、`generated_test_failed`、`invalid_path`、`localization_output_invalid`、`model_output_invalid`、`needs_build_change`、`patch_rejected`、`preparation_failed`、`property_probe_invalid`、`protocol_unsupported`、`repair_graph_invalid`、`repair_invalid`、`repair_strategy_ledger_invalid`、`repair_template_invalid`、`stage_timeout`、`test_information_required`、`unsupported_architecture`、`unsupported_firmware_format`、`unsupported_runtime`、`vulnerability_failed` |
| 3 | `adaptation_failed`、`adaptation_required`、`adapter_execution_failed`、`baseline_oracle_failed`、`contract_information_required`、`functional_failed`、`localization_failed`、`reproduction_failed`、`verification_failed` |
| 4 | `rounds_exhausted` |
| 5 | `independent_rejected` |
| 6 | `infrastructure_failed`、`integrity_failed`、`rollback_failed` |
| 130 | `interrupted` |

等价类校验拒绝候选时抛出 `RepairError("verification_failed", …)`，详细类别保存于 `verification_class`（如 `validation_failed_equivalence`、`validation_failed_regression`）。
