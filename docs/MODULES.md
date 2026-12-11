# 模块说明与接口

本文档定义 `repair_tool` 的分层架构、各模块公开职责、静态架构门禁以及 CLI 退出码映射。变更代码或新增模块前须确认职责归属，严禁将阶段实现重新堆回 `firmware/loop.py`。

全包模块规模与复杂度索引由 `python scripts/audit_package.py --write` 生成并保存至 `docs/audit/package-audit.json`。

## 公共接口约定

所有对外公开的函数、方法和类均须标注完整参数与返回值类型，并在 docstring 中说明职责、异常类型与外部副作用（文件写入、子进程、全局状态变更）。环境变量读取收敛于 `config`、`credentials` 与受控子进程构造入口，由 `python scripts/audit_package.py --check-docs` 校验零公开文档缺口。

## 0. 分层总览

```text
cli.py                       命令入口：doctor / run / inspect / verify / triage / intake / rehost / boot-plan / boot-trial / probe-source
  ├─ workflow.py             源码级（非固件）修复工作流（与 firmware/ 互斥，禁止互相导入）
  └─ firmware/               固件修复闭环
       ├─ loop.py            顶层工作流门面（FirmwareWorkflow，组合 9 个无环 Mixin）
       ├─ *stage/*_stage     分阶段 Mixin：capacity_planner / site_probes / coverage / coverage_gates /
       │                     source_boundary / localize_seed / localize_stage / repair_proposals / repair_stage
       ├─ triage / intake / case               固件接入、诊断归一化与配置校验
       ├─ rehost / session / profiles / runtimes   隔离重托管、daemon 生命周期与设备 profile
       ├─ protocol / http / plan / reproduce       受限协议驱动与 PoC 重放
       ├─ query / evidence / property_probe        只读 ELF 调查与证据账本
       ├─ repair_plan / strategies / graph / templates / propose / repair_analogy  修复规划与提案
       └─ verify / equivalence / equivalence_cases / tests / deployment / implant / reporting  验证、编译植入与报告
arch/                        架构注册表、交叉编译入口与 MIPS32 BE/LE 后端
config.py / credentials.py / errors.py / paths.py / storage.py / model.py / contracts.py / execution.py / tracing.py
                             公共基础设施层
```

## 1. 基础设施层

### `config.py`、`credentials.py` 与 `errors.py`
配置加载、默认项合并、schema 校验与统一异常：

| 接口 | 说明 |
|---|---|
| `load_config(path)` | 读取 YAML，按 `DEFAULTS` 合并全局软件层与案例覆盖并执行 schema 校验 |
| `load_triage_config` / `load_intake_config` / `load_*_execute_config` | 各接入与执行子命令专用的配置加载及路径基准解析 |
| `validate_model_config(cfg)` | 校验 provider、`base_url`、模型名、并发参数与密钥配置格式 |
| `model_secret(cfg)` | 定义于 `credentials.py`（`config` 兼容重导出）：优先取非空 `model.api_key`，否则读取 `api_key_env` 环境变量 |
| `public_config(cfg, *, mode="clear")` | 清空或占位脱敏配置中的密钥及敏感路径 |
| `RepairError(status, message)` | 定义于 `errors.py`（`config` 兼容重导出）；`status` 对应 §10 退出码枚举 |

### `storage.py` 与 `paths.py`
安全路径校验与原子持久化：`contains_or_equals`、`resolve_under`、`safe_file`、`sha`、`save_json`（同目录独占临时文件写后原子替换）、`snapshot`、`inventory`、`check_links`、`fresh_project`、`protected_source`、`clean_artifacts`。

### `model.py`、`contracts.py`、`execution.py` 与 `tracing.py`
- `model.py`：`ModelClient.ask`（带阶段预算与 SSE 传输控制）、`redact` / `redact_data`（密钥与路径脱敏）、`NoRedirect`。
- `contracts.py`：控制器/模型共享 JSON 输出契约与占位符校验（`contract_text`、`patch_contract`、`test_contract`、`allowed_placeholders`、`validate_placeholder_names`）。
- `execution.py` / `tracing.py`：源码级工作流使用的受控子进程执行器（`Runner`、`discover_project_tests`）与 syscall/fd 轨迹解析。

## 2. 通用源码工作流（`workflow.py`）

用于非固件源码级修复：`Workflow`、`fixed_inventory`、`write_model_files`、`verify_run`。配套辅助模块包括 `evidence.py`、`elf.py`、`diagnostics.py`、`patching.py` 与 `evidence_audit.py`。严禁与 `firmware/loop.py` 互相导入。

## 3. 接入层（`firmware/`）

| 模块 | 职责 | 主要公共接口 |
|---|---|---|
| `triage.py` | 诊断报告导入、SHRS→FirmAE→Greenhouse→Firmwell 级联与 `repair rehost` 编排 | `run_import_triage`、`run_rehost_cascade`、`run_auto_rehost_workflow` |
| `intake.py` | 从成功 triage run 物化有界私有 rootfs 并输出 `case.generated.yaml` | `run_intake`、`materialize_rootfs` |
| `case.py` | 固件配置 schema 校验、相对路径解析与 `repair doctor` 检查 | `validate_firmware_config`、`firmware_doctor` |
| `triage_adapters/` | 后端适配与公共进程/报告辅助（`shrs.py`、`firmae.py`、`greenhouse.py`、`firmwell.py`、`_process.py`） | `ShrsAdapter`、`FirmAEAdapter`、`FirmwellAdapter`、`GreenhouseAdapter` |
| `diagnostics_intake.py` / `diagnostics_ledger.py` | 外部诊断报告规范化与账本记录 | `load_report`、`normalize_report`、`DiagnosticsLedger` |

## 4. 重托管、会话与设备层

| 模块 | 职责 | 主要公共接口 |
|---|---|---|
| `rehost.py` | 会话控制、文件锁、请求投递、崩溃归因与全局超时检测 | `SessionSupervisor`、`SessionControl`、`SessionLock`、`restore`、`deliver_request`、`crash_evidence`、`wait_target_exit`、`observe_exits`、`timeout_within_deadline`、`firmware_deadline_exceeded` |
| `capabilities.py` | 封闭注册表声明比对与公共校验辅助 | `matches_declaration`、`validate_capability_declaration`、`validate_any_capability_declaration` |
| `runtime.py` / `runtimes/` | 运行时能力注册表与 PRoot/QEMU 装载事实（`native_proot_mips32be`、`native_proot_mips32le`） | `runtime_names`、`capability_report`、`supports`、`validate_registered_report` |
| `profiles/registry.py` | 封闭设备 profile 注册与解析 | `profile_names`、`resolve_profile`、`DeviceProfile` |
| `profiles/auto_profile_schema.py` | 自动 profile 数据模型、路径约束与 JSON 读写 | `build_auto_profile`、`validate_auto_profile`、`load_auto_profile`、`save_auto_profile`、`mark_boot_trial` |
| `profiles/auto_profile.py` | 自动 profile Boot Trial 验证与 `runcgi`/HTTP 探测（重导出 schema 接口） | `run_boot_trial`、`run_boot_trial_candidates` |
| `profiles/daemon_runtime.py` | QEMU/GDB wrapper、vendor service 链、CGI 退出账本与 `DaemonRuntimeMixin` | `DaemonRuntimeMixin`、`TargetStartError`、`SpawnedProcess`、`resolve_qemu_user_dir`、`compile_unaligned_probe`、`probe_unaligned_emulation`、`parse_gdb_stop`、`parse_gdb_registers` |
| `profiles/daemon_config.py` / `daemon_toolchain.py` / `vendor_service.py` | 通用守护进程配置改写、NVRAM shim 编译与服务启动先决条件辅助 | `build_vendor_lighttpd_config`、`compile_nvram_shim`、`prepare_vendor_services` |
| `profiles/generic_daemon.py` | 通用常驻 HTTP daemon + per-request CGI/FastCGI supervisor | `GenericDaemonSupervisor`（RPC：`start/stop/restart/restart_debug/replace/check`） |
| `profiles/boot_plan.py` | 只读静态扫描 rootfs 候选目标与 init/`runcgi`/FastCGI 线索 | `infer_boot_plan` |
| `profiles/dlink/` | DIR-825 / GO-RT 等历史兼容专用 supervisor | `device_supervisor` |
| `session/{http_tunnel,processes,filesystem}.py` | 会话私有 HTTP Unix socket 隧道、Linux 进程/listener 身份校验、安全目录清理 | `isolated_http_tunnel`、`unix_socket_supported`、`remove_session_tree` |

## 5. 协议与重放层

| 模块 | 职责 | 主要公共接口 |
|---|---|---|
| `protocol.py` | 封闭协议注册表、能力声明与请求上限校验（HNAP 路径统一使用 `HNAP_PATH`/`HNAP_PATHS`） | `protocol_names`、`protocol_driver`、`capability_report`、`supports_protocol`、`HNAP_PATH`、`HNAP_PATHS`、`HNAP_SESSION_PATHS` |
| `http.py` | HTTP 响应解析、状态码提取与完整性判断 | `ParsedResponse`、`parse_response`、`http_status`、`response_complete` |
| `http_multi_step.py` | 受限表单 POST、Cookie/HTML 字段捕获、HMAC-MD5 认证与多步请求执行 | `execute_steps` |
| `plan.py` | PoC 计划 prompt、加载与协议约束校验 | `plan_prompt`、`validate_plan`、`load_plan`、`transport_note` |
| `reproduce.py` | PoC 重放执行、崩溃/marker 归因与长度差分探测 | `execute_plan`、`reproduce_and_report`、`measure_length_differential` |

## 6. 架构后端与证据层

| 模块 | 职责 | 主要公共接口 |
|---|---|---|
| `arch/compiler.py` | 架构无关的 freestanding C 交叉编译入口 | `compile_c_object`、`CLANG` |
| `arch/mips32_encoding.py` | MIPS32 指令编解码、trampoline 生成与指令序列合法性检查 | `build_patch_trampoline`、`validate_trampoline_code`、`encode_*`、`word_to_bytes` |
| `arch/mips32_dataflow.py` | MIPS32 ELF 数据流、inline-copy 恢复与调用参数追踪 | `ElfDataflowMixin`（提供 `call_arguments`、`argument_flow`、`request_source_dataflow`、`inline_copy_sequence`） |
| `arch/mips32.py` | MIPS32 ELF 分析主入口、调用形识别（规范与 GCC PIC `split_t9_jalr`）及后端注册 | `Mips32Backend`、`Mips32LittleEndianBackend`、`Mips32BigEndianBackend`、`ElfAnalysis` |
| `arch/registry.py` | 架构后端查询与能力报告 | `ArchitectureBackend`、`architecture_backend`、`capability_report` |
| `firmware/query.py` | 只读 ELF 查询会话与诊断访问控制 | `EvidenceSession`、`parse_model_queries`、`DiagnosticAccess`、`load_diagnostic_access` |
| `firmware/evidence.py` | 追加式证据账本与位点注册 | `EvidenceLedger`、`register_model_code_site`、`register_controller_code_site`、`register_runtime_exits`、`localization_view`、`containing_function`、`FATAL_COPY_CALLEE_NAMES` |
| `firmware/property_probe.py` | 基于已有观测的修复性质探测与分类 | `classify_property_probe`、`classify_graph_property_probes` |

## 7. 修复规划与提案层

| 模块 | 职责 | 主要公共接口 |
|---|---|---|
| `repair_plan.py` | 修复计划规范化、唯一 ID 计算、状态转换与性质门控校验 | `canonical_plan_payload`、`compute_plan_id`、`validate_repair_plan`、`validate_plan_transition`、`strategy_key`、`validate_not_closed_strategy`、`validate_proposal_plan_binding`、`property_gate`、`validate_plan_property_gate` |
| `repair_strategies.py` | 策略生命周期与关闭/重开审计 | `build_repair_strategy_ledger`、`can_reopen_strategy` |
| `repair_graph.py` | Source–Copy–Sink–Capacity 证据图构建与规范化 | `RepairGraphBuilder`、`build_repair_graph`、`GraphNode`、`GraphEdge`、`json_canonical` |
| `repair_templates.py` | 修复模板到可执行 C 提案的确定性编译展开 | 模板 `compile_*` 系列函数 |
| `propose.py` | 提案 prompt 构建、输出契约校验与候选负载组装 | `proposal_prompt`、`validate_proposal`、`candidate_payload` |
| `repair_analogy.py` | 同类漏洞/结构特征的类比检索 | `retrieve_repair_analogies` |

## 8. 验证、植入与报告层

| 模块 | 职责 | 主要公共接口 |
|---|---|---|
| `verify.py` | 候选验收（含结构不变量与无重启连续稳定性）及"回滚→基线复现→重部署→复验"状态机 | `run_fixed_checks`、`replay_plan`、`verify_patch_invariants`、`run_stability_check`、`verify_candidate`、`redeploy_and_verify` |
| `equivalence_cases.py` | 触发载体/字段提取、`PATH` 与超长 XML 标签识别、shell 注入评分、容量/路径证据回填、共现字段提取及攻击/正常等价用例生成 | `TriggerInfo`、`extract_trigger_info`、`mutate_request_field`、`build_equivalence_case`、`protocol_field_cap`、`protocol_allows_payload`、`extract_co_occurring_fields`、`generate_equivalence_cases`、`equivalence_evidence_from_run`、`enrich_equivalence_evidence` |
| `equivalence.py` | 正常类多步响应差分去噪、Oracle 质量分级、共现参数探测、两遍最小化与 `_baseline_phase` 分流、有界输入变异 | `extract_response_signature`、`compare_normal_responses`、`minimize_trigger_request`、`run_bounded_mutation`、`run_equivalence_validation` |
| `tests.py` | 模型测试 prompt、校验、基线 oracle 反演与 holdout 划分 | `tests_prompt`、`validate_tests`、`run_one_test`、`run_tests`、`baseline_oracle`、`split_holdouts`、`verdict`、`required_trigger_scenarios` |
| `implant.py` | 补丁编译、合法性校验、候选 ELF 构建与 LOAD 段扩展（含 `ET_DYN` DSO 与 PIC `split_t9_jalr` 延迟槽重放） | `compile_repair_object`、`validate_repair_object`、`build_candidate`、`patch_phdr` |
| `deployment.py` | 四层 SHA256 二进制替换检查与部署审计日志 | `verify_replacement`、`replacement_failure`、`append_deployment_audit` |
| `reporting.py` | 报告生成（`doctor`/`run` 共用 `software_lineage`）与 HTML 渲染 | `software_lineage`、`render_html` |

## 9. 固件编排拆分与架构门禁

`FirmwareWorkflow`（`firmware/loop.py`，`1,849` 行）作为顶层编排入口维持公共 API 与测试 `monkeypatch` 兼容（Mixin 内通过 `_loop_attr` 动态解析），核心阶段已拆分为 9 个无环 Mixin 与配套辅助模块：

| 职责范围 | 实现类 / 核心导出 | 所在模块 |
|---|---|---|
| 定位 prompt 与中性上下文辅助 | `binding_request_strings`、`fault_context_for_prompt`、`length_recovery_payload`、`registration_decision_payload`、`selected_observed_sites`、`incomplete_indirect_call_page` | `firmware/localization_helpers.py` |
| 容量提案、边界统计与运行时决策 | `CapacityPlannerMixin` | `firmware/capacity_planner.py`、`capacity.py` |
| 动态可达性与 command sink 差分探针 | `SiteProbesMixin` | `firmware/site_probes.py` |
| 崩溃路由恢复与请求字段/GP 发现 | `CoverageMixin` | `firmware/coverage.py` |
| Marker 门控、重定位作用域与位点资格判定 | `CoverageGatesMixin` | `firmware/coverage_gates.py` |
| 源边界探测、事务锚点与反馈控制 | `SourceBoundaryMixin` | `firmware/source_boundary.py` |
| 定位上下文初始化与中性种子注入 | `LocalizeSeedMixin` | `firmware/localize_seed.py` |
| 定位查询循环与 `localize`/`relocalize` 阶段驱动 | `LocalizeStageMixin` | `firmware/localize_stage.py` |
| 修复提案校验、原地细化与失败分诊 | `RepairProposalsMixin` | `firmware/repair_proposals.py` |
| 修复轮次、`propose`/`implant`/`deploy_and_verify`/`rollback` | `RepairStageMixin` | `firmware/repair_stage.py` |
| 静态修复授权、清单与基线/终态编排 | `authorization.py`、`manifest.py`、`FirmwareWorkflow` | `firmware/loop.py` |

**强制架构门禁**（由 `tests/test_architecture_guards.py` 与 `python scripts/audit_package.py --check-arch` 自动校验）：
1. **零运行时循环依赖**：全包模块（含函数内延迟导入）通过 Tarjan SCC 检测不得存在任何强连通环；
2. **零跨模块私有导入**：禁止跨模块 `from ... import _xxx`，共享逻辑必须提升为带 docstring 的公开接口；
3. **严格分层单向依赖**：`workflow.py` 与 `firmware/loop.py` 互不依赖；所有下层固件与辅助模块（包含 `authorization.py`、`equivalence_cases.py`、`localization_helpers.py` 等非 Mixin 下层模块）严禁反向导入 `firmware/loop.py`；
4. **单文件规模上限**：全包禁止存在超过 2,000 行的 Python 模块；`firmware/loop.py` 受棘轮阈值 `LOOP_MAX_LINES = 1850` 约束，只减不增。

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

等价类校验拒绝候选时抛出 `RepairError("verification_failed", …)`，详细类别保存在异常的 `verification_class` 中，例如 `validation_failed_equivalence` 或 `validation_failed_regression`。证据不足时返回 `skipped_incomplete_evidence` 并区分 `coverage_tier`（`full` / `partial` / `skipped`），统计通过率时应单列。

## 11. 遗留权衡记录

- **大粒度 Mixin 与方法拆分空间**：`coverage.py`、`coverage_gates.py`、`boot_plan.py`、`source_boundary.py`、`capacity_planner.py` 等文件仍处于 1,800–1,981 行区间，`_localize_round`、`repair_rounds`、`_marker_handler_coverage` 等核心方法依然较长；虽然满足 `< 2000` 行上限与零循环约束，后续新增特性时应优先下沉为独立纯函数与数据化结构。
- **动态属性转发兼容**：`FirmwareWorkflow` 与 `GenericDaemonSupervisor` 为维持既有测试 `monkeypatch` 路径保留了 `_loop_attr` / `_daemon_attr` 转发及少量兼容别名（详见 [docs/audit/iteration-debt.md](audit/iteration-debt.md)）；新测试应直接 patch 真实定义所在模块。
- **边界宽异常**：全包在清理回滚、外部回调、JSON/HTML 报告落盘与顶层工作流日志边界保留了 17 处有明确注释说明的 `except Exception` 兜底；常规恢复与诊断分支仅捕获 `RepairError`、`OSError`、`ValueError` 等预期异常。
