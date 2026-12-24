# 模块说明、架构门禁与开发规范（0.4.0）

本文档说明 `repair_tool` 的代码分层、关键模块接口、静态架构约束、本地开发与测试流程以及 CLI 退出码映射。全包模块行数、函数清单及复杂度由 `python scripts/audit_package.py --write` 导出至 `docs/audit/package-audit.json`（当前共 113 个模块文件、63,695 行源码）。

## 1. 包内分层总览

```text
cli.py                       命令行入口：doctor / run / inspect / verify / triage / intake / rehost / boot-plan / boot-trial / probe-source
  ├─ workflow.py             源码级（非固件）修复工作流（与 firmware/ 严禁互导）
  └─ firmware/               固件修复闭环
       ├─ loop.py            FirmwareWorkflow 门面（组合 9 个无环 Mixin）
       ├─ 阶段 Mixin         capacity_planner / site_probes / coverage / coverage_gates /
       │                     source_boundary / localize_seed / localize_stage / repair_proposals / repair_stage
       ├─ 接入与配置         triage / intake / case / triage_adapters/ / diagnostics_intake / diagnostics_ledger
       ├─ 会话与运行时       rehost / capabilities / runtime / runtimes/ / profiles/ / session/
       ├─ 协议与 Oracle      protocol / http / http_multi_step / udp_protocol / semantic_oracle / format_string / plan / reproduce
       ├─ 调查与规划         query / evidence / localization_helpers / capacity / property_probe /
       │                     repair_plan / repair_strategies / repair_graph / repair_templates / repair_analogy / propose / template_seed
       └─ 验证、植入与文本   verify / equivalence / equivalence_cases / tests / implant / deployment / text_patcher / reporting / manifest / authorization / trigger
arch/                        架构注册与后端：names / platforms / registry / compiler / mips32* / arm32*
基础设施                     config / credentials / errors / paths / storage / model / contracts / execution / tracing
```

## 2. 基础设施层

- **`config.py`、`credentials.py`、`errors.py`**：`load_config`、各接入子命令 config 加载、`validate_model_config`、`model_secret`（先读非空 `model.api_key`，否则读取 `api_key_env` 指定变量）、`public_config` 脱敏及统一异常 `RepairError`。
- **`storage.py`、`paths.py`**：安全路径校验（`contains_or_equals`、`resolve_under`、`safe_file`）与同目录临时文件原子写入 `save_json`、快照与哈希工具。
- **`model.py`、`contracts.py`、`execution.py`、`tracing.py`**：流式 SSE 模型请求 `ModelClient.ask`、日志脱敏 `redact_data`、控制器/模型共享契约校验与源码工作流执行器。

## 3. 架构后端（`repair_tool/arch/`）

| 模块 | 职责与主要导出 |
|---|---|
| `platforms.py` | 统一平台与 ELF 机器码元数据（`ArchitecturePlatform`、`classify_elf_identity`、`architecture_for_elf_bytes`、`runtime_architectures`） |
| `registry.py`、`names.py` | `ArchitectureBackend` v2 契约、注册与后端解析（`architecture_backend`、`backend_for_target_bytes`） |
| `compiler.py` | 架构无关 freestanding C 交叉编译入口（`compile_c_object`） |
| `mips32*.py` | `mips32be` / `mips32le` 后端：`mips32.py`、`mips32_encoding.py`、`mips32_dataflow.py`、`mips32_implant.py`（o32 指令编码、数据流切片、56B 栈参 trampoline 与 PIC 延迟槽处理） |
| `arm32*.py` | `arm32le` 后端：`arm32.py`、`arm32_encoding.py`、`arm32_dataflow.py`、`arm32_implant.py`（PLT slot、PIC 字面量池、`memset`/直接 `sp` 缓冲区容量追踪、AAPCS `direct_bl` 6 参 trampoline） |

`firmware/` 层禁止直接导入具体架构模块（如 `arch.mips32*` 或 `arch.arm32*`），统一经由 `arch/registry.py` 与 `arch/platforms.py` 调用。

## 4. 固件接入与会话层

- **`triage.py`、`intake.py`、`case.py`、`triage_adapters/`**：支持内置 `shrs` 解密与 `squashfs` 双区物化，及受控 `firmae` / `greenhouse` / `firmwell` 级联适配；`case.py` 与 `doctor` 校验模型、namespace 与目标架构能力。
- **`rehost.py`、`capabilities.py`、`runtime.py`、`runtimes/`、`session/`**：管理 `SessionSupervisor`、`SessionLock`、Unix socket HTTP 隧道、命名空间清理，以及注册 `native-proot-mips32be`、`native-proot-mips32le` 与 `native-proot-arm32le`。
- **`profiles/`**：`boot_plan.py` / `boot_plan_extensions.py` 只读扫描服务与启动线索（含 `pfrm2.0` lighttpd、FastCGI 与 `runcgi`）；`auto_profile*.py` 处理 Boot Trial 与 `auto-profile.json` 持久化；`daemon_runtime.py`、`daemon_config.py`、`generic_daemon.py` 封装多架构 QEMU/GDB 包装器、退出账本与通用 daemon 生命周期。

## 5. 协议、调查、规划与验证核心模块

- **协议与重放**：`protocol.py`（6 类封闭 HTTP/UDP 协议驱动）、`http.py`、`http_multi_step.py`、`udp_protocol.py`、`plan.py`、`reproduce.py`。
- **只读调查与诊断**：`query.py`、`evidence.py`、`localization_helpers.py`、`capacity.py`、`property_probe.py`。
- **修复规划与模板**：`repair_plan.py`、`repair_strategies.py`、`repair_graph.py`、`repair_templates.py`、`repair_analogy.py`、`template_seed.py`、`propose.py`。
- **验证、植入与文本修补**：`verify.py`（固定检查、不变量、回滚重部署与稳定性验证）、`equivalence_cases.py`、`equivalence.py`、`semantic_oracle.py`、`format_string.py`、`tests.py`、`implant.py`、`deployment.py`、`text_patcher.py`（`text_file`/`text-policy`）、`reporting.py`。

### RQ2 配对实验

控制器将每个调用点的 `site_vaddr`、`callee` 和已验证的语义证据交给 `endpoint_coverage.freeze_endpoint_manifest`。该函数从 ELF 读取架构、原始字节和被调函数，按输入顺序冻结全量站点。单独调用 `bind_binary_site_evidence` 时，每条记录还需给出 `vuln_class`。

`build_matched_rq2_plan` 要求显式指定 `primary_site`，并通过 `endpoint_eligibility` 为整个端点计算一次资格。任一必需站点缺少证据，两组均为 `UNSUPPORTED`，不会调用模型。`managed_proposer.propose_matched_rq2_pair` 按策略名返回 `decision`、`edits` 和 `coverage`。两组使用相同的重试上限和绝对截止时间。`deterministic_gate` 仅允许 `single_site_baseline` 为指定主站点生成编辑。

提案中的 `coverage` 只核对拟植入站点。构建候选文件后，两组均调用 `evaluate_endpoint_coverage(plan.manifest, implanted_sites, patch_record=built["record"])`，其中 `implanted_sites` 来自实际改动。对于有两个必需站点的端点，单站点提案即使通过生成门禁，覆盖结果仍为 `FAIL_COVERAGE`。

## 6. FirmwareWorkflow Mixin 拆分表

`FirmwareWorkflow`（`firmware/loop.py`，`1,848` 行）作为公共入口保留 `_loop_attr` 以兼容既有测试桩；严禁将新增阶段实现重新写回 `loop.py`：

| 模块 | 职责与核心类 |
|---|---|
| `capacity_planner.py` | 容量探针生成、边界统计与决策（`CapacityPlannerMixin`） |
| `site_probes.py` | 动态可达性与 command/fatal sink 差分探针（`SiteProbesMixin`） |
| `coverage.py` | 崩溃路由恢复与请求参数/GP 发现（`CoverageMixin`） |
| `coverage_gates.py` | Marker 门控、重定位作用域与位点准入（`CoverageGatesMixin`） |
| `source_boundary.py` | 源边界探测、多点反馈与策略约束（`SourceBoundaryMixin`） |
| `localize_seed.py` | 定位上下文初始化与种子注入（`LocalizeSeedMixin`） |
| `localize_stage.py` | `localize` / `relocalize` 阶段查询循环（`LocalizeStageMixin`） |
| `repair_proposals.py` | 提案解析、原地细化与失败分诊（`RepairProposalsMixin`） |
| `repair_stage.py` | 修复轮次部署、验证与退役释放（`RepairStageMixin`） |

## 7. 强制架构门禁

以下静态与结构门禁由 `tests/test_architecture_guards.py`、`tests/test_docs.py` 与 `scripts/audit_package.py` 自动强制执行：
1. **单文件规模限制**：除历史特例外全包所有模块 `<= 2,000` 行；`firmware/loop.py <= 1,850` 行；
2. **零运行时循环依赖**：含函数内延迟导入，Tarjan SCC 不得存在强连通环；
3. **零跨模块私有导入**：禁止 `from ... import _xxx`；
4. **单向分层与架构隔离**：`workflow.py` 与 `firmware/` 互不导入，下层 `firmware/` 模块不得反向导入 `loop.py`，且 `firmware/` 不得直接导入具体 `arch.mips32*`/`arm32*`；
5. **公开接口文档全覆盖**：所有公开类/函数/方法须带完整类型标注与 docstring（`--check-docs` 通过且 `undocumented-public.txt` 保持为空）。

## 8. 开发环境与测试约定

- **日常开发与定向验证**：Windows 仅用于静态编辑与纯 Python 测试；所有涉及 ELF 编译、PRoot/QEMU、Unix socket 与固件生命周期的改动，必须打包并通过 `scripts/package.py` 增量更新部署至 WSL 固定安装目录（如 `~/tools/project-vuln-repair/`）后运行对应测试；
- **提交前标准检查**：
  ```bash
  python -B scripts/audit_package.py --write --check-docs --check-arch
  python -B scripts/package.py
  python -B scripts/package.py --check
  ```
- **全量回归节奏**：每次版本号更新并完成部署后在安装目录 `.venv` 下运行一次 `python -m pytest -q`；同版本内小修仅运行受影响模块的定向测试（`-k` 或指定测试文件）。

## 9. 历史重构治理状态

0.3.4 架构治理已彻底拆分原 `16,173` 行的单体 `loop.py`，并清除了类级可变状态、硬编码路径、非独占临时文件写入与公共 docstring 缺口；0.4.0 阶段 0 进一步将 MIPS32 植入原语完全收口至 `arch/`。后续迭代如继续扩展 `coverage.py`、`coverage_gates.py`、`repair_stage.py`、`boot_plan.py` 等接近 `2,000` 行的模块时，应直接下沉独立纯函数或新辅助模块，避免重新膨胀。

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
