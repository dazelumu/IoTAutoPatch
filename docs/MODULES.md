# 模块说明、架构门禁与开发规范（0.5.0）

本文档说明 `repair_tool` 的代码分层、关键模块接口、静态架构约束、本地开发与测试流程以及 CLI 退出码映射。全包模块行数、函数清单及复杂度由 `python scripts/audit_package.py --write` 导出至 `docs/audit/package-audit.json`（当前共 124 个模块文件、67,526 行源码）。

## 1. 包内分层总览

```text
cli.py                       命令行入口：doctor / run / inspect / verify / triage / intake / rehost / boot-plan / boot-trial / probe-source
  ├─ workflow.py             源码级（非固件）修复工作流（与 firmware/ 严禁互导）
  └─ firmware/               固件修复闭环
       ├─ loop.py            FirmwareWorkflow 门面（组合 9 个无环 Mixin）
       ├─ 阶段 Mixin         capacity_planner / site_probes / coverage / coverage_gates /
       │                     source_boundary / localize_seed / localize_stage / repair_proposals / repair_stage
       ├─ 接入与配置         triage / intake / case / triage_adapters/ / diagnostics_intake / diagnostics_ledger
       ├─ 会话与运行时       rehost / capabilities / runtime / runtimes/ / profiles/（boot_plan / boot_plan_rules / env_synthesis）/ session/
       ├─ 协议与 Oracle      protocol / generic_protocols / carrier_path / http / http_multi_step / udp_protocol / semantic_oracle / format_string / plan / reproduce
       ├─ 调查、规划与原语   query / evidence / localization_helpers / capacity / property_probe /
       │                     patch_primitives / repair_plan / repair_strategies / repair_graph / repair_templates / repair_analogy / propose / template_seed
       └─ 验证、植入与文本   verify / equivalence / equivalence_cases / tests / implant / deployment / text_patcher / reporting / manifest / authorization / trigger
arch/                        架构注册与后端：names / platforms / ir_dataflow / registry / compiler / mips32* / arm32* / aarch64*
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
| `ir_dataflow.py` | 跨架构轻量中间表示 `MicroIR`（`MicroOp`、`AbiSpec`、`MIPS32_O32_ABI`、`MIPS64_N32_ABI`、`ARM32_AAPCS_ABI`、`AARCH64_AAPCS64_ABI` 及栈槽/调用窗口静态分析） |
| `compiler.py` | 架构无关 freestanding C 交叉编译入口（`compile_c_object`） |
| `mips32*.py` | `mips32be` / `mips32le` 后端：`mips32.py`、`mips32_encoding.py`、`mips32_dataflow.py`、`mips32_implant.py`（o32 指令编码与部分 64 位 N32 指令跟踪、数据流切片、56B 栈参 trampoline、`.rel.text`/`.rela.text` 校验及 PIC 延迟槽处理） |
| `mips64n32.py` | `mips64n32be` 后端：`Mips64N32ElfAnalysis`、`Mips64N32BigEndianBackend`（ELF32 MIPS64 N32 BE 解析、96B `sd`/`ld` 寄存器现场保存 trampoline 与 `lw $t9, off($gp)` 原调回填） |
| `arm32*.py` | `arm32le` 后端：`arm32.py`、`arm32_encoding.py`、`arm32_dataflow.py`、`arm32_implant.py`（EABI5/EABI4/软浮点 OABI、PLT slot、PIC 字面量池、`memset`/直接 `sp` 缓冲区容量追踪、AAPCS `direct_bl` 6 参 trampoline） |
| `aarch64*.py` | `aarch64le` 后端：`aarch64.py`、`aarch64_encoding.py`、`aarch64_implant.py`（ELF64 解析、ADRP+ADD GOT/字面量池、MicroIR 数据流、AAPCS64 17 字 `direct_bl` trampoline） |

`firmware/` 层禁止直接导入具体架构模块（如 `arch.mips32*`、`arch.arm32*` 或 `arch.aarch64*`），统一经由 `arch/registry.py` 与 `arch/platforms.py` 调用。

## 4. 固件接入与会话层

- **`triage.py`、`intake.py`、`case.py`、`triage_adapters/`**：支持内置 `shrs` 解密与 `squashfs` 双区物化（含 `sasquatch -p 1` 自适应压缩重试与 `container_fs.py` CramFS LE/`1QS8` tar.gz 提取），及受控 `firmae` / `greenhouse` / `firmwell` 级联适配；`case.py` 与 `doctor` 校验模型、namespace 与目标架构能力。
- **`rehost.py`、`capabilities.py`、`runtime.py`、`runtimes/`、`session/`**：管理 `SessionSupervisor`、`SessionLock`、Unix socket HTTP 隧道、命名空间 `SOCK_DGRAM` UDP 转发、`ELFCLASS32`/`ELFCLASS64` 可执行映射装载器，以及注册 `native-proot-mips32be`、`native-proot-mips32le`、`native-proot-mips64n32be`、`native-proot-arm32le` 与 `native-proot-aarch64le`。
- **`profiles/`**：`boot_plan.py`（`1,100` 行）/ `boot_plan_rules.py` / `boot_plan_extensions.py` 数据驱动只读扫描服务与启动线索（含 `pfrm2.0` lighttpd、FastCGI、`runcgi`、`rtspd`、`snmpd`）；`env_synthesis.py` 在 `auto_profile.py` 前后按需合成 `DT_NEEDED` 依赖库、`defaultvalue.gz` XMLDB 默认配置注入（`seed_xmldb_default_config`）与 `ENOENT` 恢复环境；`daemon_runtime.py` 与 `generic_daemon.py` 封装多架构 QEMU/GDB（含 64 位 `aarch64le`）包装器、TCP/UDP readiness 探针及通用 daemon 生命周期。

## 5. 协议、调查、规划与验证核心模块

- **协议与载体**：`protocol.py`（9 类封闭 HTTP/RTSP/UDP 协议驱动）、`generic_protocols.py`（`http-generic`、`rtsp-ascii-port554`、`udp-snmp-v2c-get-port161`）、`carrier_path.py`（统一递归请求字段定位与变异）、`http.py`、`http_multi_step.py`、`udp_protocol.py`、`plan.py`、`reproduce.py`。
- **只读调查与诊断**：`query.py`、`evidence.py`、`localization_helpers.py`、`capacity.py`、`property_probe.py`。
- **修复规划、原语与模板**：`patch_primitives.py`（声明式 `PatchPrimitive` 契约与校验）、`repair_plan.py`、`repair_strategies.py`、`repair_graph.py`、`repair_templates.py`、`repair_analogy.py`、`template_seed.py`、`propose.py`。
- **验证、植入与文本修补**：`verify.py`（固定检查、ELF32/ELF64 不变量、回滚重部署与稳定性验证）、`equivalence_cases.py`、`equivalence.py`、`semantic_oracle.py`（含 `auth_boundary_violation`、`info_disclosure_violation`、`violation_regex`、`safe_statuses`）、`format_string.py`、`tests.py`、`implant.py`、`deployment.py`、`text_patcher.py`（`text_file`/`text-policy`）、`reporting.py`。

## 6. FirmwareWorkflow Mixin 拆分表

`FirmwareWorkflow`（`firmware/loop.py`，`1,849` 行）作为公共入口保留 `_loop_attr` 以兼容既有测试桩；严禁将新增阶段实现重新写回 `loop.py`：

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
1. **单文件规模限制**：除历史特例外全包所有模块 `<= 2,000` 行；`firmware/loop.py <= 1,850` 行，`firmware/profiles/boot_plan.py <= 1,200` 行；
2. **零运行时循环依赖**：含函数内延迟导入，Tarjan SCC 不得存在强连通环；
3. **零跨模块私有导入**：禁止 `from ... import _xxx`；
4. **单向分层与架构隔离**：`workflow.py` 与 `firmware/` 互不导入，下层 `firmware/` 模块不得反向导入 `loop.py`，且 `firmware/` 不得直接导入具体 `arch.mips32*`/`arm32*`/`aarch64*`；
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

0.3.4 架构治理已彻底拆分原 `16,173` 行的单体 `loop.py`；0.4.0 阶段 0 将 MIPS32 植入原语收口至 `arch/`；0.5.0 阶段 3 将 `boot_plan.py` 从 `1,967` 行拆分为 `1,100` 行与规则表 `boot_plan_rules.py`，并建立统一 `MicroIR` 与 `PatchPrimitive`。后续迭代扩展接近 `2,000` 行的模块时应继续保持规则表与独立辅助模块下沉。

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
