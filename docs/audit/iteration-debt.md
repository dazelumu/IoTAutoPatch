# 0.3.4 重构质量审计与结构性权衡记录

生成方式：`python scripts/audit_package.py --write --check-docs --check-arch` + AST 静态扫描。
最新审计数据文件：`docs/audit/package-audit.json`。

## 1. 重构验收与架构门禁指标

0.3.4 将原先高度耦合的固件工作流核心彻底拆解为“顶层工作流门面（`FirmwareWorkflow`）+ 9 个无环单向 Mixin + 下层纯函数辅助与验证模块”，并在 [tests/test_architecture_guards.py](../../tests/test_architecture_guards.py) 与 [scripts/audit_package.py](../../scripts/audit_package.py) 固化自动化硬门禁：

| 治理指标 | 重构前基线 | 0.3.4 当前实测 | 门禁约束 |
|---|---|---|---|
| 全包代码规模 | 75–82 文件（约 52,332 行） | **99 文件 / 56,595 行** | 自动生成 `package-audit.json` |
| 最大单文件 `firmware/loop.py` | 16,173 行 | **1,849 行（-88.6%）** | `test_loop_size_ratchet` (`<= 1,850` 行) |
| 超过 2,000 行的文件 | 3 个（`loop.py`、`mips32.py`、`generic_daemon.py`） | **0 个** | `test_no_new_god_files` (`KNOWN_LARGE_FILES` 为空) |
| 运行时循环依赖（Tarjan SCC） | 4 组直接 2-cycle + 11 模块 SCC | **0 个** | `test_no_runtime_import_cycles` + `--check-arch` |
| 跨模块私有导入（`_xxx`） | 27 处 | **0 处** | `test_no_cross_module_private_imports` + `--check-arch` |
| 禁止反向依赖（下层 → `loop` / `workflow` 互引） | 无自动守护 | **0 处** | `test_no_forbidden_reverse_dependencies` + `--check-arch` |
| 缺 docstring 的公开定义 | 多处历史债务 | **0 项** | `test_public_documentation_debt` + `--check-docs` |
| 可变默认参数（`list`/`dict`/`set`） | 未纳入统一扫查 | **0 处** | AST 全包扫描核验 |

## 2. 已关闭的质量缺陷与代码整理

| 编号 | 问题摘要 | 修复结果 |
|---|---|---|
| D1 | `_marker_handler_coverage`（classmethod）写类属性 `_patch_site_capability_cache` 导致多实例状态泄漏 | 改为实例方法 `_apply_marker_coverage()`，状态隔离在实例域内 |
| D2 | `_wrapper_probe_contract_failed_sites` 初始化后从未读取 | 删除死字段 |
| D3 | `GenericDaemonSupervisor._cgi_exit_sequence` / `_cgi_log_signal_offset` 误用类属性计数 | 移至 `__init__` 显式初始化 |
| D4 | `loop.py` 与 `tests.py` 硬编码 `"/HNAP1"` 路径字面量 | 统一改引 `protocol.HNAP_PATH` / `HNAP_PATHS` |
| D5 | `fatal_sinks` / `state_sinks` 仅在循环体内部赋值导致空 `answers` 下 `UnboundLocalError` | 提至循环外初始化 |
| D6 | 固件能力矩阵与路径解析散落，内置 `shrs` 后端曾混入非法示例字段 | `config.py` 四入口复用统一分层合并与 schema 校验 |
| D7 | 相对 `output.directory` 重叠校验误以进程 CWD 为基准；损坏 UTF-8 抛非领域异常 | 统一相对声明该配置之 YAML 目录校验，异常归口 `RepairError("preparation_failed", ...)` |
| D8 | 同名 JSON 报告并发写共享固定 `.tmp` 文件 | `storage.save_json` 改为同目录独占临时文件写后原子替换 |
| D9 | 清理会话树时直接改动文件写权限，影响共享同一 inode 的硬链接源文件 | 仅对目录补齐删除所需权限，保留原文件只读属性 |
| D10 | HTML 报告轮号与耗时未统一转义；`config.py` 与 `case.py` / `credentials.py` 循环耦合 | 拆分 `reporting.py`、`credentials.py`、`errors.py`、`paths.py` 与 `capabilities.py`，零循环 |
| D11 | 接入目录越界检查晚于目录创建，失败时在受保护输入侧留下空目录 | 目录创建前先做 `contains_or_equals` 预检 |
| D12 | 等价验证层误选辅助字段（`wps_pin` vs `html_response_page`、`UID` vs `account`）与 XML 子标签优先级倒置 | 引入 `_shell_injection_score()` 加权与超长 `xml_tag_name` 优先选取，启用 `PATH` 验证与容量回填 |
| D13 | `ET_DYN` PIC `split_t9_jalr`（`return_skip > 0`）遗漏重放延迟槽参数设置指令 | 修复 `_wrapper_source()` 延迟槽重放条件，经 DAP-1620 `CVE-2025-2620` 重跑闭环验证消除 |
| D14 | 收口清查遗留 `_AutoProfileView` 死类、`requirements.txt` 漏列 `pycryptodome`、反向依赖列表漏列 3 个纯辅助模块、`build.sh` 注释配置键误写 | 清理死类、对齐依赖、将 `authorization` / `equivalence_cases` / `localization_helpers` 纳入 `_LOWER_FIRMWARE_MODULES` 并修正注释 |

## 3. 当前保留的架构权衡与演进约束

以下结构属于当前为了保持 `331+` 既有单元测试与真实闭环稳定性所保留的受控权衡，不构成当前发布阻断，但后续迭代须遵循对应约束：

1. **9 个阶段 Mixin 共享 `self._*` 实例状态及动态转发兼容层**：
   - 原因：`tests/test_firmware_loop.py` 依赖 `monkeypatch("repair_tool.firmware.loop.<name>")` 与 `FirmwareWorkflow` 实例私有状态布局。
   - 约束：Mixin 通过 `_loop_attr` / `_daemon_attr` 保持旧测试路径兼容；所有新增或拆分测试须直接 patch 真实定义模块，新增状态应集中封装而非平铺散落到数十个并列 `_runtime_*` 集合。
2. **8 个接近 2,000 行阈值的大型模块与长流程函数**：
   - 模块规模：`coverage.py`（1,981）、`coverage_gates.py`（1,958）、`profiles/boot_plan.py`（1,931）、`source_boundary.py`（1,896）、`capacity_planner.py`（1,865）、`loop.py`（1,849）、`repair_stage.py`（1,833）、`site_probes.py`（1,815）。
   - 核心长函数：`_localize_round`（1,661 行）、`repair_rounds`（1,016 行）、`_marker_handler_coverage`（994 行）、`_marker_handler_gate`（967 行）、`_prepare_localize_round_context`（824 行）、`build_candidate`（677 行）。
   - 约束：后续向上述模块合入新特性时，必须同步将独立逻辑抽取到新的纯函数或领域数据类模块，确保不触碰 `2,000` 行上限与 `loop.py <= 1,850` 棘轮。
3. **17 处边界 `except Exception`（均已有注释限定语义）**：
   - 分布：`loop.py`（3）、`source_boundary.py`（2）、`workflow.py`（2），以及 `capacity_planner.py`、`deployment.py`、`http_multi_step.py`、`site_probes.py`、`generic_daemon.py`、`triage.py`、`model.py`、`dir825b_2_03/device_supervisor.py`、`dir825b_2_03/wireless.py`、`go_rt_ac750_1_01b03/device_supervisor.py` 各 1 处。
   - 约束：上述全部用于案例回调、会话退出清理写盘（保留主异常）、外部提取后端故障捕获或顶层工作流日志落盘；业务逻辑禁止新增裸 `except:` 或吞异常的 `except Exception`。
4. **设备特定兼容与跨文件接口同构**：
   - `profiles/dlink/` 下两份专属 supervisor 保留用于既定兼容性；全包 10 组模块级同名函数与 48 组类方法同名分布全部来自架构/协议/运行时能力契约接口对齐（`capability_report`、`supports_*`、`validate_capability_report`）、命令行 `main` 及公共辅助函数，属于刻意设计对齐。

## 4. 审计与部署复现

在源码仓库或固定安装目录均可运行静态审计；发布包验证必须部署至固定安装路径（如 `~/tools/project-vuln-repair/`）并激活其 `.venv` 执行，禁止从 Windows 挂载源码路径借用安装环境 `.venv` 冒充部署测试：

```bash
python scripts/audit_package.py --write --check-docs --check-arch
```
