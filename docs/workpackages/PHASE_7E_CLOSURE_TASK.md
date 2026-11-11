# Phase 7E 收口任务书：控制器计划直执行与事务授权隔离

## 目标

Phase 7E 已能发现 direct request-source 候选、执行源头差分探针、生成单点源头计划和 multi-site 最小覆盖。本任务收口剩余四类问题，使 7E 从“可规划”变成“可安全执行”：

1. controller plan 不再交给模型抄写；
2. multi-site replay 与最终授权隔离；
3. 控制器源头位点有 fresh 锚点；
4. plan/effect/transaction 严格绑定并可审计。

本任务不扩大为任意写权限。所有新执行路径仍必须满足：direct source、request-owned argument、runtime capacity、normal-control preserved、fault removed、baseline rollback、原子部署。

## 问题与方案

### P0-1 controller plan 直接执行

问题：当前单点 plan 只把 authorization 放进模型 prompt，等待模型转抄 proposal。模型抄写多点 JSON 容易引入 plan/site/evidence 错误，且职责不清。

方案：

- 新增 `_controller_proposal_from_plan(record)`；
- 单点 `input-boundary-normalizer` 使用已持久化的 `controller-intent.json`；
- multi-site 使用 `transaction.json` 中的完整 edits；
- `propose()` 在 `trigger_still_crashes` 反馈下发现有效 controller plan 时直接返回 proposal；
- proposal 保存 `controller-proposal.json`，包含 plan id、strategy、sites、controller_generated=true；
- 该路径不调用 `ask("repair")`，不产生模型请求。

### P0-2 multi-site draft/final 隔离

问题：`_controller_transaction_replay()` 先生成 pending record，并把 record 加入 `_controller_transaction_plans`；replay 失败后 pending record 残留，可能被误认为授权。

方案：

- `_draft_multi_site_transaction()` 只构建 plan、transaction report、transaction 与 edits，不写 `_controller_transaction_plans`；
- `_controller_transaction_replay()` 只消费 draft；
- replay 失败或异常时保存 rejected/contradicted 记录，不产生最终授权；
- replay 成功后调用 `_authorize_multi_site_transaction()`，此时才追加最终 record；
- `propose()` 只接受最终授权 record，draft 不能进入执行。

### P1 fresh controller anchor

问题：source boundary 位点来自控制器数据流推导，不一定有 `model_code_site`。跳过 fresh evidence 会破坏既有防伪造链。

方案：

- 在源头 plan 授权前注册 `controller_code_site`；
- 证据包含 exact site bytes、direct source evidence、capacity evidence、dominance evidence、source field、argument index；
- 注册后按 site/bytes 加入 proposal evidence；
- controller proposal 校验必须要求 fresh anchor，且 anchor 中的 bytes 与 plan/edit 一致；
- multi-site 每个 action 都必须有独立 fresh controller anchor。

### P1 严格绑定校验

新增 `_validate_controller_proposal(record, proposal)`，至少校验：

- target SHA；
- plan id；
- strategy；
- edit 数量等于 action 数量；
- site 顺序等于 plan actions；
- expected_hex 精确匹配；
- 每个 edit 均为 wrapper structured effect；
- bounded_normalization: argument、max_offset、termination、fallback；
- capacity_guard: argument、max_offset、fallback；
- evidence 包含 action evidence、capacity evidence、fresh anchor；
- multi-site transaction id 唯一且匹配；
- 无 C source；
- proposal 不是 replay 失败后的 pending/rejected record。

## 实施范围

修改：

- `repair_tool/firmware/evidence.py`
- `repair_tool/firmware/loop.py`
- `tests/test_firmware_loop.py`
- `docs/REPAIR_PLANNING.md`
- `docs/workpackages/REPAIR_PLANNING_PHASES.md`
- `docs/workpackages/PHASE_7E_SOURCE_BOUNDARY_MULTI_SITE.md`
- `VALIDATION.md`
- `docs/CHANGELOG.md`
- `docs/releases/0.3.2.md`

不得修改：

- 版本号；
- 既有 DIR-825 leaf/wrapper/in-place proposal 兼容路径；
- Greenhouse/Firmwell/FirmAE runtime；
- 模型 API 配置；
- 用户案例和历史结果。

## 定向测试

必须新增或覆盖：

1. 单点 source plan 生成 fresh `controller_code_site`；
2. controller proposal 包含 anchor 并可直接 build；
3. wrong plan/site/bytes/argument/bound/fallback/evidence 拒绝；
4. multi-site draft 不进入 `_controller_transaction_plans`；
5. replay 失败后授权列表为空；
6. replay 成功后才生成最终授权；
7. multi-site proposal edit 数量、顺序、site、bytes 错误全部拒绝；
8. controller plan 返回时 `flow.ask` 不被调用；
9. 旧 DIR-825 proposal validator 兼容；
10. planning/template/graph/property/strategy 相关既有定向集合。

Windows 缺 clang/qemu/Unix socket 的用例可按既有规则 skip；核心安全绑定必须在可用环境执行。优先使用 WSL venv 执行 Linux 依赖用例。

## 完成标准

- 定向测试通过；
- `py_compile` 通过；
- `git diff --check` 通过；
- `python scripts/package.py` 与 `--check` 通过；
- 文档明确“已实现、定向验证、未真实模型验证、未部署、未全量回归”；
- 不调用真实模型；
- 不跑全量回归；
- 不部署；
- 不上传 Git。

## 实施记录（2026-11-08）

- 已新增 `controller_code_site` fresh 锚点；单点源头 plan 授权前会重新读取当前 baseline ELF 的完整 redirectable call bytes，并绑定 direct source、capacity、dominance、source field 和 argument index。
- 已实现 `_controller_proposal_from_plan()`：单点 plan 直接复用 controller intent 的 structured edit，multi-site 直接复用最终 transaction edits，不再交给模型抄写。
- 已实现 `_validate_controller_proposal()`：校验 plan id、site、expected bytes、effect 参数、fallback、required evidence、edit 数量、顺序和 transaction id；draft transaction 不可执行。
- 已拆分 `_draft_multi_site_transaction()` 与 `_authorize_multi_site_transaction()`：draft 只用于构建、部署、normal/trigger replay 和回滚；失败不会进入 `_controller_transaction_plans`；replay 成功后才生成最终授权。
- `propose()` 在 `trigger_still_crashes` 后发现 controller plan 时直接保存 `controller-proposal.json` 并返回，不调用修复模型。
- 修复两个测试暴露的兼容问题：未初始化 workflow 不因 `_semantically_rejected_sites` 缺省崩溃；conclusion payload 在无 reproduction 状态下不强制构建 planning view。

定向验证：

- Windows：`3 passed`（source proposal 绑定、multi-site 最小覆盖/draft 拒绝、replay 失败隔离）。
- WSL Ubuntu 24.04 既有 venv（开发定向验证，非部署测试）：
  - `tests/test_firmware_loop.py -k "source_boundary or multi_site or controller_proposal or capacity_plan or runtime_sink_probe"`：14 passed。
  - `tests/test_firmware_implant.py tests/test_firmware_repair_plan.py tests/test_firmware_repair_templates.py tests/test_firmware_repair_graph.py tests/test_firmware_property_probe.py tests/test_firmware_repair_strategies.py tests/test_evidence_audit.py`：119 passed, 1 skipped。
- `python -m py_compile` 通过；`git diff --check` 通过。

边界：尚未调用真实模型，尚未运行 GO-RT 真实修复，未部署固定路径，未执行全量回归。定向测试和合成 MIPS 证据不能替代 `validated_candidate`。

