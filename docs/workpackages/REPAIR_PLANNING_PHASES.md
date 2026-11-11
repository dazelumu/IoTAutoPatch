# 修复规划升级分阶段实施任务书

## 原则

- 每阶段只做该阶段内的事，不跳阶段；
- 每阶段有可验证交付物；
- 只跑该阶段定向测试，不重复全量回归；
- 保留旧 leaf / wrapper / in-place 路径，保证 DIR-825 兼容；
- 真实模型调用必须在阶段入口明确获得用户批准。

## Phase 1：离线回放与失败模式账本

**目标**：在不调用模型、不修改工作流的前提下，把历史 run 变成可统计的修复假设数据。

**任务**

1. 新增只读 CLI 工具 `scripts/repair_planning_replay.py`；
2. 输入一个或多个 `repair-results/<run>/final/report.json`；
3. 提取状态、轮次、模型调用数、耗时、崩溃上下文、patch-site probe 结果、proposal 语义拒绝、`hit_but_unfixed` 和重复位点；
4. 输出 `repair-planning-diagnosis.json`，包含 run 摘要、策略事件时间线、地址重复度、证据缺口和建议修复层；
5. 用 GO-RT 最新失败 run 验证；
6. 用 DIR-825 成功案例做只读对照，确认旧成功不被误判。

**验收**

- 工具不修改任何输入 run；
- GO-RT 诊断能识别上游 block-only 为 `hit_but_unfixed`、`sobj_add_string` 为共享 crash sink、probe infrastructure failure 不是 miss、以及地址或策略重复；
- DIR-825 成功案例不产生 `patch_capability_insufficient`。

## Phase 2：Repair Plan schema 与模型阶段拆分

**目标**：让修复计划成为一等数据结构，proposal 必须绑定计划。

**任务**

1. 新增 Plan / Action / EvidenceRef / CapacityClaim / CoverageClaim 严格校验；
2. 定义七类 Repair IR；
3. proposal 增加 `plan_id`；
4. 规划 prompt 与修复 prompt 拆分为漏洞理解、数据流解释、策略选择、补丁参数和自评；
5. 建立计划状态机：proposed、evidence_required、deployable、rejected、closed、capability_insufficient；
6. 旧单点 proposal 自动归一为 compatibility plan。

**验收**

- 缺 plan 的旧 proposal 可兼容；
- 新 schema 拒绝无容量依据的 bounded-copy；
- 拒绝覆盖面为 partial 却声称 full 的 plan；
- 同一策略关闭后不能换地址复活。

**实施状态**

- 已完成 `repair-plan-v1` 严格校验、七类 Repair IR v2 策略、EvidenceRef、CapacityClaim、CoverageClaim、状态机、canonical `plan_id` 与 closed-strategy 防复活；
- 已离线实现 proposal-plan 绑定校验，包括 `plan_id`、action site、mode、结构化 in-place effect 和 evidence 引用；
- 已支持把旧单点 proposal 归一为 compatibility plan，覆盖面显式保持 `unknown`；
- 已用 CVE-2024-57595 归档 proposal 做只读兼容验证；
- 模型阶段拆分 prompt 和线上状态机接入尚未开始，必须在后续小步实施，避免一次性改变现有 DIR-825 成功路径。

## Phase 3：Source–Copy–Sink–Capacity Graph

**目标**：把局部查询结果融合成 bounded 全链路图。

**任务**

1. 从确认 request source 出发做 bounded backward use search；
2. 从 crash sink 出发恢复 callers 和 owner；
3. 从 allocation / object init 传播 capacity；
4. 合并 `request_source_dataflow`、`function_calls`、`inline_copy_sequence`、`argument_flow`；
5. 为每条边写入 evidence state；
6. 输出 dominator / blast-radius 候选索引；
7. 图规模必须有界并可复现。

**验收**

- synthetic MIPS 能识别 source → copy → sink；
- GO-RT 能看到 `HTTP_SOAPACTION -> strrchr -> sprintf/strcpy -> sobj_add_string`；
- DIR-825 三条成功链不被弱化；
- 图查询全部进入 trace 和预算。

**实施状态**

- 已完成只读 `repair-graph-v1` 离线融合器，可合并 request source、function calls、inline copy、argument flow 和 runtime capacity observation；
- 已接入 Phase 1 回放 CLI，真实 GO-RT run 可生成 47 节点 / 44 边 / 21 候选的有界图，并显示下游 `xmldbc_set/sprintf/sobj_add_string` 候选；
- 该图尚未接入线上 query budget、relocalize 或 proposal 流程；图内所有 inline store 仍为 evidence-only，不能授权写入。

## Phase 4：Property Probe

**目标**：从 hit/miss 升级为安全性质观测。

**任务**

1. 实现 Taint Prefix Probe；
2. 实现 Capacity Oracle；
3. 实现 Cut Dominance Probe；
4. 实现 Semantic Blast Radius Probe；
5. probe infrastructure failure 使用独立预算和一次受控重试；
6. 每个候选输出 path hit、dominance、capacity、safe write bound 和 semantic blast radius。

**验收**

- 能区分 marker hit、下游仍污染、容量未知、控制失败；
- synthetic MIPS 正常/触发差分稳定；
- GO-RT `0x4122e0` 类候选可被标记为 non-dominating；
- 观测失败不写入 runtime miss 账本。

**实施状态**

- 已完成只读 `property-probe-report-v1` 离线分类器，输出 Taint、Capacity、Cut Dominance、Semantic Blast Radius、deployment blockers 和 recommended next；
- Phase 1 回放器已附带 property reports；
- Repair Plan 已接入 property gate：新 Repair IR 计划必须逐 action 提供四维 property report 且无阻断才能 deployable；evidence_required 必须列出推导出的缺失证据；旧 compatibility leaf/wrapper/inplace 豁免以保留 DIR-825 成功路径；
- 真实 GO-RT run 中 `0x4122e0` 被判定为 derived taint、capacity contradicted、path-relevant non-dominating；4 个候选的 controller probe failure 保持观测失败分类；
- 尚未实现新的 runtime probe 执行器，也尚未接入线上重试预算和 proposal 门禁。

## Phase 5：模板补丁生成器

**目标**：控制器负责生成和证明二进制补丁。

**任务**

1. 实现 input-boundary normalizer；
2. 实现 bounded copy transform；
3. 实现 capacity-aware sink；
4. 实现 multi-site transaction；
5. 实现 allocation expander；
6. 每个 template 输出静态 proof；
7. 支持整体部署、整体验证、整体回滚；
8. 保持现有 leaf / wrapper 兼容。

**验收**

- synthetic MIPS 上每个模板有正例和反例；
- 无容量证明的 bounded copy 不能生成；
- multi-site 任一点失败必须整体回滚；
- DIR-825 成功案例仍通过。

**实施状态**

- 已完成第一个控制器拥有的 `repair-template-intent-v1`：`input-boundary-normalizer` 在 property gate 全绿时可编译为现有 `bounded_normalization` structured edit；
- 静态 proof 记录写入寄存器/offset/字节数、原调用保留、property report 和 plan_id，且明确不包含模型 C；
- capacity、dominance、blast radius、策略、容量上限和证据任一不满足即拒绝；
- structured intent 已接入现有 `build_candidate()` / `bounded_normalization` Patch IR 链路；
- synthetic MIPS direct-JAL 与 split-JALR 均已验证：baseline 溢出、模板归一化、短输入保留原调用、property 未闭合拒绝生成；
- 已完成第二个控制器生成的模板 `capacity-aware-sink`：property gate 全绿时，只读扫描已证明容量内的请求参数；发现 NUL 则恢复 caller state 并尾跳原 target，未发现 NUL 则跳过原 target。该模板不写内存，静态 proof 记录 writes=[]；direct-JAL 与 split-JALR 均已通过 synthetic MIPS 溢出/合法值差分验证；
- 已完成第三个控制器生成的模板 `bounded-copy-transform`：在 source/destination 参数均来自 `$a0-$a3`、目的容量等于 `safe_write_limit` 且四维 property gate 全绿时，复制至多授权字节数并在最后一个授权字节写 NUL；恢复 caller state 后始终尾跳原 target。direct-JAL 与 split-JALR 均已通过 synthetic MIPS 真实 destination 差分验证；
- 已完成 `multi-site-transaction` 控制器编排：每个 action 仍必须单独绑定字节合同、证据、property report 和单点模板；任一 action 缺证据或模板拒绝时整个事务不返回 edits，`build_candidate()` 只接收完整 edits，从而保持整体部署、整体验证和整体回滚；
- 已完成受限 `allocation-expander` 模板：第一阶段只允许把已证明 request-owned 的分配尺寸参数扩大为原尺寸两倍，且上限 4096 字节；模板不直接分配内存，只重写该参数并继续原 allocator，静态 proof 记录 argument rewrite 且 `writes=[]`；
- `validate_proposal()` 已按 effect kind 拆分合同字段，允许控制器已证明的 `capacity_guard`、`bounded_copy` 与 `allocation_expansion` structured edit 进入统一 sanitizer；这些 effect 仍必须引用站点证据和账本证据；
- guard-insertion 尚未实现独立控制器模板，当前可由 capacity-aware-sink 或 compatibility wrapper 覆盖部分受限场景；multi-site 的线上部署编排和真实 GO-RT 验证仍属 Phase 7。

## Phase 6：控制循环与终局分类

**目标**：停止地址循环，改成策略搜索。

**任务**

1. 引入 hypothesis tree；
2. 记录策略生命周期；
3. 限制每策略两次深挖；
4. probe failure 与 runtime miss 分账本；
5. 每轮要求新增证据或策略；
6. 修复 `patch_capability_insufficient` 终局条件；
7. 报告展示策略树、关闭原因和证据缺口。

**验收**

- 不再重复提名同一 closed strategy；
- probe 失败不耗尽候选终局；
- `capability-insufficient` 必须列出所有缺失原语和证据；
- 报告能解释为什么不是简单地址错误。

**实施状态**

- 已完成离线 `repair-strategy-ledger-v1`；
- 同一策略最多两次 runtime 深挖，第二次仍失败即 closed；换地址不能复活同一 closed strategy；
- controller probe failure 单独计数为 evidence_pending，不消耗 runtime miss 终局；
- `capability_insufficient` 只有在全部策略 closed 且明确列出缺失证据/原语时才产生；
- `scripts/repair_planning_replay.py` 已把历史 probe / semantic rejection 转为策略账本并进入诊断输出；
- 真实 GO-RT run `20261107-160137-1d6765fd` 中，4 个 controller probe failure 保持待观测，runtime contradiction 关闭当前 patch-site 能力，并给出缺失 source boundary / multi-site 原语；因观测仍有缺口，终局是 `strategy_search_incomplete`，不是误报能力不足；
- 该账本尚未接入线上 `FirmwareWorkflow`。

## Phase 7：线上接入与真实闭环

**目标**：只在前面阶段全部通过后进入真实测试。

**任务**

1. 线上接入 fatal-exit cut-dominance probe；
2. 线上接入 exact-site request-owned argument 证明；
3. 复用 runtime capacity probe；
4. 构造并持久化 capacity-aware-sink Repair Plan；
5. proposal 绑定 plan_id 和受控 capacity_guard 参数；
6. 保持 DIR-825 compatibility leaf / wrapper / in-place 路线；
7. WSL 固定路径部署；
8. doctor ready；
9. 先跑 DIR-825 已成功案例回归；
10. 再跑 GO-RT 真实模型任务；
11. 成功后执行独立 verify；
12. 归档团队案例。

### Phase 7A：fatal-exit dominance + capacity-aware-sink 最小线上闭环

**任务**

1. 只对已确认 HNAP `fatal_exit` 场景启用；
2. 候选必须来自模型可见的 `function_calls` / `register_patch_site` 证据，不使用隐藏地址扫描；
3. 部署固定 skip-wrapper：`repair_entry` 恒返回 1，仅用于诊断；
4. 重放 normal control + fatal trigger；
5. 输出 `dominating`、`path_relevant_non_dominating` 或 `probe_inconclusive`；
6. transport/control 失败不得判 miss；
7. probe 后必须恢复 baseline SHA；
8. 对 dominating site 补 exact-site `call_arguments`；
9. 只有确认 request-owned `$a0-$a3` 后执行 capacity probe；
10. 生成四维 property report 和 deployable plan；
11. proposal 必须携带 `plan_id` 并提交 `capacity_guard` structured effect；
12. 控制器校验 plan/action/effect/evidence/argument/max_offset/fallback 全部一致；
13. 未授权的 `capacity_guard` proposal 一律拒绝；
14. 旧 proposal 不带 `plan_id` 继续走历史 validator，不改变 DIR-825 行为。

**验收**

- normal control 失败、trigger 传输失败时结果为 inconclusive；
- skip 后 fatal exit 消失且 control 可用，才可标 `dominating`；
- skip 后 fatal exit 仍出现，标 `path_relevant_non_dominating`；
- rollback 失败作为 infrastructure failure，不得掩盖；
- exact-site argument 未确认、capacity 未 established、dominance 非 dominating 时不生成 deployable plan；
- plan_id、site、argument、max_offset、fallback、evidence 任一不匹配即拒绝；
- 无 controller authorization 的 capacity_guard 不能进入 proposal；
- 不带 plan_id 的旧 DIR-825 proposal 仍可验证。

**当前状态（2026-11-08）**

- 已在线上接入 fatal-exit cut-dominance probe：normal control + fatal trigger 重放后输出 `dominating`、`path_relevant_non_dominating` 或 inconclusive，并且回滚后校验 baseline SHA。
- 对 dominating site 自动补 exact-site `call_arguments`；只有确认 request-owned `$a0-$a3` 后才执行 read-only capacity oracle。
- capacity established 后生成并落盘 `repair-plan-v1`、`property-probe-report-v1` 与 controller authorization；plan 内包含 `capacity-aware-sink` action、canonical `plan_id`、safe prefix、fallback 和证据引用。
- proposal sanitizer 在存在 controller authorization 时允许 `capacity_guard` structured effect；控制器二次校验当前 plan、site、expected bytes、argument、max offset、fallback 和四类证据。
- 无 plan 授权时 `capacity_guard` 仍被拒绝；旧 compatibility proposal 的 `plan_id` 保持可选。
- 修复了一个绑定漏洞：模型提交的 expected bytes 现在必须等于持久化 authorization 中的站点字节，不能只匹配模型反馈里的嵌套授权对象。
- WSL Ubuntu 24.04 开发定向验证：`tests/test_firmware_implant.py tests/test_firmware_repair_plan.py tests/test_firmware_repair_templates.py` — **76 passed, 1 skipped**；`tests/test_firmware_loop.py -k 'capacity_plan or runtime_sink_probe or proposal_prompt or plan_bound or capacity_guard or validate_proposal or bounded_normalization'` — **10 passed**。
- Windows smoke：4 个新增/关键用例中 2 个可运行用例通过，2 个因 Unix socket fixture 在 Windows 不可用跳过；这不是 Linux 行为结论。
- 未部署固定路径、未运行全量回归、未调用真实模型、未运行 GO-RT 真实闭环。

### Phase 2–6 线上最小接入补充（2026-11-08）

- `FirmwareWorkflow` 在 localization 结论与 repair proposal 输入中生成只读
  `repair-planning-view-v1`：
  - 复用线上 evidence ledger 构建 bounded `repair-graph-v1`；
  - 对最多 32 个图候选生成 `property-probe-report-v1`；
  - 图不注册补丁点、不改变 query budget、不授权写入；图不完整时输出
    `evidence_pending` blocker。
- `FirmwareWorkflow` 新增线上策略生命周期账本：
  - 每轮部署、候选失败、候选接受都会写入 `repair-planning/strategy-events.json`；
  - 生成并同步 `repair-planning/strategy-ledger.json`；
  - report 暴露当前策略状态、两次深挖上限、closed strategy 和缺失原语；
  - controller probe failure 仍与 runtime miss 分离。
- `plan_id` 继续作为 proposal 合同字段：legacy DIR-825 proposal 可缺省；
  controller plan 存在时必须精确复制当前授权 id。
- Phase 7A 的授权链保持不变：持久化 plan / property report /
  authorization 先落盘，proposal 再绑定 site、expected bytes、argument、
  safe prefix、fallback 和证据。

### Phase 7B：DIR-825 兼容验证

**任务**

1. 保留 command marker runtime sink probe 语义；
2. 运行既有 wrapper / leaf / in-place structured 定向测试；
3. 确认无 authorization 时不会启用 capacity-aware-sink；
4. 确认新增 proposal `plan_id` 是可选兼容字段。

**验收**

- CVE-2024-57595 wrapper 与 CVE-2025-6291 legacy 路线的定向测试不回退；
- 新 fatal-exit probe 不在 command marker 场景执行；
- 旧配置和旧 run 报告仍可 inspect。

**当前状态（2026-11-08）**

- 已完成代码级 7B 定向验证：
  - implant / Repair Plan / repair templates / graph / property / strategy ledger：
    **92 passed, 1 skipped**；
  - loop Phase 7A/7B 相关集合：**12 passed, 219 deselected**；
  - command marker runtime sink probe 用例保持通过；
  - compatibility wrapper / leaf / structured effect 用例保持通过；
  - 无 controller authorization 时不会启用 `capacity_guard`；
  - legacy proposal 缺省 `plan_id` 仍通过。
- 已完成部署级 7B 验收：
  - 部署包 `dist/project-vuln-repair-0.3.2.zip`（177 个文件，SHA256
    最终 checksum 以同名 `.zip.sha256` 文件为准）
    已部署到固定安装目录，checksum、editable 安装、`pip check`、版本
    `0.3.2` 和实际模块路径均通过；
  - 更新备份保留在
    部署备份 `20261108-130545-phase7b`；
    `.venv`、全局配置、案例和历史结果未被覆盖；
  - 固定路径定向测试：loop Phase 7A/7B 相关集合 **12 passed, 219 deselected**；
    implant / Repair Plan / repair templates **76 passed, 1 skipped**；
  - CVE-2024-57595 run `20261023-015556-7ca0e8ea` 与 CVE-2025-10666 run
    `20261030-013716-09ee0fad` 均可 inspect，状态保持 `validated_candidate`；
  - CVE-2024-57595 正式案例与 `01_DIR-825` 既有案例 doctor 均为 `ready`。
- 本轮未复跑真实 DIR-825 `repair run`，未调用模型，未执行全量回归；旧 run
  inspect 证明兼容读取历史结果，不构成当前版本新的真实修复证据。

### Phase 7C：GO-RT 真实模型测试

**任务**

1. 部署到固定安装目录；
2. 使用 GO-RT 正式案例 doctor；
3. 真实运行 repair；
4. 检查 dominance、capacity、plan、proposal、candidate 验证链；
5. 失败时只读归档证据，不立即重复模型 run。

**验收**

- 报告能解释选择或拒绝 capacity-aware-sink 的原因；
- 只有 `validated_candidate` 才可称修复成功；
- 不把 probe / plan / compile / deploy 单独当作成功。

**当前状态（2026-11-08）**

- 用户批准后已使用正式 GO-RT 案例完成真实模型 run
  `20261108-132709-d70abbf8`；
- doctor 为 `ready`，PoC、baseline fixed checks、定位、重定位、测试生成、
  graph / property / strategy 持久化和 5 个候选部署均真实执行；
- 最终为 `patch_capability_insufficient`，不是 `validated_candidate`；
- `compatibility:wrapper` 被 runtime contradiction 关闭，缺失
  `safe_source_boundary_or_dominating_template`；
- `repair-graph-investigation` 仍为 `evidence_pending`，并识别了
  `soapcgi_main` / `wfadev_main` 的直接 `HTTP_SOAPACTION` 候选；
- 发现终局映射问题：strategy ledger 为 `strategy_search_incomplete`，
  report 却为 `patch_capability_insufficient`，后续需修正；
- 下一步应实现 source-boundary / multi-site plan 的自动升级，而不是继续
  增加同一下游 copy/wrapper 轮次。

### Phase 7D：独立 verify 与案例归档

**任务**

1. 对成功 candidate 执行独立 verify；
2. 归档 PoC、补丁、proposal、plan、property report、runtime probe、验证报告；
3. 记录固件版本、官方来源和 SHA；
4. 清理个人路径和敏感信息。

**验收**

- 独立 verify 结论明确；
- 案例可由团队成员按相对路径复现；
- 不上传原始固件、密钥、本机路径或完整模型响应。

### Phase 7E：源头边界与多点事务授权

Phase 7C 证明继续在下游 copy/sink 附近轮换地址不能解决 GO-RT 的
`HTTP_SOAPACTION` 多路径传播。Phase 7E 的目标是从已确认 request source 中
提取最早 direct consumer，先用 runtime 差分证明它是否支配触发路径；若没有
单点支配者，再用最小覆盖矩阵生成多点事务计划。

范围：

1. source boundary candidate extraction；
2. source-boundary capacity / dominance / normal-behavior probe；
3. single-site `input-boundary-normalizer` controller plan；
4. observed-path coverage matrix；
5. minimal `multi-site-transaction` plan；
6. strategy terminal 修正。

详细设计见 `PHASE_7E_SOURCE_BOUNDARY_MULTI_SITE.md`。

**当前状态（2026-11-08）**

**2026-11-09 P0–P2 追加收口**

**2026-11-09 capacity oracle 观测链路修复**

- 已实现 request-scoped capacity decision：
  - marker 记录必须绑定 replay 中的 normal / trigger 请求；
  - normal 必须存在稳定 NUL；
  - trigger 必须有独立观测，且在 normal safe bound 前不得提前终止；
  - unmatched marker record 不参与 normal/trigger 结论。
- 已实现 marker audit：
  - 记录 expected guest path、文件是否存在、大小、SHA-256；
  - 保留 `capacity-marker.raw` 原始字节，读取失败和字符串能力失败可区分；
  - `records=[]` 不再被解释为 `normal_terminated_prefix_missing`。
- 已实现 normal 多样本采集边界：
  - capacity replay 复用 confirmed plan 中的 normal control；
  - 额外重放 generated tests 中已通过 baseline oracle 的去重 HNAP pass
    请求；
  - 不凭空合成 near-boundary 值；
  - trigger 仍来自 confirmed plan；
  - decision 记录 normal/trigger 样本数和来源。
- 已实现 capacity probe failure 状态：
  - `probe_marker_missing` / `probe_marker_empty` /
    `probe_record_parse_failed` / `probe_full_prefix_missing` /
    `normal_observation_missing` / `trigger_observation_missing`
    属于 controller diagnostic failure；
  - 对应 evidence 显式 `affects_site_fact=false`；
  - source boundary 候选保持 open，不写入 property blocked。
- 已实现 source-first 防回退：
  - source capacity probe 失败时，升级视图显式
    `infrastructure_pending`；
  - 已被 runtime 证明 `hit_but_unfixed` 的 downstream site 不允许重新
    注册；
  - 模型 payload 携带 marker audit 和 failure meaning，防止把观测失败
    当作源头能力不足。
- 定向验证：
  - capacity/request provenance/source gate/strategy ledger/multi-sample
    normal selection：`8 passed, 1 skipped`；
  - strategy ledger 全文件：`7 passed`。
- 尚未重新部署固定路径；
- 尚未调用真实模型；
- 未运行全量回归。

- 已实现 source-first escalation gate：
  - 只有当至少 2 个 path-relevant downstream site 被真实 runtime 证明
    `hit_but_unfixed`；
  - 且存在真实 crash route 内、未失效的 confirmed input lookup；
  - 控制器才把搜索层切换为 `source_boundary`。
- 升级包包含 exact site navigation：
  - exact redirectable lookup 地址；
  - 原始 call bytes、序列、函数范围；
  - lookup-return 边界；
  - source evidence；
  - 明确允许的读查询和 `register_patch_site` 精确地址。
- source mode 中，下游 copy/sink 不允许再次注册；模型提交邻近错误地址时，
  反馈直接给出 required exact site 和 retired sites，不消耗 query budget。
- 已实现 `repair-shared-constraints-v1`：
  - 每个已否定下游假设带 runtime contradiction 语义；
  - 源头假设带 not-probed/probed 状态；
  - 该账本同时进入 localization payload、repair planning view 和 gate
    feedback；
  - 账本是 runtime 共享约束，不是模型结论或自动补丁授权。
- 2026-11-09 追加：proposal prompt 同样携带共享约束与 source-first 视图；
  对 lookup-return 边界明确“先调用原 lookup、保留返回值”，禁止把
  input lookup 当作 downstream copy 做 no-op/replacement。
- 2026-11-09 追加 P2 相似案例检索：
  - 新增本地确定性 `repair-analogy-index-v1`；
  - 按协议、outcome、source 事实检索 prior-case lesson；
  - 输出 preferred layer 和 avoid 列表；
  - 检索结果进入 repair planning view 和 proposal prompt；
  - 结果明确 advisory，不提供地址、不证明 ownership、不授权编辑。
- 2026-11-09 触发链路收口：fatal runtime sink probe 返回
  `path_relevant_non_dominating` 时，控制器立即把该 site 记为
  block-only 与 structured 双策略 retired；两个此类 decisive 结果即可
  触发 source-first escalation，不依赖后续候选部署失败。
- 2026-11-09 capacity 观测补强：established decision 现在显式记录
  `pointer_identity`、`mapping_identity` 和 `shared_storage_observation`。
  多个请求观察到多个指针/映射时不会被误写成 stable single storage；
  后续 return normalization 仍以安全 bound 和 runtime 差分为准。
- 该升级不包含设备硬编码地址；地址只能来自已持久化的
  `request_source_dataflow` 证据和当前 ELF bytes。
- 定向验证：`4 passed` 覆盖 crash-route lookup 优先、exact gate 和
  source-first 升级。
- 未部署固定路径、未调用真实模型、未运行全量回归。

- 已实现 source boundary candidate extraction：
  - 只接受已存在 `request_source_dataflow` 证据中的 direct、redirectable、
    `$a0-$a3` 消费者；
  - derived pointer、不可重定向调用、无法恢复完整 call bytes 的地址被拒绝；
  - 同一函数去重，避免重复探测同一入口；
  - 控制器从 ELF 重新读取完整 call sequence bytes，不信任模型地址。
- 已实现 source-boundary capacity + cut-dominance runtime probe：
  - 复用 runtime capacity oracle；
  - 容量未建立时只写 `property_blocked` 策略事件；
  - 容量建立后部署一次诊断性 `bounded_normalization`，继续调用原消费者；
  - normal control 可用且 fatal trigger 消失才判定 dominating；
  - trigger 仍出现则关闭当前 source 候选；
  - transport/control incomplete 保持 inconclusive；
  - 每次探测后恢复 baseline。
- 已实现 controller-owned single-site `input-boundary-normalizer` plan：
  - 持久化 plan、property report、authorization 和 controller intent；
  - plan 绑定 site bytes、argument、safe max offset、NUL termination、
    call-original fallback 和 evidence；
  - 无模型 C source。
- 已实现 multi-site transaction 的最小覆盖选择与 controller 编译：
  - 新增 `transaction-property-report-v1`；
  - 单个组件可为 path-relevant non-dominating；
  - 事务整体必须 normal behavior preserved、observed trigger path 全覆盖、
    minimal cover=true、atomic rollback=true；
  - 控制器选择最少 site 组合并生成完整 edits；
  - 单点 cover 不伪装成 multi-site 事务。
- 已实现 controller transaction replay：
  - 先生成 replay-only draft，不进入最终授权列表；
  - normal + trigger 差分失败则关闭该事务；
  - 成功后才保留 transaction authorization，并将 transaction id 写入 plan；
  - replay 后恢复 baseline。
- 已完成 Phase 7E 收口：
  - 单点 source plan 生成 fresh `controller_code_site`，并重新读取当前
    baseline ELF 的完整 call bytes；
  - controller plan 直接生成 structured proposal，不交给模型抄写；
  - proposal 严格绑定 plan id、site bytes、effect 参数、evidence、edit
    顺序和 transaction id；
  - replay 失败不会残留 pending authorization。
- 已实现真实 crash route 内的 input lookup return 源头：
  - source candidate 只接受当前 crash route 中 handler 的 confirmed
    input lookup，不再被更低地址的非路径 direct consumer 干扰；
  - `return_normalization` gate 先调用原 lookup，扫描其返回指针，仅在
    授权偏移写入一个 NUL，并把原 lookup 的 `$v0/$v1` 返回给 caller；
  - controller-only `return_capacity_gate` 先调用原 lookup，再把返回指针
    交给只读 observer，最后恢复原返回寄存器；
  - `diagnostic_return_capacity` 不开放给模型 proposal。
- 已修正终局分类：
  - source 策略尚未执行且有规划事件时，不再误报
    `patch_capability_insufficient`；
  - source/multi-site 已有决定性 runtime 反证且无可用候选时，才允许
    capability insufficient。
- 定向验证（WSL Ubuntu 24.04 venv，仅开发验证，不是部署测试）：
  - source/controller transaction/capacity/runtime probe 关键集合：
    14 passed；
  - implant / Repair Plan / templates / graph / property / strategy /
    evidence audit：119 passed, 1 skipped；
  - return normalizer / return capacity gate / source lookup 选择 / plan
    绑定定向集合：11 passed；
  - 覆盖 source candidate、source probe、fresh controller anchor、
    controller proposal 绑定、multi-site draft/final 隔离、replay 失败
    不残留授权、transaction template、真实 MIPS request-source dataflow。
- 尚未真实 GO-RT 模型验证；
- 尚未部署固定路径；
- 未运行全量回归；
- 未调用真实模型。

**验收**

- DIR-825 兼容；
- GO-RT 出现 `validated_candidate`；
- 独立 verify 通过；
- 文档和 VALIDATION 明确区分实现、定向验证、真实闭环和未验证项。
