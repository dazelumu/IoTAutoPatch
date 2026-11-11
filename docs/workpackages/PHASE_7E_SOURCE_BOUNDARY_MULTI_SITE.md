# Phase 7E：源头边界与多点事务修复设计

## 1. 问题定义

Phase 7C 的 GO-RT 真实 run 说明：崩溃点附近的单点 wrapper、leaf replacement
或一次原地截断不能覆盖 `HTTP_SOAPACTION` 的多条后续复制路径。失败不是模型
完全没有找到相关地址，而是控制器缺少两类可授权修复：

1. **源头边界归一化**：在请求字段第一次进入业务逻辑的直接消费者处，对该
   请求自有缓冲区做一次有界 NUL 归一化，再继续调用原函数。
2. **多点事务修复**：当多个必要分支没有共同单点支配者时，用一组已证明的
   受控 edit 同时部署、同时验证、同时回滚。

本阶段不放宽为“模型任意写内存”。所有新增写操作仍必须由控制器根据静态
provenance、runtime 容量和差分探针生成，并绑定 canonical `plan_id`。

## 2. 源头候选定义

来源是已确认 request field（例如 `HTTP_SOAPACTION`）的
`request_source_dataflow` 证据。候选必须同时满足：

| 条件 | 证据 |
|---|---|
| 直接来源 | consumer 的 `origin_class=direct`，不是 derived pointer |
| 请求字段绑定 | 参数来自该字段的 input lookup 返回值 |
| 可重定向 | call site `redirectable=true` |
| 参数可观察 | 参数位于 `$a0-$a3` |
| 字节合同 | 控制器从 ELF 读取完整 call sequence bytes |
| 候选语义 | 优先 `strlen` / `strchr` 等只读 direct consumer |

禁止把以下位置当源头：

- `strrchr(input, '/') + 1` 等派生指针；
- 下游 `sprintf` / `strcpy` / `sobj_add_string` 的目的缓冲区；
- 未证明 request-owned 的共享对象；
- 未从当前 run 证据恢复出的隐藏地址。

### 2.1 input lookup return 源头

当真实 crash route 中的 handler 通过 `getenv("HTTP_SOAPACTION")` 等
confirmed input lookup 获得源头值时，修复边界可以选择 lookup 调用本身。
该类候选必须满足：

- lookup site 属于真实 crash route，不能只按最低地址全局选择；
- call site 是 direct JAL 或可安全重定向 split JALR；
- lookup 返回值是后续读取的 confirmed source；
- 容量 oracle 必须在调用原 lookup 之后观察 `$v0`；
- 诊断归一化必须调用原 lookup，扫描返回指针，写入一个授权 NUL，再把
  原 lookup 的 `$v0/$v1` 原样返回给原 caller。

该路线新增的 gate 是 `return_normalization`。它不是模型自由写内存：
`max_offset`、fallback、site bytes 和 evidence 仍全部来自 controller plan。
容量诊断使用 controller-only 的 `return_capacity_gate`，先调用原 lookup，
再把返回指针交给只读 observer，最后恢复并返回原 lookup 结果。模型不能
提交 `diagnostic_return_capacity` effect。

### 源头候选输出

```json
{
  "site": 4246236,
  "site_hex": "0x0040e3dc",
  "callee": "strlen",
  "function": "soapcgi_main",
  "argument_index": 0,
  "source_field": "HTTP_SOAPACTION",
  "source_evidence": "e7",
  "expected_hex": "<controller-read call sequence bytes>",
  "origin_class": "direct"
}
```

排序规则：

1. direct 且 earliest 的 source consumer 优先；
2. 同一函数只取一个候选，避免同一入口重复探测；
3. 正常控制请求会执行的 direct consumer 优先；
4. derived consumer 只作为下游覆盖 witness，不作为源头写目标。

## 3. 源头覆盖证明

“所有后续读取共同依赖同一个缓冲区”不能只用静态图断言。Phase 7E 使用四层
witness，输出保守结论。

### 3.1 Static provenance witness

`request_source_dataflow` 必须显示：

- confirmed input lookup；
- candidate 参数 direct 来自该 lookup；
- 下游已知 copy/sink 从同一 source 节点可达；
- derived 指针显式标记，不能冒充 original storage。

结论只能写成：

```text
static_source_reachability_observed
```

不能写成全局所有权证明。

### 3.2 Runtime prefix witness

对候选 site/argument 执行只读 capacity oracle：

- normal 请求在该参数中观察到终止符；
- trigger 请求观察到超长攻击前缀；
- 写入偏移落在可写私有 mapping；
- 输出 `safe_max_offset`，第一阶段仍限制在 1..64。

该 witness 证明“当前请求确实把这个字段送到了该参数”，并给出安全写入上界。

对 input lookup return 源头，同一 oracle 语义改为观察原 lookup 调用后的
`$v0`。不能在 wrapper 入口读取调用前 `$v0` 后冒充返回值证据。

### 3.3 Cut-dominance witness

部署一次诊断性 `bounded_normalization`：

1. 在候选 direct consumer 前，对 request-owned 参数写入一个 NUL；
2. 继续调用原 `strlen` / `strchr`；
3. 重放完整认证和触发前缀；
4. 观察正常控制请求与 fatal trigger；
5. 立即回滚 baseline 并校验 SHA。

分类：

| 观察 | 结论 |
|---|---|
| normal control 可用，trigger fatal 消失 | `dominating_observed` |
| normal control 可用，trigger 仍 fatal | `path_relevant_non_dominating` |
| control/transport 失败 | `probe_inconclusive` |
| rollback 失败 | `infrastructure_failed` |

`dominating_observed` 只表示已复现 trigger path 被覆盖，不宣称覆盖固件中
所有理论路径。

### 3.4 Downstream coverage witness

若需要更强的覆盖证明，在归一化 candidate 部署期间对图内已确认 downstream
copy/sink 做只读参数采样：

- 采样点必须来自模型已见证据或 repair graph；
- 每 run 最多 8 个；
- 若下游仍观察到超长 trigger 前缀，候选降级为 non-dominating；
- 若下游前缀被截断或路径不再执行，记录为 coverage witness；
- 采样失败不判 runtime miss，只记录 evidence pending。

最终 coverage 状态：

| 状态 | 含义 |
|---|---|
| `full_observed_trigger_path` | 已复现触发路径全部被切断 |
| `partial_observed` | 只切断部分已知路径，不能生成单点 plan |
| `unknown` | witness 不足 |

不允许把 `full_observed_trigger_path` 表述成 `all-paths`。

## 4. 源头授权计划

当以下条件全部成立时，控制器生成
`strategy=input-boundary-normalizer` 的 deployable plan：

1. static direct provenance 成立；
2. capacity oracle `safe_to_write=true`；
3. cut-dominance 为 `dominating_observed`；
4. normal control 全部通过；
5. trigger fault 消失；
6. baseline 已恢复且 SHA 一致；
7. required evidence 全部进入 ledger；
8. `max_offset <= safe_max_offset <= 64`。

计划必须包含：

- action site；
- argument；
- `expected_hex`；
- `max_offset`；
- `termination=0`；
- `fallback=call_original`；
- capacity evidence；
- source provenance evidence；
- cut-dominance evidence；
- normal behavior evidence；
- coverage evidence。

持久化结构：

```text
repair-plans/source/<site>/plan.json
repair-plans/source/<site>/property-report.json
repair-plans/source/<site>/capacity.json
repair-plans/source/<site>/probe.json
repair-plans/source/<site>/authorization.json
```

授权对象：

```json
{
  "kind": "bounded_normalization",
  "plan_id": "<canonical plan id>",
  "site": 4246236,
  "site_hex": "0x0040e3dc",
  "argument": 0,
  "max_offset": 32,
  "termination": 0,
  "fallback": "call_original",
  "required_evidence": ["source", "capacity", "dominance", "normal"]
}
```

模型或控制器 proposal 必须逐字段复制该授权；换 site、argument、offset、
fallback、evidence 或 plan id 全部拒绝。

## 5. 多点事务修复

### 5.1 触发条件

只有在以下情况才尝试 multi-site：

1. 至少两个 source/copy/site probe 被证明 path-relevant；
2. 单点 plan 的 runtime 差分不能消除 fault；
3. 每个候选自身有安全 property report；
4. 图能给出 observed path coverage matrix；
5. 存在不超过 4 个 site 的最小覆盖组合。

不允许模型自由提议额外地址。组合由控制器求解，模型不能添加、删除或替换
action。

### 5.2 Coverage matrix

每个候选记录其对 observed paths 的切断结果：

| path | site A | site B | site C |
|---|---:|---:|---:|
| fatal trigger branch 1 | 1 | 0 | 1 |
| fatal trigger branch 2 | 0 | 1 | 1 |
| normal control | preserve | preserve | preserve |

求解目标：

```text
覆盖全部 observed fatal branches
且保持全部 normal controls
且不存在可移除的冗余 site
```

第一版最多枚举 4 个 site：

```text
C(1..4, k)，k <= 4
```

若多个组合等价，优先：

1. 更接近 source；
2. 写操作更少；
3. blast radius 更小；
4. evidence 更完整；
5. site 数更少。

### 5.3 事务性质

multi-site plan 使用：

```text
strategy = multi-site-transaction
```

每个 action 仍必须是已支持的控制器模板：

- `input-boundary-normalizer`
- `capacity-aware-sink`
- `bounded-copy-transform`
- `allocation-expander`

事务要求：

1. 每个 action 有独立 expected bytes 和 evidence；
2. 每个 action 的容量、taint 和 blast radius 单独成立；
3. action 的 dominance 可以是 partial，但组合 coverage 必须覆盖 observed
   trigger paths；
4. 任一 action 编译失败，整个事务不生成 edits；
5. build candidate 只接受完整 edits，天然避免半补丁；
6. 部署失败立即恢复 baseline；
7. 验证失败整体回滚；
8. 最终 report 记录每个 action 的必要性和移除任一 site 的预测结果。

### 5.4 Property gate 调整

现有单点模板要求 `dominance=dominating`。这对单点 plan 正确，但不能直接
用于 multi-site 的组件 action。

新增事务级 gate：

```text
transaction-property-report-v1
```

字段：

- per-action taint；
- per-action capacity；
- per-action blast radius；
- per-action observed path effect；
- union coverage；
- normal behavior；
- minimality；
- rollback contract。

规则：

- 单点 plan 仍要求 action dominating；
- multi-site 组件 action 允许 `path_relevant_non_dominating`；
- 事务整体必须 `union_coverage=full_observed_trigger_path`；
- 事务整体必须 `normal_behavior=preserved`；
- 事务整体必须 `minimal_cover=true`；
- 任一 action 缺容量或 taint 不成立，整包拒绝。

## 6. Proposal 接入方式

Phase 7E 采用控制器直生成 proposal，减少模型抄写多 edit 时的新错误。

### 单点源头 plan

控制器调用：

```text
compile_input_boundary_normalizer(...)
```

生成 structured edit 后直接进入现有：

```text
build_candidate -> deploy -> verify -> rollback/accept
```

模型不需要重写 C 或多字段 JSON。

### 多点 plan

控制器调用：

```text
compile_multi_site_transaction(...)
```

得到完整 edits 后同样直接进入现有 build/deploy/verify 流程。

### 审计与模型边界

- proposal 文件标明 `controller_generated=true`；
- patch proof 保存每个 action 的 template id；
- report 显示 plan id、action sites、coverage matrix 和 transaction id；
- 模型仍负责解释证据、选择调查方向和提出语义假设；
- 写什么、写多大、一次写几个点，由控制器授权决定。

## 7. 线上流程

```text
repair round feedback
  ↓
strategy ledger shows downstream strategies exhausted / incomplete
  ↓
extract source candidates from request_source_dataflow
  ↓
for each bounded candidate:
  ├─ read-only capacity oracle
  ├─ diagnostic bounded normalization
  ├─ normal + trigger differential
  └─ rollback baseline
  ↓
single dominating source found?
  ├─ yes → controller source plan → build/deploy/verify
  └─ no → build observed path coverage matrix
         ↓
       minimal multi-site cover?
         ├─ yes → controller transaction plan → build/deploy/verify
         └─ no → strategy_search_incomplete
```

接入时机：

1. 第一轮 repair 后仍为 `hit_but_unfixed`；
2. 或 strategy ledger 缺失 `safe_source_boundary`；
3. 或多轮 relocalize 重复进入 downstream copy/sink；
4. 不在 DIR-825 compatibility plan 已可解释时抢先启用。

## 8. 预算与重试

新增独立配置：

```yaml
repair:
  firmware_source_boundary_probe_enabled: true
  firmware_source_boundary_probe_limit: 4
  firmware_downstream_witness_limit: 8
  firmware_multi_site_max_actions: 4
  firmware_source_boundary_infra_retry: 1
```

规则：

- source probe 不消耗模型 localization query budget；
- 每个 site 只允许一次 controller infrastructure retry；
- transport/control incomplete 不算 runtime miss；
- 事实性 non-dominating 不重试；
- 多点事务每个 run 最多部署验证一次；
- rollback 失败立即 `infrastructure_failed`。

## 9. 终局修正

当前 `strategy_search_incomplete` 被映射成
`patch_capability_insufficient` 是错误结论。

修正规则：

| 条件 | report status |
|---|---|
| source/multi-site 未执行且 allowance 耗尽 | `strategy_search_incomplete` |
| source/multi-site 全部执行且被 runtime 反证 | `patch_capability_insufficient` |
| probe infrastructure 持续失败 | `infrastructure_failed` 或 evidence pending |
| candidate 验证通过 | `validated_candidate` |

`patch_capability_insufficient` 必须列出：

- 已关闭策略；
- 已探测 source candidates；
- 已尝试最小 multi-site covers；
- 缺失证据；
- 缺失原语；
- 正常行为约束。

## 10. 定向测试

### Source candidate

1. direct consumer 被接受；
2. derived pointer 被拒绝；
3. non-redirectable call 被拒绝；
4. 非 `$a0-$a3` 参数被拒绝；
5. 同一函数重复候选去重。

### Runtime probe

1. capacity established 才允许写探针；
2. normal 可用 + fault 消失 = dominating observed；
3. normal 可用 + fault 仍在 = non-dominating；
4. control incomplete = inconclusive；
5. rollback 后 baseline SHA 一致；
6. rollback 失败为 infrastructure failure。

### Plan binding

1. 正确 source plan 可编译；
2. wrong plan id / site / expected bytes / argument / max offset / fallback /
   evidence 拒绝；
3. 无授权 `bounded_normalization` 不能进入普通模型 proposal；
4. `max_offset > safe_max_offset` 拒绝；
5. coverage partial 不能生成 deployable 单点 plan。

### Multi-site

1. edit 数必须等于 action 数；
2. 缺任一 action 拒绝；
3. 多余 action 拒绝；
4. site overlap 拒绝；
5. 非最小覆盖拒绝；
6. 任一 action 编译失败整包拒绝；
7. 部署后全部 edits 同时生效；
8. 验证失败整体回滚；
9. DIR-825 旧单点 leaf / wrapper / in-place proposal 不回退。

### 终局

1. source 未探测时不允许 capability insufficient；
2. source 已反证且 multi-site 无覆盖时可 capability insufficient；
3. probe infrastructure failure 保持 evidence pending；
4. accepted 只有在完整 candidate verify 后出现。

## 11. 实施顺序

### 7E-1 终局与候选抽取

- 修正 strategy terminal 映射；
- 实现 `_source_boundary_candidates()`；
- 补定向测试；
- 不部署、不调用模型。

### 7E-2 源头 runtime 探针

- 接入 capacity oracle；
- 构造 diagnostic bounded normalization；
- 重放 normal + trigger；
- 回滚并写 `source_boundary_probe` evidence；
- 补定向测试。

### 7E-3 单点 source plan

- 生成 property report；
- 生成 deployable plan；
- controller 直接编译 structured edit；
- 接入 build/deploy/verify；
- 补 plan binding 测试。

### 7E-4 多点事务

- 实现 coverage matrix；
- 实现最小覆盖求解；
- 新增 transaction property report；
- 调整 multi-site template gate；
- controller 直接生成完整 edits；
- 补事务测试。

### 7E-5 兼容与打包

- 运行 DIR-825 compatibility 定向集合；
- 运行 GO-RT planning 定向集合；
- 更新 `VALIDATION.md`；
- 打包并校验；
- 等待用户明确批准后再部署和真实模型测试。

## 12. 非目标

- 不允许任意地址写；
- 不允许模型提供汇编或可写内存 C；
- 不跳过 fresh evidence registration；
- 不把 observed trigger path 说成全固件所有路径；
- 不让 Greenhouse / Firmwell 参与权威修复验收；
- 不因 GO-RT 特例硬编码地址或字段。
