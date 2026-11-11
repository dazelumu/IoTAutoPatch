# 固件修复规划升级设计

## 背景

GO-RT AC750 A1 1.01b03 的 HNAP 长 `SOAPAction` 案例暴露出当前修复控制器的结构性限制：系统能复现故障、恢复崩溃函数、确认请求字段来源，也能把候选补丁部署进真实 runtime，但搜索空间仍集中在崩溃点附近的可重定向调用。对于多阶段字符串传播漏洞，单点 block-only wrapper、leaf replacement 或一次授权写不足以同时满足三个条件：消除故障、保留正常行为、覆盖后续全部危险复制路径。

本设计把修复搜索从“找一个地址”升级为“在 Source–Buffer–Copy–Sink–Capacity 图上选择修复策略，再由控制器生成可验证补丁”。模型仍负责解释证据和选择策略，但不再直接把某个调用点附近的 C 片段当作唯一修复形式。

## 研究映射

| 研究 / 方法 | 可迁移思想 | 本项目落点 |
|---|---|---|
| Operation Mango / MANGODFA | source-to-sink taint 传播和 sink 分类 | 构建请求字段到崩溃 sink 的 bounded dataflow graph |
| BASICS | 静态分析、bounded concolic、栈完整性模板、终局验证 | 类型化 binary patch 模板和结构证明 |
| PatchBin | 二进制数据流逆向、补丁生成、验证不引入新缺陷 | 下游差分验证和补丁性质证明 |
| SAN2PATCH | 漏洞理解、定位、策略、补丁、自评分阶段推理 | Repair Planner 与 proposal 分离 |
| AgenticRepair | crash 语义、内存来源、跨文件数据流上下文工程 | 结构化上下文与证据缺口输入模型 |

## 目标架构

新增 `repair_planning` 阶段，位于 relocalize 之后、proposal 之前。它输出结构化计划；proposal 必须绑定计划中的一个或多个 action。

```text
fault confirmed
  ↓
build source-copy-sink-capacity graph
  ↓
generate repair hypotheses
  ↓
rank by dominance / blast radius / evidence / patchability
  ↓
property probes
  ↓
select Repair IR
  ↓
controller generates patch
  ↓
normal + trigger + downstream differential validation
  ↓
accept / refine same strategy / close strategy / terminal
```

### 图节点

- `source`：请求字段、header、body、CGI 环境变量；
- `buffer`：栈缓冲区、堆对象、字符串对象、NVRAM 存储；
- `copy`：`sprintf`、`strcpy`、`strncpy`、内联 load/store 复制；
- `sink`：崩溃写入、字符串追加、格式化、持久化；
- `capacity`：分配大小、对象头、栈帧边界、固定常量、运行时观测。

边必须携带证据状态：`confirmed`、`unconfirmed`、`contradicted` 或 `probe_failed`。观测失败不能当成站点 miss。

## Repair IR v2

| 类型 | 语义 | 适用场景 | 必需证据 |
|---|---|---|---|
| `input-boundary-normalizer` | 在请求字段首次进入自有存储前做有界规范化 | SOAPAction、CGI 参数、header 字段过长 | 后续读取覆盖面、正常值范围 |
| `bounded-copy-transform` | 将无界复制改为容量感知复制 | 目的缓冲区容量可证明 | 目的容量、源长度、终止符、异常路径 |
| `capacity-aware-sink` | 替换共享 sink 为容量感知实现 | `sobj_add_string` 等公共函数 | 对象容量、失败路径、调用方语义 |
| `allocation-expander` | 扩大对象或缓冲区容量 | 分配点和生命周期清楚 | ABI、对齐、持久化格式、相邻对象 |
| `guard-insertion` | 复制前插入容量检查 | 可拒绝危险输入且不破坏正常路径 | guard 覆盖面和拒绝语义 |
| `multi-site-transaction` | 多点事务补丁 | 无单点支配全部污染路径 | 每点必要性、组合覆盖、回滚策略 |
| `capability-insufficient` | 声明当前原语无法安全修复 | 证据链闭合但无可用原语 | 缺失证据和不可行原因 |

现有 leaf / wrapper / in-place normalization 保留为兼容模板。新计划必须先通过 offline replay 验证，再进入真实模型工作流。

## 修复节点层级

搜索不能只从 crash PC 向外扩展。候选生成采用 meet-in-the-middle：

1. 从请求 source 向后追 direct / derived uses；
2. 从 crash sink 向前恢复 callers、copies、object owner；
3. 从 allocation / object init 向使用点传播容量；
4. 三条链相交处生成候选。

节点层级：

| 层级 | 类型 | 优先级依据 |
|---|---|---|
| L0 | 请求输入边界 | 覆盖面最大，可能最接近根因 |
| L1 | 协议解析 / CGI driver | 通常持有原始请求缓冲区 |
| L2 | handler 入口 | 业务语义清楚 |
| L3 | 字符串构造 / 复制 | 易定位，但可能是中间副本 |
| L4 | 共享 sink | 覆盖多调用方，风险也最大 |
| L5 | 崩溃指令附近 | 直接相关，但常常太晚 |
| L6 | 分配 / 容量 / 生命周期 | 可能是真正根因 |
| L7 | 状态初始化 / 配置 | 适合状态污染类漏洞 |

排序依据包括 path dominance、source proximity、semantic preservation、runtime confirmation、capacity proof、blast radius 和 patch complexity。修复点不在索引中时返回 `site_contract_mismatch`，保持现有地址合同。

## Property Probe

### Taint Prefix Probe

比较 normal / trigger 的参数内容，输出请求字段、派生链、normal prefix、trigger prefix、request-owned 状态和 downstream coverage。只有参数指针相同并不等于拥有同一存储；派生指针必须标注。

### Capacity Oracle

证明目的缓冲区容量、安全写入上限、normal 最大长度、trigger 长度和容量来源。`safe_to_write=false` 必须说明缺失的是分配点、对象头、栈边界还是运行时观测。

### Cut Dominance Probe

在同一候选点依次执行 redirect passthrough、受控 cut / normalize variant 和 downstream observation。marker 命中但下游仍出现攻击前缀时，结果只能是 `path_relevant_non_dominating`，不能当作修复成功或站点 miss。

### Semantic Blast Radius Probe

对共享函数执行多个 normal handler、错误路径、空字符串和边界长度测试，输出受影响 handler、必需副作用、是否可 block、是否可 replace。共享 sink 上不能只做一个控制请求。

## 控制循环

搜索对象从地址列表改为修复假设树。每个假设记录支持证据、反证、证据缺口、已测试策略、可部署状态和关闭原因。

规则：

1. 同一策略最多两次深挖；第二次仍失败则关闭；
2. probe infrastructure failure 不消耗候选终局，使用独立重试预算；
3. 换地址不能复活同一已被反证的策略；
4. 每轮必须产生新证据、新策略或新参数；
5. 所有策略关闭后才允许 `capability-insufficient`；
6. multi-site patch 必须整体部署、整体验证、整体回滚；
7. 成功仍以 `validated_candidate` 和独立 verify 为准，marker、编译或部署成功都不算成功。

### Phase 7A 线上最小闭环

fatal-exit 场景已接入 cut-dominance probe、exact-site request-owned argument、capacity oracle 与 `capacity-aware-sink` 授权。控制器持久化 plan、property report 和 authorization 后，proposal 必须绑定当前 `plan_id`，且持久化授权中的 site、expected bytes、argument、safe prefix、fallback 和证据集合全部匹配。旧 compatibility proposal 不携带 `plan_id` 时继续走历史路径，避免破坏既有 DIR-825 真实闭环。

### Phase 7E：源头边界与多点事务

Phase 7C 的 GO-RT 结果表明，继续在崩溃点附近换地址不会产生新证据。下一层
授权必须扩展到两个仍然可控的策略：

1. **input-boundary-normalizer**：对已证明 direct、request-owned、容量安全
   且差分探针能切断触发路径的最早消费者，授权一次有界 NUL 归一化，然后继续
   调用原函数；
2. **multi-site-transaction**：当多个 path-relevant 节点共同构成最小覆盖时，
   由控制器组合多个已证明模板，一次性构建、部署、验证和回滚。

这不是开放任意写权限。plan 生成前仍必须完成 static provenance、runtime
capacity、cut dominance、normal behavior 和 observed coverage witness。单点
plan 要求 dominating；multi-site 只要求事务级 union coverage 完整且组合最小。

详细设计、测试和实施顺序见
`docs/workpackages/PHASE_7E_SOURCE_BOUNDARY_MULTI_SITE.md`。

Phase 7E 收口规则：

- 单点 source plan 授权前生成 fresh `controller_code_site`，锚点重新读取
  当前 baseline ELF 的完整 call bytes，并绑定 direct source、capacity、
  dominance 和 argument provenance；
- controller plan 直接生成 structured proposal 并进入既有
  build/deploy/verify/rollback 链路，不让模型抄写多 edit JSON；
- proposal 校验 plan id、site bytes、effect 参数、fallback、evidence、
  edit 数量、顺序和 transaction id；
- multi-site 先构建 replay-only draft，不进入最终授权列表；combined
  replay 成功并回滚 baseline 后才生成最终 transaction authorization。
- input lookup return 源点作为 direct source 的等价边界：真实 crash route 中
  的 confirmed lookup 优先，归一化必须保留原 lookup 返回寄存器；容量观察
  必须发生在调用原 lookup 之后。
- capacity oracle 是 request-scoped 证据：每条 marker 记录必须绑定 replay
  中的 normal / trigger 请求；marker 文件的存在性、大小、SHA-256 和原始字节
  必须审计。`records=[]` 是 controller diagnostic failure，不允许解释为
  normal 字符串缺少 NUL，也不允许关闭 source boundary 候选或回退到已被
  runtime 反证的 downstream site。
- return capacity observer 记录三个受控阶段：observer entry、observer
  complete 和完整 capacity record。entry 缺失分类为
  `probe_gate_not_reached`；entry 存在但 complete/record 缺失分类为
  `probe_observer_incomplete`。这些状态只表示控制器诊断链路故障，不改变
  site 事实，也不消耗 source boundary 候选。
- lookup return 的字节采集使用 controller-only direct bounded write：
   observer 不再通过 `/proc/self/mem` 按 guest 地址读取请求值，而是把
   原函数返回指针处的固定前缀直接写入 capacity marker，同时保留
   `/proc/self/maps` 作为映射证据。这样可以避免 QEMU/PRoot 环境中
   `/proc` 地址语义引入的假读取。
- return capacity record 必须先证明内容归属：normal / trigger 的 observed
  prefix 要与 replay 请求中的 `HTTP_SOAPACTION` 前缀一致。若读取成功但
  内容不匹配，decision 分类为 `source_content_mismatch` / 
  `source_observation_conflict`，不解释为容量不足，不关闭候选，也不授权
  写入。该状态说明当前 lookup return 尚未被证明是后续数据流共同源头。
- `repair probe-source` 必须复用计划所在历史 run 的 evidence ledger（或由
  `--evidence` 显式指定），且只导入与当前 baseline SHA256 一致的证据；
  导入保留原 evidence ID，不发起任何新的模型调用。
- direct observer 的 marker 文件必须显式构造 NUL 结尾字符串，并使用
  “记录追加起点 + 事后回写 read result”的事务格式；不能依赖 `O_APPEND`
  文件上的 `lseek` 覆盖旧字段。per-request CGI 的每个进程各写一条完整
  record，controller 再按请求顺序绑定 provenance。
- 候选/诊断 replay 中 confirmed trigger 未崩是 dominance 证据，不是
  baseline 复现失败。baseline 阶段仍必须先证明原始 trigger 会崩溃。
- 同一个“trigger 未崩”事实在不同层有不同含义：候选诊断可将其作为
  cut dominance 证据；read-only capacity oracle 必须看到原 trigger 故障仍
  稳定复现。若 observer 部署后 trigger 已送达但不再崩溃，说明 observer
  改变了语义，分类为 `trigger_fault_not_observed` 并阻断容量授权。
- capacity replay 前后必须比较 target SHA。`stable_identity=false` 不是
  可继续解释的普通字段，而是 `candidate_target_identity_changed` 控制器
  诊断失败；任何已解析 marker 都不能越过该门禁进入 plan。
- normal 容量边界来自已验证样本集：confirmed plan 的 normal control 和
  generated tests 中已通过 baseline oracle 的去重 HNAP pass 请求共同构成
  positive set；控制器不得凭空合成“接近边界”的协议值。trigger 必须保持
  confirmed plan 中的原始请求，decision 显式记录 normal/trigger 样本数。

## 非目标

- 不自动执行不可证明容量的内存写入；
- 不让模型自由生成任意汇编或网络脚本；
- 不为 GO-RT 硬编码地址；
- 不因新规划器降低 DIR-825 既有真实闭环兼容性；
- 不把 diagnostic-only 外部 rehost 结果升级为权威验证。

## 验收

1. Offline replay 能把 DIR-825 三个成功案例的既有策略排在首位；
2. GO-RT 历史 block-only 上游策略被提前标记为 non-dominating 或 capability-insufficient；
3. Property Probe 能区分 path hit、non-dominating、capacity unknown、controller probe failure；
4. Repair IR schema 拒绝缺失容量或覆盖面证据的计划；
5. synthetic MIPS 测试证明 bounded-copy / capacity-aware sink 模板；
6. 真实 GO-RT run 只有在 `validated_candidate` 后才可宣布成功。
