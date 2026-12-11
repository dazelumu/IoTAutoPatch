# 固件修复规划设计

## 1. 背景与目标

早期仅在崩溃 PC 附近寻找单一可重定向调用点的修复策略，在面对多阶段字符串传播（如通过 `getenv("HTTP_SOAPACTION")` 流入并经多条路径复制）时存在结构性局限：单点下游拦截可能出现补丁命中但 PoC 依然在兄弟分支崩溃（`hit_but_unfixed`），或因缺乏静态目的缓冲区容量而无法生成合法的有界拷贝提案。

`repair_tool` 的修复规划层（`repair_graph.py`、`repair_plan.py`、`repair_strategies.py`、`property_probe.py`、`repair_templates.py`、`authorization.py`）将修复决策从“单点选址”升级为“**基于 Source–Copy–Sink–Capacity 证据图选择 Repair IR 策略并绑定可控授权**”。

## 2. Source–Copy–Sink–Capacity 证据图（`repair_graph.py`）

基于漏洞上下文、只读 ELF 调查账本与动态观测，控制器构建确定性的规范化证据图（可独立导出 Canonical JSON）：
- **节点类型**：`source`（请求参数、HTTP 头、XML/表单字段、CGI 查找返回值）、`buffer`（栈槽、全局/NVRAM 存储、调用输出缓冲）、`copy`（`strcpy`、`sprintf`、`strcat`、内联复制）、`sink`（崩溃写入、命令执行点）与 `capacity`（栈帧偏移、`memset` 尺寸、调用者回溯容量、运行时探针边界）。
- **边状态约束**：每条传播与证明边均绑定明确证据状态（`confirmed`、`unconfirmed`、`contradicted`、`probe_failed`）。基础探测失败记为控制器诊断状态，不混淆为“路径未覆盖”。

## 3. Repair IR 与策略生命周期

控制器定义了以下标准化 Repair IR 动作，并由 `validate_repair_plan()` 与 `validate_proposal_plan_binding()` 强制校验提案必须绑定有效 `plan_id`、证据集合与策略键：

| Repair IR | 语义 | 核心约束 |
|---|---|---|
| `input-boundary-normalizer` | 在最早可控的直接请求消费边界（或 lookup 返回边界）实施有界 NUL 归一化后继续执行原函数 | `origin_class=direct`、request-owned 证明、运行时/正常边界证据 |
| `bounded-copy-transform` | 将无界拷贝替换为容量感知有界操作 | 已确立目的缓冲区容量与安全截断边界 |
| `capacity-aware-sink` | 替换或包装高危共享 sink | 完整容量边界与调用方语义保护 |
| `allocation-expander` | 扩展分配缓冲区容量 | 明确的分配点、ABI 与对齐契约 |
| `guard-insertion` | 复制或执行前插入前向检查/拦截谓词（如 shell 元字符拦截） | 明确检查覆盖面与安全返回约定 |
| `multi-site-transaction` | 将一组共同构成最小路径覆盖的可控站点组合为原子事务补丁 | draft 试跑验证与 final 授权严格隔离，整体部署与回滚 |
| `capability-insufficient` | 在所有合法候选策略均被运行时证伪后，显式声明当前原语能力不足 | 严禁在存在未验证可操作路径前提前申报 |

策略生命周期由 `repair_strategies.py` 审计：同一策略连续两次深挖失败即自动关闭，禁止仅通过微调同一层次相似地址复活已被反证的策略；若未探测过崩溃函数内部且位于故障 PC 之前的 `unprobed_crash_function_sink` 仍存高优先级线索，控制器会在 `shared_constraints` 与 `required_queries` 中予以独立保留，避免过早被下游排除规则屏蔽。

## 4. 四类性质探针与源边界容量 Oracle

为支撑无盲猜的策略选择，`property_probe.py`、`site_probes.py` 与 `source_boundary.py` 协同提供四类运行时观测探针：

1. **Taint Prefix Probe**：比对正常请求与触发请求在候选位点接收到的真实前缀及派生链，核对参数是否确实归属于目标输入而非残留指针。
2. **Capacity Oracle（按字节窗口绑定）**：在可控边界注入只读容量观测器。针对前置请求可能不经过目标查找逻辑的情况，控制器在每个请求前后采样 marker 文件字节偏移并按 `[before, after)` 窗口精确绑定归属；若所有既有正常样本均不经过该单一分支，自动以将触发字段置为良性短文本的 `controller_benign_lookup_variant` 保证正常下界可观测。容量观测同时记录 `stable_identity`、`observer entry/complete` 状态及前缀归属校验（`prefix_match`），异常时分类为 `source_content_mismatch`、`probe_observer_incomplete` 或 `candidate_target_identity_changed`，不吞错也不误删合法候选。
3. **Cut Dominance Probe**：在同一位点执行旁路/截断试验并复查下游崩溃是否消除，将无法支配全部触发路径的位点标记为 `path_relevant_non_dominating`。
4. **Semantic Blast Radius Probe**：检查共享函数调整对正常控制分支与空输入行为的影响。

## 5. 源边界直执行与多点事务隔离

- **控制器计划直执行**：当源边界或组合事务计划已由控制器通过全部证明与试跑验证时，直接由 `repair_templates.py` 与 `authorization.py` 生成结构化 C 补丁提案，无需令大模型转抄复杂的多站点字节与事务清单。
- **Draft 与 Final 事务隔离**：多点事务先构造仅用于试跑的 draft（不写入授权列表）；只有全部站点共同通过 PoC 阻断与正常检查并安全回滚基线后，才晋升为最终可提交的 `transaction authorization`。

## 6. 离线诊断回放工具

控制器提供两条不发起任何模型请求的离线辅助诊断入口：
- **`repair probe-source`**：复用指定历史 run 的证据账本（仅导入与当前基线 ELF SHA256 一致记录），在真实重托管会话中执行或复测源边界容量探针；
- **`scripts/repair_planning_replay.py`**：读取历史 `repair-results/<run>/final/report.json` 输出 `repair-planning-diagnosis.json`，汇总各轮位点重复度、探针失败原因与建议修复层次，用于在演进规划逻辑前验证旧成功案例零退化。
