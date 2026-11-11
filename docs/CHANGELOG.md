# 变更记录

本文件保留压缩后的版本历史。详细历史证据和旧发布记录保存在被忽略的本机归档中，不进入团队源码树。

## 0.3.2 - 2026-10-31

- 新增修复规划升级设计和分阶段任务书；Phase 1 离线回放器可从历史 firmware run 中提取 `hit_but_unfixed`、probe infrastructure failure、重复位点和语义拒绝策略，为 Source–Copy–Sink–Capacity 图和 Repair IR v2 提供可复现数据。
- 新增 `repair-plan-v1` 独立数据合同：七类 Repair IR v2 策略、Action/EvidenceRef/CapacityClaim/CoverageClaim、状态机、canonical `plan_id` 和 closed-strategy 防复活；旧单点 proposal 可归一为 compatibility plan，尚不改变线上模型工作流。
- 新增只读 `repair-graph-v1` 融合器：从既有 evidence ledger 合并 request source、function calls、inline copy、argument flow 和 runtime capacity，输出有界候选索引；回放器可附带该图，尚未接入线上工作流。
- 新增只读 `property-probe-report-v1` 分类器：对图候选输出 Taint、Capacity、Cut Dominance 和 Semantic Blast Radius，明确 marker-only、非支配、容量矛盾与 controller probe failure 的区别；回放器可附带分类报告，尚未生成新的 runtime probe。
- Repair Plan 接入 property gate：新 Repair IR 策略必须逐 action 提交四维 property report，容量、支配性或影响面未闭合时只能停留 evidence_required；旧 DIR-825 compatibility 路线保持豁免。
- 新增首个控制器生成的 `repair-template-intent-v1`：property gate 全绿的 input-boundary 计划可编译为现有 bounded_normalization structured edit，并输出单写 NUL 的静态 proof；synthetic MIPS direct-JAL 与 split-JALR 已验证归一化和短输入原调用保留。
- 新增 `capacity-aware-sink` 模板：在已证明容量范围内只读扫描请求参数，合法值恢复状态并继续原 target，无终止符超限值跳过原 target；synthetic MIPS direct-JAL 与 split-JALR 均通过溢出/合法值差分验证，且静态 proof 明确无内存写入。
- 新增 `bounded-copy-transform` 模板：仅当源/目的参数、授权写入上限和四维 property gate 全部闭合时，控制器生成有界复制 + NUL 终止 + 原调用保留；synthetic MIPS direct-JAL 与 split-JALR 均已验证。
- 新增 `multi-site-transaction` 模板编排：多个已证明单点模板可组成原子事务，任一 action 证据缺失或模板拒绝时整包不生成 edits，保持整体部署、整体验证和整体回滚。
- 新增受限 `allocation-expander` 模板：第一阶段只允许把已证明分配尺寸扩大为原值两倍并调用原 allocator，不做持久化格式或 ABI 变更。
- Proposal sanitizer 按 effect kind 拆分结构化合同，允许已证明的 capacity guard、bounded copy 与 allocation expansion edit 进入统一验证通道，同时保持站点与证据绑定。
- Phase 7A 上线 fatal-exit cut-dominance probe 到 capacity-aware-sink 的最小闭环：dominating site 自动补 exact-site request-owned argument 和 read-only capacity oracle，生成持久化 Repair Plan / property report / controller authorization，并强制 proposal 绑定当前 plan、expected bytes、argument、safe prefix、fallback 和证据集合；旧 DIR-825 compatibility proposal 保持 `plan_id` 可选兼容。
- Phase 2–6 的只读规划层接入线上工作流：localization / repair prompt 附带 bounded Source–Copy–Sink–Capacity 图和最多 32 个候选的四维 property report；repair rounds 持久化 strategy events / ledger，把 runtime contradiction、runtime miss 和 accepted candidate 分账，同一策略两次深挖后关闭且不能换地址复活。
- 新增离线 `repair-strategy-ledger-v1`：controller probe failure 与 runtime miss 分账，同一策略最多两次深挖，closed strategy 不能换地址复活，全部关闭且列出缺口后才可 `capability_insufficient`；尚未接入线上工作流。
- Phase 7E 收口：source plan 生成 fresh `controller_code_site`，controller plan 直接生成 structured proposal 并进入既有 build/deploy/verify/rollback 链路；multi-site 事务先 replay-only draft，成功后才最终授权，失败不残留 pending authorization。proposal 严格绑定 plan、site bytes、effect 参数、evidence、edit 顺序和 transaction id。
- Phase 7E input lookup return 源头：真实 crash route 内的 confirmed lookup 优先；`return_normalization` 保留原 lookup 返回寄存器；controller-only return capacity gate 先调用原 lookup 再执行只读观察；移除 structured gate 最终写入阶段的重复重发。
- Source-first escalation：至少两个 downstream site 被 runtime 证明 `hit_but_unfixed` 且存在真实 crash route confirmed lookup 时，控制器强制切换到 lookup-return source boundary；exact-site 导航与 `repair-shared-constraints-v1` 防止模型继续在邻近下游地址间震荡。
- Proposal prompt 同步接收共享约束和 source-first 边界语义：已否定假设不可无新 runtime 证据复活；input lookup 必须调用原函数并保留返回值，不能按 downstream copy 替换。
- 新增本地 `repair-analogy-index-v1`：按协议、outcome、source 检索已确认修复模式的 lesson/preferred layer/avoid，进入 planning 与 proposal prompt；类比始终 advisory，不提供地址或授权。
- fatal runtime probe 的 `path_relevant_non_dominating` 结果现在立即关闭该 downstream site 的 block-only 与 structured 策略；两个 decisive 反证即可触发 source-first escalation，无需等待候选轮反复失败。
- runtime capacity established decision 新增 pointer/mapping identity 与 shared storage observation；多请求多指针不会被误标为稳定单一存储，源边界写入安全性仍由 bound、可写映射和 runtime 差分共同约束。
- GLM-5.3 流式响应在部分数据后干净 EOF 且无 `finish_reason` 时，仅对幂等的 PoC 分析、定位/重定位和测试生成阶段保存证据并同参数恢复一次；`repair` 提案、超时、HTTP 错误和完整输出解析失败仍不重放。
- capacity oracle 修复：marker 记录绑定 normal / trigger 请求、长度和 SHA-256；零观测分类为 controller diagnostic failure；source capacity probe 失败不关闭源头候选，已反证 downstream 位点禁止重新注册。
- capacity replay 复用 confirmed normal control，并重放 generated tests 中已通过 baseline oracle 的去重 HNAP pass 请求；不凭空合成协议值，trigger 保持 confirmed 原请求。
- HNAP 候选 replay 精确区分 `trigger_delivered_no_fault`、`trigger_delivery_failed` 与 `trigger_fault_observation_uncertain`；只有请求到达 session 上游且完整观察窗口内无目标退出才参与 dominance，旧版宽泛 `fault_not_observed` 不再作为正向证据。
- source boundary 容量计划加入 baseline ELF 静态 HNAP action inventory：记录 action 数量、最长长度、SHA-256、尾斜杠变体与剩余风险；runtime normal 样本数和静态最长 action 边界一并写入 property report 与 `capacity_claim`，静态边界超过 runtime 安全上限时拒绝授权。
- capacity trigger 调用显式绑定原始 request。首次真实复测发现的漏传 `request` P0 已修复，并用调用合同测试覆盖，避免 HNAP 容量 replay 在运行期才抛出 `TypeError`。
- 模块间证据合同收口：`allow_fault_absent` 下 confirmed fault 同步进入执行汇总；capacity replay 不再硬编码 `stable_identity=true`；只读容量 oracle 把 trigger no-fault、delivery/observation failure 和 target identity change 全部归类为 controller diagnostic failure；静态 HNAP URI 清单改用 URI 边界扫描并保留未知更长客户端 action 风险。
- 完成首个 GO-RT AC750 真实闭环：CVE-2024-27683 的下游 wrapper 候选被 runtime 反证后，控制器在 `hnap_main:getenv("HTTP_SOAPACTION")` 返回边界生成容量受限的 `return_normalization`；真实 run `20261110-222246-ef8b1acd` 达到 `validated_candidate`，3/3 最终测试通过，独立 verify 为 `verified` 且无 cleanup warning。

- 支持安全可重放的 MIPS32BE `split_t9_jalr` 调用点：保留并重定向 `jalr` 前两个参数准备指令，扩展 wrapper、证据、提案和植入记录。
- 对 redirect 窗口内存在直接分支目标的 split/canonical 调用保持 evidence-only，防止跳过新调用序列设置。
- 恢复 stripped PIC 函数边界，并新增保守 `call_arguments` 查询，可表达 GP 指针偏移、delay-slot、callee 返回值和条件路径来源。
- Diagnostic marker wrapper 显式绑定 Linux MIPS o32 syscall 的 `$2/$4-$7` 寄存器，不再依赖编译器偶然分配。
- 为重复表单值增加紧凑 `count` 表示，避免长 payload 直接耗尽模型输出；提高 rehost readiness 与 mutation RPC 超时上限。
- 为 DIR-825 rehost 增加运行期 NVRAM 快照、崩溃后恢复和 `/sbin/rc init` 受控重启，避免状态型崩溃导致固件无法继续验证。
- 支持导入外部 Greenhouse crash context 作为非权威定位提示；模型仍必须重新查询并注册补丁点。
- 将已绑定 crash context 的受限摘要直接提供给 localization 模型，明确 PC/RA 只是查询起点而非补丁点。
- 为崩溃类漏洞补充“字段字符串 → 配置表 → CGI 分发表 → handler → function_calls”的只读定位策略，避免模型停留在第一级数据表。
- 二级 CGI 表定位策略要求比较字段表指针附近四个 word 内的全部 executable pointers，防止只选择最近的无关 handler。
- Split 扫描记录补齐 `got_value`，修复注册 split 位点时证据写入的 `KeyError`。
- 修复测试生成中步骤级 `statuses: null` 与顶层断言合并时的未捕获 `TypeError`，使该模型输出进入受控 `model_output_invalid` 反馈而不是误标基础设施失败。
- fatal-exit site 注册后增加 runtime marker hit 门禁；proposal 只能引用已确认命中的 site，并把 hit 事实作为诊断证据而非修复成功。
- fatal-exit 场景优先使用已绑定外部 PC/RA 恢复调用链；状态写入 sink 额外要求同函数存在输入读取调用。
- 二级 CGI 表的 fatal sink 注册门禁修复为“同侧 handler 覆盖完成且查询已返回 eligible sink 时可注册该 sink”；未覆盖侧和未命中 sink 仍保持拦截。
- `register_model_code_site` 兼容缺少 `containing_function` 能力的旧适配器。
- 完成 DIR-825 B1 2.09EU / CVE-2025-10666 真实闭环：`countdown_time` 长值 PoC 复现、`0x00410618` fresh 注册与 marker、wrapper 候选、首轮 4/4 测试、回滚复现和独立重部署 6/6 测试，并归档团队案例卡。
- 固件各模型阶段未单独配置 reasoning 时继承全局 `model.reasoning_effort`，保留阶段级显式覆盖能力。
- 模型单请求总超时默认提升到 1200 秒，适配 GLM-5.3 high 档位在固件定位阶段可能出现的长推理流。
- 固件流式响应仅在 SSE chunk JSON 损坏、已连接并收到未完成数据且下载线程已停止时保存证据并受控重试一次；连接超时、HTTP 错误和完整模型输出解析失败仍不重放。
- 独立 verify 清理 PRoot `host-rootfs` 前先修复私有 session 内的属主权限，不跟随外链，并避免同一原生目录重复删除。
- 主 run 的原生 `/tmp` session 在 finish 阶段按 `session-location.json` 记录的精确路径清理，同时保留位置记录并移除指向它的 run 内链接。
- 主流程 final verification 和独立 verify 输出 rollback、基线复现、candidate 重部署与验证等子阶段，长验收不再只有一条总阶段日志。
- 新增 GLM 重置卡查询/核销辅助脚本；Key 不落盘，使用前有二次确认，离线测试覆盖核销防误触和请求 payload。
- GO-RT 崩溃函数重定位门禁兼容 candidate `failure_triage.category` 与 `pc_static` 诊断字段，持续约束已观察到的崩溃函数路线，接入控制器 crash route seed，并在语义拒绝后保留最近一次 neutral candidate fault context；失败反馈可从多个 evidence ID 恢复与提交 site 匹配的旧补丁上下文，在换到新 patch site 时复位语义拒绝计数。in-place 契约支持参数加常数偏移的受限指针别名单写。
- Runtime reachability gate 拒绝 `probe_limit_reached` 的最终站点，只保留真实探测基础设施失败的 inconclusive 判定。
- Runtime probe 预算改为按真实执行过的站点计数；同地址 hit/miss 可复用，fatal-copy 新站点不被旧 guard probe 烧完。重定位时崩溃函数约束先于通用 fatal-sink 门禁执行，避免模型跳回 caller 里的其他 copy。
- 崩溃函数重定位优先使用 baseline 崩溃签名；兼容 `register_patch_site` 的 `site` 字段别名，并允许受控注册恢复阶段执行门禁要求的只读查询。
- 运行时确认补丁站点命中但 baseline 故障未消除时，立即退役该站点并进入受控重定位；候选崩溃签名变化仅保留一次同站点修正机会，第二次命中仍失效即退役。eligible/forced registration 列表过滤退役地址，模型反馈只保留中性 runtime 事实。
- 新增只读 `inline_copy_sequence` 查询：有界恢复函数内 load/store、循环回边、直接内部跳转和最多两层直接 helper，用于解释“崩溃函数内无安全 redirectable sink”的复制路径；内联 store 保持 evidence-only，direct JAL 在 `redirectable=true` 时可注册为补丁点。
- 崩溃路由新增 Patch Site Capability Index，把 `function_calls` 返回的命名 sink 与 direct JAL、`inline_copy_sequence` 恢复的 direct JAL 收敛到同一模型可见候选索引。每个候选显式携带 semantic/runtime 仲裁状态和注册资格；控制器偏好只影响排序和反馈，不再把其他架构可注册站点挤出注册合同，地址不匹配反馈改名为 `site_contract_mismatch`，与定位失败区分。
- 新增只读 `argument_flow` 窄路径诊断：对模型选择的调用点组合 `call_arguments`、request-source provenance 和 helper 内 loads/stores/backedges，显式输出 ownership、capacity 和 `safe_to_write=false` 初始结论。该查询只提供证据，不自动授权任何原地写入。
- 新增结构化补丁原语 `bounded_normalization`：仅在控制器确认 request-owned 参数并授权后，模型提交有界 intent 和证据，MIPS 后端生成 direct-JAL / 安全 split-JALR wrapper 的扫描、单次 NUL 终止写入、状态恢复和原 target 调用机器码，并输出结构 proof；该路径不再让模型手写可写内存的 C。split-JALR 会先重放被覆盖的参数 tail，再保存和恢复 caller state，避免把原始 callee 参数恢复成重放前的旧值。
- marker hit 后如果缺少 exact-site 参数证据，控制器会用模型已选择并部署的地址执行一次只读 `call_arguments` 补查并写入 ledger；证据查询失败只记为 controller evidence failure，不把站点误判为 runtime miss。补查后无 request-owned 参数时明确阻断 structured normalization 并退休全部模式，有 provenance 时进入同站点结构化修复。
- request-owned provenance 不再单独构成写授权。授权前控制器会部署一次只读 capacity probe：wrapper 通过 `/proc/self/mem` 读取指定参数最多 64 字节，追加 `/proc/self/maps`，并要求观察到正常请求的终止位置、超长触发前缀以及覆盖写入偏移的可写私有映射。`bounded_normalization.effect.evidence` 必须引用这条容量证据；诊断失败只归为 controller diagnostic failure，不污染站点 runtime 事实。
- 当静态 provenance 声称 request-owned、但运行时 normal/trigger 前缀都以 NUL 开头时，capacity probe 输出 `runtime_argument_mismatch`，反馈明确要求换参数或换位点，不再把它笼统描述为缺少超长前缀。
- runtime 退休状态按补丁模式拆分：block-only wrapper 失败只退休 block-only，保留 structured normalization 机会；structured normalization 也失败后才进入全模式 retirement。capability index 暴露 mode states，marker gate 使用同一模式仲裁，不再把 block-only 失败泛化成站点不可修。
- Patch-site capability index 与 final marker-handler gate 的候选仲裁共用显式 runtime/semantic/mode 状态；priority sink 只影响排序，不把其他可注册候选挤出合同，地址不匹配继续归为 `site_contract_mismatch`。
- Patch-site marker wrapper 升级为 raw-pointer pass-through 诊断：原样调用目标并记录 `$a0-$a3` 的 32 位寄存器值；不 dereference 参数、不修改请求内存、不据此授权写入。观测结果单独保存，容量始终标记为未建立。
- `bounded_normalization` 的证据引用统一为 `edit.evidence ∪ effect.evidence`：授权 site/runtime 证据可放在顶层 edit，request-argument provenance 放在 effect，避免模型重复罗列 ID 时被误拒。Patch-IR 授权后的同轮重试会保留授权，并明确 structured-only：必须继续使用结构化 effect，不得退回 C source。
- proposal 解析器对 structured effect 的 evidence 合法性改用全局 ledger 检查，并保留 union 语义：site/runtime ID 留在 `edit.evidence`，request-argument ID 留在 `effect.evidence` 不会再触发 "not cited by this edit"。不存在的 ID 仍然精确拒绝。
- implant 合同失败反馈保留当前 Patch-IR authorization 并强制 structured-only 重试；反馈携带脱敏的 controller diagnostics，不再把结构化候选构建错误隐藏成通用 implant_contract 后让模型退回 C source。
- trampoline 结构 proof 正确处理 store 的源寄存器：`sw $v0, off($sp)` 只读取 `$v0`，不再误判为写 `$v0`；safe split pass-through probe 因此可覆盖真实 GO-RT 参数 tail。
- split-JALR 的空参数准备 gap 是合法重放形态；redirect pass-through 不再因对空 replay 执行 proof 校验而误报空 trampoline。该修复恢复无 gap split 站点的真实 runtime 探测能力。
- request-owned 授权不再依赖模型在 `contract.bounds` 里的英文措辞：控制器直接检查上一轮 wrapper C 源码是否含数组/指针内存写，只有已经证明是只读 predicate 的失败候选才可获得一次 structured normalization 授权。safe split trampoline 的寄存器 proof 会从被重放的原始参数 tail 推导允许写入集，`$t6` 等原调用临时寄存器不会再被误判为非法写。
- request-owned 授权源码检查区分指针声明初始化和解引用写入；`const unsigned char *p = arg` 是局部绑定，不会阻断授权，`*p = value` 仍被视为内存写。每次 marker-hit 授权检查记录 authorized/skipped 原因，缺失参数证据、非只读 wrapper 和站点证据缺失不再静默消失。
- request-owned 参数 provenance 统一大小写归一化。真实 GO-RT 的 `getenv("HTTP_SOAPACTION") -> strrchr(...) + 1 -> $a3` 现在会被授权链识别，第一层 block-only wrapper 失败后可以进入同站点 structured normalization，而不是继续重定位。
- exact `call_arguments` 只有在对应站点已有 runtime 终局排除时才记录 `static_runtime_conflict`；controller probe failure、控制响应不完整或尚未取得 confirmed hit 时保持“证据未证明”，不再生成空的 conflict，也不强制 wrapper 提案。无候选的 pre-deployment 失败不会进入 runtime exit 收集路径，同一失效定位的语义重定位达到配置上限后受控终止。
- 已有 runtime 站点失败账本且模型可见候选全部被语义或 runtime 终局排除时，连续语义拒绝以 `patch_capability_insufficient` 终局：表示触发路径已确认但当前 leaf / wrapper / direct JAL pass-skip 原语无法同时保持正常语义并修复触发；否则仍保持 `localization_failed`，避免把仍有候选的情况误报成能力不足。
- 当已恢复崩溃函数的 `function_calls` 返回 `redirectable=true` 的 direct JAL 时，允许直接对该函数执行 `inline_copy_sequence`，不再等待周边 handler 全部覆盖，便于继续分析 direct helper 内部复制路径。
- direct JAL 站点接入端到端契约：coverage 会记录模型返回的 direct JAL call，checkpoint 历史会保留该关键证据；runtime marker 统一使用 call-through wrapper，观测执行后返回 0 并恢复原 immediate target；repair prompt 会显示 direct JAL 序列和 target，并明确 leaf/wrapper 的行为边界。
- GO-RT Admin RPC 改为按连接并发处理，`status` 不再被一个等待 `request_lock`/`target_lock` 的 `replace` 或 `restart` 连接串行阻塞；report 事件写入加锁，避免并发连接写坏 JSON。
- 模型测试契约把 `http`/`https`/`get-head`/`default` 归一为默认 GET/HEAD 驱动，避免模型在最后仅因协议字段写法耗尽 generate-tests 尝试次数。
- `fatal_exit` / `marker` 测试上的空 `response:{}` 会被视为占位符并丢弃；只有 pass 测试才要求 HTTP 响应断言。GO-RT 的 per-request CGI 目标替换不再等待进行中的 CGI 请求，原子替换后旧进程继续持有旧 inode，下一个请求读取新文件，rollback 不会因悬挂请求等待到超时。
- GO-RT `run_cgi()` 统一在返回前应用 HTTP transport framing，为 vendor 省略 `Content-Length` 的响应补齐长度；HTTP handler 写完响应后显式关闭连接，测试阶段不再等待一个永远不出现的 EOF。
- 模型生成测试中的 standalone PASS 请求改用 session transport 的响应窗口，而不是复用 fatal-exit 的短观察窗口；GO-RT 这类慢但健康的 CGI 控制请求能在 35 秒内完整返回，crash 证据窗口保持原配置不变。
- 测试生成尝试次数改为 `repair.firmware_test_max_attempts`，默认 6 次，便于模型按 baseline 观察逐步修正测试断言；仍可通过软件配置收窄。
- 语义拒绝触发 relocalize 时不再消耗 repair 部署轮次；只有真正编译并部署候选的轮次才计入 `firmware_max_rounds`，避免定位探索耗尽补丁验证预算。
- direct JAL 的候选优先级会保留同一 `function_calls` 返回页中的其他 direct JAL；当上游站点被 runtime miss/retire 排除后，不再回退到旧的 sibling argument gate，而是推进到下一个仍可用的 direct helper。
- 崩溃路由显式区分 fault PC 与 RA：RA 只用于恢复 caller/route，不再让 caller 函数伪装成“包含崩溃地址”的 direct JAL 优先函数；只有 fault PC 所在函数内的 direct JAL 才获得最高优先级。
- 修复 direct JAL wrapper 装配：trampoline 中恢复原 immediate target 的 JAL 不再被当作 implant 内部跳转重基，并会在 patch record 中记录外部目标；marker/repair wrapper 执行后能真正回到原 helper，保留正常控制请求语义。
- redirect-only 机器码下沉为架构层 Patch IR，并带 delay slot / 控制转移 / 寄存器写入证明；direct JAL pass-through 使用 `j target; nop`，GOT 调用保留原有 `t9` 恢复序列。
- direct JAL wrapper v2 保存并恢复 `$v0/$v1`，不再重复执行原 delay slot；架构层 gate 从模型 leaf 起点进入，pass 路径尾跳原 target，skip 路径恢复栈后返回 caller。QEMU 四态差分和 DIR-825 旧 wrapper 兼容测试通过。
- `code_hex_by_site` 注入的诊断机器码在最终植入地址复用架构层 trampoline validator，控制转移 delay slot 和 J/JAL 256MiB 区域错误会在构建期被拒绝；模型编译的 leaf 仍由对象验证器约束，不误伤其内部临时寄存器。
- 修复部分 Clang 版本把 `lw $t9,0($gp)` 立即数物化为 `lui $t9; ori $t9,$t9,0` 时 wrapper 原callee load 无法替换的问题；split/indirect 诊断 marker 可继续把该 ORI immediate 改成原 GOT offset。
- redirect-only 诊断注入现在整体替换该站点 implant，不再套用 wrapper original-callee load 改写；split/indirect 三层 probe 的第一层可独立构建。
- split 间接调用的 redirect-only Patch IR 会在恢复原 GOT callee 前重放被 redirect 窗口覆盖的参数准备 gap，避免只恢复目标地址而丢失 `$a0-$a3` 设置导致正常控制请求失败。
- runtime hit gate 的反馈携带 `claim_kind/affects_site_fact`，控制器 probe 故障会明确表述为“站点未证明而不是站点拒绝”，避免模型把 `probe_infrastructure_failed` 误读成 runtime miss。
- 修复 leaf 提案被误套 indirect wrapper source、J/JAL opcode 被符号扩展清除、wrapper skip 分支越过自身返回出口，以及 probe lineage 强依赖诊断 implant `hex` 的问题。
- patch-site probe 故障带 `claim_kind/affects_site_fact`，控制器探针失败不再污染站点 runtime 事实。
- Runtime probe 耗尽时立即进入受控 `localization_failed` 终局，不再生成互相矛盾的“只允许注册”提示；priority registration 同步排除语义拒绝、runtime 退休、not observed 和 probe-only 地址。
- exact `call_arguments` 证据与 runtime 终局冲突时改为任务级状态迁移：地址进入冲突账本并触发 fresh relocalization，不再继续生成 `controller_required_edits` 把模型拉回已排除站点；同一冲突第二次出现会受控终止。
- runtime marker 探测区分站点 miss、wrapper 合约失败和探测基础设施不完整：marker 命中但正常控制请求无完整响应时只排除该 wrapper 策略，不把站点误学成不可达。
- 崩溃函数内 fatal sink 的参数来源无法绑定已确认请求字段时，注册前强制执行 `inline_copy_sequence`，模型必须先比较内联复制、回边和 direct helper 证据。
- GO-RT 测试生成契约明确协议按单个测试选择：HNAP 只用于 `POST /HNAP1`，独立 GET/HEAD 控制请求走默认协议；方法与协议不匹配时返回明确的 `protocol_method_mismatch` 反馈。
- 重定位在 runtime fault PC 位于旧补丁函数外时强制先恢复崩溃函数，再执行函数内调用覆盖；探测预算耗尽的 `probe_limit_reached` 与真实未命中、语义拒绝分开处理，不再污染拒绝账本，重复提名 probe-only 地址也会在执行前被覆盖率门禁拦截。
- runtime 探测能力耗尽且没有已测试候选时，重定位阶段接受模型明确的证据不足结论，并把失败归类为探测能力耗尽而不是重复无效输出。
- request-owned in-place 一次修正授权与 runtime 站点退休规则解耦：授权修正可复用本站点一次，普通重定位仍禁止退役地址。
- 新增只读 `request_source_dataflow` 查询和控制器自动播种，区分确认请求字段的原始输入返回值与派生指针；HNAP probe 控制请求改用 session 响应窗口，marker 命中但控制响应不完整时归类为 wrapper 合约失败。
- 新增 Firmwell diagnostic-only runtime、受限 Docker wrapper、`firmwell-report-v1` 归一化和 execute adapter；`repair triage --backend auto` 固定按 FirmAE → Greenhouse → Firmwell 尝试，只有后端明确确认 rehost 成功才停止，三项失败后进入 `adaptation_required`。Greenhouse 仅导入 crash/suggestion 但未确认 rehost 成功时不会被选中；Firmwell privileged 容器执行后同时校验原始固件和控制器副本 SHA。
- 新增 Greenhouse 官方评估镜像受控 wrapper：固定镜像与参数、显式品牌、pipefail 保留官方退出码、导出结果目录并输出 `greenhouse-report-v1`；auto 级联现在三边都有真实工具入口。
- Greenhouse/Firmwell 受控容器先执行官方 `docker_init`。Firmwell 在官方输出包含 `export rehosting result success` 且结果目录存在时接受 rehost 成功；官方导出后清理异常导致非零退出时保留退出码并标记 `success_despite_nonzero_exit`。三后端已在 DIR-825 B 2.03 上完成真实冒烟。
- rehost 级联配置采用软件级 `config.yaml` 默认值加案例字段覆盖；未写的案例字段继承全局 `triage`，生成 case 只回写案例显式覆盖项。固定顺序仍为 FirmAE → Greenhouse → Firmwell，全部失败时按顺序报告每个后端的状态、run ID、输出目录和失败原因。
- 新增通用 rehost intake 和 `repair rehost` 自动准备链：FirmAE、Greenhouse、Firmwell 成功报告统一物化私有 rootfs、校验 MIPS32BE 目标、导入诊断、生成权威 case 并运行 doctor。Greenhouse/Firmwell 使用导出的 minimal `fs`，记录 rehost 注入文件并规范化 guest 绝对符号链接；模型修复仍需显式 `repair run`。
- 修复 CLI 分支内延迟导入遮蔽 `load_config` 导致 doctor/run 失败的问题；Greenhouse 新报告统一携带 `copy_unchanged`，intake 继续接受旧成功报告中已验证的 `copy_integrity`；rehost 注入清单上限调整为 4096。Greenhouse 与 Firmwell 的真实成功报告均已通过离线 intake 和 doctor 验证。

## 0.3.1 - 2026-10-25

- 新增 runtime sink differential probe 和 wrapper 修复模式，完成 CVE-2024-57595 表单多步命令注入路线的真实模型修复闭环与独立 verify。
- 加强 marker handler 覆盖门禁、`function_calls` 分页 `next_offset`、过滤查询优先级、同 site 修正和 relocalize 预算控制。
- 修复 baseline 冗余重启，支持 `target_start_failed` 受控重试一次；修复离线 verify 对多步 fixed-check 的协议兼容问题。
- 归档 CVE-2024-57595 团队案例（PoC、proposal、patch record、候选摘要、run 报告 JSON 与独立验证 JSON），调整 `.gitignore` 放行案例 JSON 证据。
- 新增文档索引、贡献指南和安全策略；重写 README 与操作手册，形成入口文档、用户手册、开发者参考和验证账本的分层结构。
- 同步全部中文文档至两条真实闭环路线状态；权威运行时与架构范围未扩展。

## 0.3.0 - 2026-10-23

- 建立当前固件管线的 0.3.0 文档和源码树基线。
- 重构产品说明，将项目定位收敛为 IoT 固件自动漏洞修复系统。
- 新增中文架构说明、操作手册、变更记录和 0.3.0 发布记录。
- 新增已验证固件/CVE 清单，登记 DIR-825 B 2.03 的 CVE-2025-6291 栈溢出和 CVE-2024-57595 命令注入两个真实闭环样本。
- 新增可迁移的固件案例卡：CVE-2025-6291 登记为 `validated`；CVE-2024-57595 完成六步表单 PoC、真实模型定位、wrapper 修复、候选验证和独立 verify，登记为 `validated`。
- 新增中文固件通用化路线图，明确最终目标、当前 DIR-825/MIPS32BE/栈溢出边界、路线 A/B/C 和 P1–P6 扩展计划。
- 将固件运行时重构为 session / runtime / profile 三层：通用进程、HTTP 隧道和 MIPS32BE ELF 装载逻辑移出 DIR-825；DIR-825 设备知识移入 `profiles/dlink/dir825b_2_03/`，并通过封闭 profile 注册表解析。
- 新增只读 `repair boot-plan`：扫描物化 rootfs 的常见 HTTP 服务、init 线索和 ELF 架构，输出 candidate-only 启动计划；未知设备仍不能进入权威修复。
- 新增受限 `http-ascii-auth-form-multi-step-port80` 协议：固定表单 Content-Type、有界字段/body、有限 Cookie 捕获/重放、声明式隐藏字段捕获和多步请求；doctor、复现、固定检查、生成测试和 verify 支持命令注入空文件 marker 差异验收。旧 GET/HEAD 协议和崩溃验收语义保持兼容。
- 部署到 Ubuntu 24.04 WSL 固定路径后完成一次全量回归，并完成真实 DIR-825 路线 A `validated_candidate` 与独立 `verified_with_cleanup_warnings` 验证。
- 在同一固件上完成 CVE-2024-57595 真实闭环：新增 runtime sink differential probe、wrapper proposal/trampoline 植入、relocalize 分页与预算控制、baseline 重启复用与受控重试、离线 verify 多步协议兼容修复；最终 run `20261023-015556-7ca0e8ea` 达到 `validated_candidate`，独立 verify 为 `verified_with_cleanup_warnings`。
- 发布包纳入精选文档；归档过期过程资料、历史 ZIP、旧任务书、实验和历史结果。
- 优化路线 A 向导：进度面板更紧凑，菜单标注推荐项和风险项，回车执行推荐操作，inspect 完成状态可持久化；真实模型外发确认不再显示 `Y/N`，只接受大写 `YES`。
- 权威 runtime 与架构未扩展；新表单/多步协议已在 CVE-2024-57595 上完成真实模型修复闭环和独立 verify。Greenhouse、额外架构、HTTPS/非 80 端口和真实硬件仍未验证。

## 0.2.x

| 版本 | 简要说明 |
|---|---|
| 0.2.0 | 引入 DIR-825 固件模式：固件配置与 doctor、隔离原生重托管、PoC 复现、MIPS32BE 定位与植入、候选验证和固件报告。 |
| 0.2.1 | 共用模型配置校验，收紧重放身份、独立测试接受条件、配置错误处理和源码/包一致性检查。 |
| 0.2.2 | 测试生成携带真实触发输入，保留定位与反汇编证据，修复多植入路由，并要求 HTTP 测试断言有实际语义。 |
| 0.2.3 | 规范 public/holdout 测试顺序，引入更强结果清单，校验完整基线身份，改进失败记录和反馈隐私。 |
| 0.2.4 | 增加阶段级时限和有界模型上下文，随后加强 doctor namespace 检查、模型前基线检查、80 端口/HTTP body 语义、rootfs 清单和包校验。 |
| 0.2.5 | 让定位查询/轮次预算可见，并把定位失败与真实复现失败分开。 |
| 0.2.6 | 保留结构化 `finish_reason=length`，增加有界一次性恢复，避免重复重放超限截断请求。 |
| 0.2.7 | 位点注册后增加语义提名，强制新的 conclusion-only 轮，并在重定位前分类候选失败。 |
| 0.2.8 | 增加决定性位点检查、紧凑注册 prompt，以及可选长度差分 PoC 证据；无法归因的探测也会保留为 inconclusive。 |
| 0.2.9 | 修复注册后状态机，让待完成结论优先于再次注册决策。 |
| 0.2.10 | 增加发现位点检查点，让模型找到的调用点进入聚焦复查，而不是继续泛搜。 |
| 0.2.11 | 增加十进制/十六进制地址别名和连接/首字节/接收字节观测，用于区分模型传输失败与生成失败。 |
| 0.2.12 | 正式长耗时案例启用流式请求并提高请求超时，增加固件专用 reasoning 配置，同时保留固件生成 POST 不重放规则。 |
| 0.2.13 | 修正智谱 GLM 固件定位 reasoning 为 `low`，拒绝 `medium` 等不支持值。 |
| 0.2.14 | 把宽泛发现降级为聚焦检查，要求反汇编支撑决策，把 PoC 源码视为不可信证据，并保留分页缺口。 |
| 0.2.15 | 证据账本隔离提名决策，分页合并已见区间，重定位要求新鲜证据，并增加离线证据审计。 |
| 0.2.16 | 增加受控 root FirmAE analysis wrapper、`repair intake` 和有界 rootfs 物化。 |
| 0.2.17 | 增加交互式路线 A 向导、阶段进度状态、显式模型确认、失败诊断和单模板 FirmAE execute 装载。 |
| 0.2.18 | 修复私有 namespace 中崩溃后端口占用者清理，保留结构化失败/会话诊断。 |

## 0.2.0 之前

0.0.x 与 0.1.x 建立了控制器早期执行、测试、模型契约、报告和打包机制。该阶段已结束，当前产品路线只面向 IoT 固件修复。
## 0.3.2（进行中）

- 移除团队脚本中的固定个人用户名和目录：FirmAE root wrapper 由 sudo
  调用身份与 passwd 记录推导授权 firmware-lab；三个后端安装脚本默认使用
  调用用户工具目录。rehost 后端配置默认来自软件级全局配置，案例可按字段
  覆盖，未写字段继承全局默认。
- capacity oracle 增加 request-scoped provenance：normal / trigger 观测分别
  绑定请求、长度和 SHA-256。
- capacity marker 记录路径、存在性、大小、哈希并保留 raw 字节；零观测被
  分类为控制器观测失败，不再误判为 normal 缺少 NUL。
- source boundary probe 基础设施失败不再关闭源头候选，已反证 downstream
  位点禁止重新注册。
- capacity replay 复用 confirmed normal control，并重放 generated tests 中
  已通过 baseline oracle 的去重 HNAP pass 请求；不合成协议值。
- return capacity observer 增加三阶段 marker 审计；零观测区分 gate 未到达和 observer 中断；controller capacity 失败终局映射为 infrastructure failure，不再关闭源头候选。
- direct capacity observer 的路径数组显式包含 NUL；`PSC` 记录先取得本条
  record 的追加起点，写完前缀后回写 read result，多请求 marker 不再丢失
  长度字段；零长度观测不能被误判为请求前缀匹配。
- HNAP 候选/诊断 replay 允许记录 confirmed trigger `fault_not_observed`；
  baseline 复现仍严格要求崩溃。源头截断让 trigger 不再崩时可继续分类为
  dominating，而不是在异常处理中丢失状态。
