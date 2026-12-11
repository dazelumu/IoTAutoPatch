# IoT AutoRepair 技术设计文档

## 1 设计目标与能力边界

Project Vuln Repair 用于对无源码 IoT 固件执行自动化漏洞修复。操作者提供固件镜像（或已物化的 rootfs）、可稳定复现漏洞的声明式 PoC 及功能检查定义，控制器完成解包、隔离重托管、PoC 重现、只读调查、交叉编译与二进制植入、多维正确性验证及事务回滚。

核心设计原则是**职责分离**：大模型仅在受限只读会话中解释二进制证据并提交结构化修复计划或提案；所有 ELF 解析、机器码重定向、进程身份锁定、请求编码、部署验证与结果裁定均由确定性控制器代码完成。

**已验证能力范围（0.3.4）：**
- **架构与 ABI**：MIPS32 BE / LE（o32 ABI），涵盖常驻主程序、动态共享对象（`ET_DYN` DSO）与 per-request CGI/FastCGI 子进程。
- **协议驱动**：80 端口 GET/HEAD（含长 URI `PATH`）、多步表单认证与 Cookie/字段捕获（`http-ascii-auth-form-multi-step-port80`）、HNAP `SOAPAction` + XML body、`http-ascii-hnap-session-port80`，以及多端口 SOAP POST（`http-ascii-soap-multi-port`）。
- **漏洞形态**：栈溢出导致的非自愿致命崩溃（含跨函数调用者栈槽容量回溯与 NVRAM 状态污染）、OS 命令注入（`system` / `popen`，以预声明 guest 空文件 marker 差分判定）。
- **实测覆盖**：已在 11 个受控 D-Link 固件/CVE 组合上完成闭环修复与独立 `repair verify`。

**当前明确不支持：**
- ARM32 / AArch64 / x86 等非 MIPS32 架构；
- HTTPS、multipart 上传、任意原始 HTTP 报文与非 HTTP TCP/UDP 服务；
- 堆溢出、UAF、格式化字符串与整数溢出漏洞闭环；
- 物理硬件设备真机端验证。

## 2 接入、隔离重托管与故障归因

### 2.0 端到端闭环

```text
固件包 + PoC + 功能检查
  │
  ├─ triage 级联（shrs -> firmae -> greenhouse -> firmwell，仅作提取与诊断输入）
  ├─ intake 有界物化私有 rootfs，校验符号链接与权限边界
  ├─ boot-plan / boot-trial 解析设备 profile
  ▼
repair doctor ──能力不完整──▶ 显式拒绝并报告缺失项
  │ ready
  ▼
repair run
  ├─ prepare        建立隔离会话，锁定目标 PID / 启动身份 / ELF SHA256
  ├─ poc-analysis   将 PoC 解析并校验为受限声明式请求计划
  ├─ reproduce      运行固定检查并触发 PoC，验证基线可归因故障
  ├─ localize       模型经只读 ELF 查询收敛路径，提交 fresh register_patch_site
  ├─ generate-tests 生成 public + holdout 声明式测试并经基线 Oracle 验证
  ├─ repair-rounds  提案 -> 编译植入 -> 部署 -> 多维验证（失败即回滚并归因反馈）
  └─ finalize       强制回滚基线确认原故障复现 -> 重部署候选 -> 输出审计报告
```

### 2.1 级联提取与重托管隔离

`repair triage` / `repair rehost` 按 `shrs` → `firmae` → `greenhouse` → `firmwell` 顺序依次尝试。`shrs` 在本地进程内解包 AES-128-CBC 加密的固件镜像（经过三层 SHA512 校验）；其余外部后端通过固定 wrapper 与副本隔离运行，导出结果统一由 `firmware/intake.py` 执行静态物化（禁止执行镜像脚本，拒绝越界软链与特殊设备节点）。

权威运行阶段由 `SessionSupervisor` 构建独立 Linux user/net/pid/mount namespace，经 PRoot + QEMU user 拉起目标服务，通过会话私有 Unix socket admin RPC 控制进程生命周期，业务流量全部经由会话私有 HTTP Unix socket 隧道投递。支持默认探测并启用未对齐访存模拟版 `qemu-user`（通过汇编探针确认返回 `emulated` 后记录于会话报告）。

### 2.2 目标生命周期与 CGI/FastCGI 退出捕获

控制器显式区分三类进程生命周期模型：
1. **常驻 daemon（`resident-daemon`）**：每次 `replace` 或 `restart` 均重起目标进程。
2. **每请求 CGI（`per-request-cgi`）**：常驻 httpd 每次处理请求时 `execve` 磁盘二进制，因此 phase 边界无需重启常驻 daemon。针对厂商 httpd 在 `execve` CGI 前清空环境变量导致无法读取配置的问题，QEMU wrapper 在编译期嵌入日志目录，每次执行从 `/tmp/log/qemu-wrapper.{target,options}` 读取目标过滤表及调试参数（并按 CGI 符号链接别名归一身份），将退出原因和崩溃日志写入 `/runtime-log/cgi-exits.jsonl` 与 `/tmp/log/cgi-<pid>.qemu.log`。
3. **常驻 FastCGI worker（`cgi_fastcgi_resident`）**：检测到 lighttpd 配置中包含 `fastcgi.server` + `bin-path` 时，即使主控模型按 CGI 归因，控制器仍会在每次替换二进制与回滚阶段停止并拉起服务，强制重新派生加载新字节的 worker。

故障归因严格要求：退出记录绑定当前活跃会话的目标身份/别名与 ELF SHA256、`intentional == false`、终止信号属于致命信号集合（`SIGSEGV`、`SIGBUS`、`SIGILL`、`SIGABRT`、`SIGFPE`）。对命令注入，以预声明 guest 绝对路径空文件 marker 在正常请求与触发请求间的存在性差分作为唯一依据。

## 3 受控只读调查、静态数据流与定位门控

### 3.1 只读 ELF 查询原语

`EvidenceSession` 仅向模型开放中性只读查询：`elf_info`、`symbols`、`ascii_search`、`disassemble`（单窗 ≤128 指令）、`containing_function`、`function_calls`、`callers`、`call_arguments`、`indirect_calls`、`data_references`、`request_source_dataflow`、`argument_flow` 与 `register_patch_site`。每次调用均受查询预算与输出字节截断限制，重点高危拷贝调用（`FATAL_COPY_CALLEE_NAMES`）在结果裁剪中享有优先保留权。控制器绝不向模型泄露候选漏洞地址清单或标准答案。

### 3.2 MIPS32 调用形识别与静态数据流精度

针对真实固件中常见的 GCC PIC 调用约定，`arch/mips32.py` 与 `arch/mips32_dataflow.py` 同时识别规范的 `lw $t9, off($gp); nop; jalr $t9` 与 GCC split `lw $rX, off($gp); ...; move $t9, $rX; jalr $t9` 两种间接调用形状。

在参数与容量分析层面：
- `call_arguments` 遇 `jal`/`jalr` 沿途对 `$a0-$a3`/`$t*` 标记 caller-saved 寄存器失效（`clobbered_by_call`），防止历史寄存器残留污染当前输入溯源；当调用方使用同一常量地址或同一 `$sp+offset` 缓冲区重载作为上一条 `sprintf` 等生产者的输出（`call_output_buffer`）时，自动穿透关联至下游 `system`/`popen`；
- 目的缓冲区容量支持栈帧偏移、同缓冲 `memset(..., N)` 立即数，以及唯一直接调用者场景下的跨函数回溯（`via_caller`）；
- `request_source_dataflow` 严格校验直接 `address` 绑定，避免将陈旧调用链历史误当成输入查找表。

### 3.3 动态探针排序与源边界升级

对于多候选取向且存在命令注入可疑调用点的场景，控制器优先按模型在 `function_calls` 中真实观测到的次序调度 Runtime sink 差分探针，从第 1 步认证步骤完整重放计划并将通信/认证失败独立记为 `inconclusive`。当至少两个下游拷贝策略被运行时判为 `hit_but_unfixed` 且崩溃路线存在已确认输入 lookup（且未留存崩溃函数内部高优先级 `unprobed_crash_function_sink`）时，控制器通过 `required_queries` 显式引导模型向输入源头边界收敛。

## 4 二进制补丁编译、植入与事务回滚

### 4.1 Freestanding 交叉编译契约

所有补丁均由控制器调用 `clang`（`--target=mips-linux-gnu` / `mipsel-linux-gnu`）编译，固定参数 `-O0 -fomit-frame-pointer -fno-pic -fno-builtin -ffreestanding`。禁止开启优化，防止编译器生成依赖固定绝対基址的 `j` 指令破坏重定位搬移。产出 `.o` 需通过端序、ELF32 MIPS `ET_REL`、零未定义符号与 `.text` 独段校验。

### 4.2 四类植入形态与 PIC 延迟槽修复

控制器支持四类补丁载体：`leaf` 原位指令覆写、`wrapper` 跳板重定向、`in-place` 代码洞归一化与 `source_predicate_wrapper` 源头边界拦截。重定向覆盖原有 16 字节规范调用点，或在 `split_t9_jalr`（12 字节 PIC 序列）上重定向 `jalr` 并设置 `return_skip`。对于带延迟槽的 PIC `split_t9_jalr` 位点，`_wrapper_source()` 会在进入 `repair_entry` 之前及跳过 `jalr+4` 返回前保留并正确重放被跳过的延迟槽指令（如参数准备 `move $a0, $s1`），避免未命中截断边界的合法请求出现寄存器未初始化导致的逻辑偏离。

空间分配优先复用同对齐代码洞，空间不足时扩展/追加 `PT_LOAD` 段并强制对齐至 64 KiB 页边界（隔离 `.data` 不可执行页权限污染）；对于 `ET_DYN` 动态库（如 `mod_graph_auth.so`），使用基于 PC 相对 `BAL` 与首可执行 `PT_LOAD` 尾空间的 `dynamic_first_load_tail` 位置无关跳板。

### 4.3 部署四层校验与事务回滚

`verify_replacement()` 依次核对源文件、admin RPC 回报、活动进程内存映射/可执行目标以及 session rootfs 磁盘文件四层 SHA256。任意一层不一致立即中止；回滚阶段写回基线字节（FastCGI 目标同步触发 daemon 重建）并验证 SHA256 恢复，确保基线缺陷可稳定再次触发。

## 5 多维补丁正确性验证设计

为解决“PoC 与生成测试高度同源，无法识别过窄补丁或正常业务回归”的问题，0.3.4 在 `equivalence_cases.py`、`equivalence.py` 与 `verify.py` 中实现了六层正确性验证体系（由 `firmware.equivalence_validation.enabled` 控制，默认开启）。

### 5.1 触发提取、加权选型与证据回填

`extract_trigger_info()` 从触发请求中按统一策略提取传输载体与受测字段：
- 支持 `xml_tag_name`（按超长标签名优先于普通短 XML 叶节点）、`xml`、`soap_action`、`form_dict`、`form_str`、`query` 以及纯 URI `path_segment`（`PATH`）；
- 当请求存在 `command_injection_marker` 时，采用 `_shell_injection_score()` 按 marker 命中与 shell 元字符密度选出真正触发注入的参数（避免误选中同步提交的 `html_response_page`、`account` 等辅助字段）；
- `enrich_equivalence_evidence()` 在静态账本缺失容量上限时，优先从 `effect.max_offset` 回填为 `established`，否则依据 PoC 与正常控制请求的长度差分推导 `established_empirical`；对于 `extract_trigger_info(..., trigger_field=None)` 返回为空的长 URI 路径漏洞自动启用 `trigger_field="PATH"`。

### 5.2 等价用例维度与反过杀设计

`generate_equivalence_cases()` 基于协议线级边界（`protocol_allows_payload`）自动生成：
- **攻击等价类**：边界长度序列（`c-1`、`c`、`c+1`、`2c`、`10c`，在协议/缓冲区容量允许范围内）；内容变换（全 `A`、`nul_byte`、`format_str`、`xml_special`、`utf8_multi`）；编码变换（`url_encoded`、`double_url_encoded`、`field_upper`、`field_mixed`，针对 `PATH` 额外生成 `path_url_encoded`、`path_traversal`、`repeated_slash`）；扩展命令注入绕过变体（含 `cmd_bare_subshell`、`cmd_quote_balance`、`cmd_tab`、`cmd_brace_ifs`）；同路径兄弟字段迁移（`sibling_migration`）。不支持特定字符集的协议自动将对应条目归入 `inapplicable_classes` 而非强行发包。
- **正常对照类**：合法截断请求（`normal:truncated`）、上限边缘请求（`normal:max_valid`）、空值/缺省值（对会导致基线自身崩溃的 `xml_tag_name`/`path_segment` 缺省场景自动标为 `inapplicable`）、良性符号样本（`normal:benign_symbols`）与 PoC 原生控制请求值（`normal:control_value`）。

### 5.3 共现参数探测、差分去噪与 Oracle 评级

- **共现未补全字段探测**：`_probe_co_occurring_fields()` 提取同一请求中未参与当前补丁的其余共现参数并施加边界负载。若在候选上触发崩溃/异常，自动回放基线区分固有缺陷（`unrelated_sibling_findings`）与真实补丁引入回归（`validation_failed_regression`）。
- **正常差分去噪**：在基线侧与候选侧重复执行正常用例。状态码采用单步及多步 `step_statuses` 集合比对；响应长度采用基线中位数 ±`length_tolerance`（默认 `±10%`）；`Set-Cookie` 丢弃随机会话取值只比对 cookie 名称与属性；候选若触发正常用例崩溃，通过 `_baseline_phase` 上下文（换字节并强制重启进程）回放基线去噪。
- **预言质量与覆盖分层**：报告显式给出 `normal_oracle_quality`（`strong`、`weak_empty_body`、`unanswerable`、`none`）与 `coverage_tier`（`full`、`partial`、`skipped`），如实反映“全维度覆盖通过”与“已执行攻击及变异测试、仅缺静态跨字段迁移线索”之间的区别。

### 5.4 有界变异、两遍最小化与不变量/连续稳定性

- **有界变异**：以原始 PoC 及攻击类下最长存活请求为种子，按 2 的幂次缩放、插入控制符与迁移测试；受总预算时间、最大请求数和批大小约束，批次重启并核验 SHA256。一旦捕获新崩溃，立即执行两遍最小化（前缀二分 + ddmin 分块删除）并在重启后的基线上分流为 `validation_failed_equivalence`（补丁过窄）或 `validation_failed_regression`（补丁引入问题）。
- **结构不变量（`verify_patch_invariants`）与连续稳定性（`run_stability_check`）**：验证候选与基线二进制字节确实发生变化、ELF 头结构完整且 `patch_record` 植入地址/尺寸与 SHA256 自洽；并在不重启服务的前提下连续运行 3 轮固定健康检查，确保服务无延迟崩溃、内存状态污染或目标文件被损坏。
