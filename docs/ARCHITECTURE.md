# Project Vuln Repair 技术架构（0.4.0）

Project Vuln Repair 是确定性的无源码 IoT 固件漏洞修复控制器。控制器掌控固件提取物化、隔离重托管、PoC 复现、只读 ELF 调查、补丁交叉编译与植入、多维验证以及回滚复验；大模型仅在受限的只读查询会话中分析证据并提交结构化修复提案，不直接操作文件系统、发送原始网络字节或裁定修复是否成立。

## 1. 端到端控制流

```text
原始固件 / rootfs
  └─▶ triage & intake（shrs → firmae → greenhouse → firmwell；有界安全物化）
        └─▶ boot-plan / boot-trial（受控启动与 readiness 验证 → auto-profile.json）
              └─▶ doctor（校验模型、namespace、runtime、架构、协议与目标 ELF）
                    └─▶ reproduce（隔离运行固定 checks 与 PoC，绑定基线故障签名）
                          └─▶ localize（只读 ELF 查询 + 动态覆盖/探针 → register_patch_site）
                                └─▶ generate-tests（public + holdout，基线 oracle 反向验证）
                                      └─▶ repair rounds（交叉编译 → 植入 → 多维验证 / 失败分诊 → relocalize）
                                            └─▶ finalize & verify（回滚基线复现 → 重部署候选 → 全量复验）
```

## 2. 身份绑定与安全不变量

控制器将每次执行的核心步骤绑定到可校验工件：
- **静态身份**：原始固件 SHA256、物化目标二进制/DSO 的 SHA256、PoC 计划及固定功能检查摘要；
- **进程与故障身份**：PID、启动时间戳、`cmdline`、可执行映射路径及 SHA256。崩溃类漏洞仅采信目标进程或包装器记录的非自愿致命信号（`SIGSEGV`、`SIGABRT`、`SIGBUS`、`SIGILL`、`SIGFPE`）；命令注入仅采信预声明 guest 绝对路径 `marker` 的差分存在；HTTP 非崩溃语义违规仅由 `semantic_oracle` 基于严格基线差分裁定；
- **变更与脱敏边界**：baseline → candidate → rollback 全程保留二进制 SHA256 账本与审计日志；`intake` 禁止提取设备节点、socket、`setuid/setgid` 或越界符号链接，并将绝对路径符号链接按 `link.parent` 归一化为相对链接；
- **外发边界**：发往模型的提示词和查询结果经受控脱敏，排除本机路径、密钥与 Cookie。

## 3. 分层与能力注册表

系统采用严格单向分层，所有外部能力均收敛在封闭注册表内，未注册组合在 `doctor` 阶段显式拒绝：

| 层级 | 模块路径 | 支持能力 |
|---|---|---|
| 架构后端 | `repair_tool/arch/`（`ArchitectureBackend` v2 + `platforms.py`） | `mips32be`、`mips32le`（o32，规范 `lw $t9; jalr` 与 PIC `split_t9_jalr`、`direct_jal`、5–6 栈参转发）；`arm32le`（EABI5，`armv5te-linux-gnueabi -marm -mfloat-abi=soft`，PLT `R_ARM_JUMP_SLOT`、PIC 字面量池、`direct_bl`、AAPCS 6 参 trampoline）；`text_file` 仅限受控正则文本策略替换 |
| 权威运行时 | `repair_tool/firmware/runtimes/` + `runtime.py` | `native-proot-mips32be`、`native-proot-mips32le`、`native-proot-arm32le`（独立 user/net/pid/mount namespace + PRoot + QEMU user + UDP/TCP 隔离转发）；另有 `firmae`/`greenhouse`/`firmwell` 仅作只读提取来源 |
| 会话隔离 | `repair_tool/firmware/session/` | Linux namespace 生命周期、Unix socket 私有 HTTP 隧道、命名空间隔离 `SOCK_DGRAM` UDP 通道与进程清理 |
| 协议驱动 | `repair_tool/firmware/protocol.py`、`http_multi_step.py`、`udp_protocol.py` | `http-ascii-get-head-port80`、`http-ascii-auth-form-multi-step-port80`、`http-ascii-hnap-soapaction-port80`、`http-ascii-hnap-session-port80`、`http-ascii-soap-multi-port`、`udp-ascii-ssdp-msearch-port1900` |
| 设备适配 | `repair_tool/firmware/profiles/` | 内置兼容 profile、通用守护进程监督器 `GenericDaemonSupervisor`（常驻 daemon / `per-request-cgi` / lighttpd FastCGI / TeamF1 `pfrm2.0`）、`csman` / RGDB 环境辅助、文本策略适配器 `text-policy` |

### 自动设备接入（`BootPlan` 与 `auto-device-profile-v1`）

当采用 `adapter: auto` 时，系统通过 `boot_plan.py` 与 `boot_plan_extensions.py` 对 rootfs 做静态只读扫描，识别常见 Web 服务、Vendor init 参数（`runcgi` 前缀、`fastcgi.server`、lighttpd 模块目录、`pfrm_lighttpd_launch_evidence`）、CGI 符号链接别名及依赖库路径，生成纯数据草案 `auto-device-profile-v1`；再经 `boot-trial` 在隔离 namespace 内实际拉起并探通 HTTP readiness 与目标进程身份后，才标记为 `verified` 并写入 `auto-profile.json`。

## 4. 只读调查、数据流与修复规划

1. **受控 ELF 调查（`query.py`、`evidence.py`、`mips32_dataflow.py`、`arm32_dataflow.py`）**：
   - 模型通过 `elf_info`、`symbols`、`disassemble`、`containing_function`、`function_calls`、`call_arguments`、`argument_flow`、`request_source_dataflow`、`inline_copy_sequence` 与 `register_patch_site` 获取结构化证据，每次访问记录到只读 `EvidenceLedger`。
   - `mips32_dataflow.py` 与 `arm32_dataflow.py` 负责调用窗口参数溯源、Caller 栈槽容量（`via_caller`）及 `memset`/`bzero` 直接 `sp` 相对缓冲区尺寸恢复；对缺失精确字节数的场景支持从 `effect.max_offset` 或经验基线推算安全下界。
   - **定位门禁（`coverage.py`、`coverage_gates.py`、`site_probes.py`）**：仅当位点属于当前函数/有效调用链且通过动态命中（`marker` 命中或 `simple_http_fatal`）或控制器证据资格检查时，才允许进入提案阶段。
2. **规划与协同修复（`repair_graph.py`、`repair_plan.py`、`source_boundary.py`、`repair_stage.py`）**：
   - 控制器从证据账本融合生成有界 **Source–Copy–Sink–Capacity** 证据图，并将每类策略（`wrapper_block`、`capacity_guard`、`bounded_copy`、`return_normalization`、`multi_site_transaction` 等）与性质探针（Taint、Capacity、Cut Dominance、Semantic Blast Radius）关联。
   - 当下游仅拦截单一调用点引发同请求内兄弟路径等价崩溃（`validation_failed_equivalence`）或发现前序有效截断位点时，`source_boundary.py` 与 `repair_stage.py` 保留等价绕过反馈并放行多点协同提案（`_release_runtime_solo_rejections` 与 `retired_resubmission` 协同机制），在重定位轮实现多点协同修补。

## 5. 编译植入与多维验证

### 5.1 编译植入与 Trampoline（`arch/*_implant.py`、`implant.py`）

- 提案源码经 `clang -O0 -ffreestanding -fno-stack-protector` 编译后，经静态指令/重定位校验器检查（禁止非法分支越区、非预期内存写入与不安全延迟槽重放）；
- 按目标 ELF 类型选择空闲段内空洞、页隔离追加 `PT_LOAD`（对齐 64 KiB 防止与 `.data` 同页失执）或 `ET_DYN` DSO 首段 RX 尾部植入；
- 架构层生成 Trampoline 保存现场并调用 `repair_entry`：放行路径恢复完整寄存器与栈/延迟槽并回到原 target，跳过路径写入受控安全返回值（如返回 `0`/`NULL`）并直接返回调用者。对 `text_file` 目标，`text_patcher.py` 使用白名单正则替换并保持完整字节备份与回滚校验。

### 5.2 多维正确性验证（`verify.py`、`equivalence_cases.py`、`equivalence.py`）

候选部署后按固定顺序穿过以下验证门禁：
1. **固定功能检查与 PoC 重放**：验证正常控制请求语义 intact 且确认漏洞触发已消除（不中断服务或不再产生 `marker`/违规响应）；
2. **Public 与 Holdout 模型测试**：生成测试经未补丁基线 Oracle 校准后在候选上全量复测；
3. **补丁结构不变量（`verify_patch_invariants`）**：校验 ELF header、Program Header、植入字节与预期替换偏移精确一致；
4. **多维等价性与防过杀校验**：
   - 自动抽取攻击字段（兼容 URL 查询、多步表单、表单内嵌 JSON `json_key`、XML 值与标签名、`SOAPAction`、纯 URI `PATH`、`ssdp_st` 等）；
   - 运行两遍负载最小化（前缀二分 + ddmin）、编码/shell 元字符绕过变体、同请求共现参数旁路探测（`_probe_co_occurring_fields`）及重命名字段基线空解引用判别（`_check_renamed_field_baseline_crash`）；
   - 执行正常业务等价对照（`empty`、`omitted`、`benign_symbols`、`control_value` 等）并按基线行为标注 `normal_oracle_quality`，随后运行有界输入变异；
   - 按可用证据分级输出 `full` / `partial` / `skipped`，防止因缺项掩盖真实验证覆盖情况；
5. **连续稳定性检查（`run_stability_check`）**：无重启连续 3 轮压测并统计延迟；
6. **回滚与独立复验**：`finalize` 强制回滚基线确认故障可恢复复现后再重部署候选，`repair verify` 可独立离线复现上述全套流程。
