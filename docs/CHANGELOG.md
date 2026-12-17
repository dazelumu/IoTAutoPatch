# 变更记录

本文件保留压缩后的版本历史。详细历史证据和旧发布记录保存在被忽略的本机归档中，不进入团队源码树。

## 0.5.0 - 2026-12-16

- **Category A 通用能力升级（保持版本 `0.5.0`）**：
  - **架构与容器扩展**：新增 `repair_tool/arch/mips64n32.py`（注册 `mips64n32be` 后端与 `native-proot-mips64n32be` 运行时，`MIPS64_N32_ABI`、`.rela.text` 重定位与 `sd`/`ld` 96B trampoline），在 `arch/platforms.py` 启用 ARM32 软浮点 OABI（`e_flags & 0x0F000000 == 0`），并在 `firmware/triage_adapters/container_fs.py` 与 `squashfs.py` 支持 CramFS LE（`7z` + 安全相对符号链接恢复）、`1QS8` tar.gz 容器解压与 `sasquatch -p 1` 失败写跳过时自动按 `-c <compressor>` 重试。
  - **状态初始化与语义验证修复**：在 `profiles/env_synthesis.py` 新增 `seed_xmldb_default_config` 并接入 `daemon_runtime.py` 自动加载 `defaultvalue.gz`；在 `semantic_oracle.py`/`plan.py` 新增 `violation_headers_regex`；扩展 `equivalence.py` 语义 PoC 基线崩溃分诊与 `evidence.py` `getVar`/`websgetvar` 输入函数识别；修复 `text_patcher.py` 校验 `cand_replay` 失败门禁与 `run_equivalence_validation(control, plan=..., logs=...)` 参数传递；修复 `verify.py` (`run_fixed_checks`) 与 `tests.py` (`_step_identity` / `_canonical_confirmed_trigger` / `run_one_test` / `_probe_alive`) 对 `udp-snmp-v2c-get-port161` 与 `rtsp-ascii-port554` 响应解析及存活探针；仅在 RTSP 二进制包含 `-c` 参数时追加 `-c`。
  - **实测闭环与边界确认（WSL 24.04，累计 28 例 `validated`）**：
    - **`05_DIR-865L / CVE-2018-6529`**（`htdocs/webinc/js/bsc_sms_inbox.php`、`firmware_text`）：Run `20261217-180639-ec9be31a`（69.659s、1 次调用）与独立 `repair verify --run` 均为 `verified`，脱敏归档至 `cases/dlink/dir-865l-a1-1.00b24/cve-2018-6529/`。
    - **`04_GO-RT-AC750 / CVE-2024-27684`**（`htdocs/cgibin`、`/seama.cgi` `REPORT` XSS）：Run `20261217-181444-8c32b5ec`（768.34s、61 次调用、第 6 轮 `0x0040708c` wrapper）与独立 `repair verify --run`（`20261217-182718-64a4c245`）均通过，脱敏归档至 `cases/dlink/go-rt-ac750-a1-1.01b03/cve-2024-27684/`。
    - **`09_DIR-655 / CVE-2019-13562`**（`www/cgi/ssi` / `sbin/lighttpd`）：Run `20261217-183358-7d5325ff`（603.378s、7 次调用、第 1 轮 `0x00406954` `fputs` wrapper）与独立 `repair verify --run`（`20261217-184353-95fefe30`）均通过，脱敏归档至 `cases/dlink/dir-655-c1-3.02b03/cve-2019-13562/`。
    - **`30_DAP-3520 / CVE-2016-1559`**（`usr/sbin/snmpd`）：`boot-trial`=`booted`、`repair doctor`=`ready`、`reproduce`=`confirmed` 与 `baseline-fixed-checks` 通过；Run `20261217-180749-6394068f`（190.871s、23 次调用）于 `var_usersTable` 内拒绝全部候选点后因定位预算耗尽以 `localization_failed` 收口，记录为 `poc-validated` 边界。
    - **`14_DSR-500N` / `17_DCS-2121` / `19_DCS-6517` / `18_DCS-930L`**：完成静态分析、容器提取与在线实测，明确记录增量镜像缺根库、`/dev/norchar1` 内核 `ioctl`、启动期 `libnvram.so` 写 `/etc/passwd` 与 `checkwepkey` 阴性边界。
- **阶段 4：统一 `MicroIR`、ARM32 EABI4、AArch64LE 后端与 ELF64 全链路**：
  - 新增 `repair_tool/arch/ir_dataflow.py`：构建跨架构 `MicroIR`（`MicroOp` 与 `AbiSpec` 声明 `MIPS32_O32_ABI`、`ARM32_AAPCS_ABI`、`AARCH64_AAPCS64_ABI` 及栈槽/调用窗口静态分析 `ir_analyze_frame_buffers` / `ir_analyze_call_arguments`）。
  - 在 `arch/names.py` 与 `arch/platforms.py` 启用 ARM32 EABI4（`0x04000000`，`abi="eabi4"`，仍拦截 OABI 与 hard-float）并正式注册 `aarch64le`（`EM_AARCH64=183`、`ELFCLASS64`、`aapcs64`、`qemu-aarch64`）。
  - 新增 `repair_tool/arch/aarch64_encoding.py`、`aarch64_implant.py` 与 `aarch64.py`（17 字 AAPCS64 wrapper trampoline 与 `ADRP+ADD` 解析），在 `arch/registry.py` 与 `firmware/runtime.py` 注册 `AArch64LittleEndianBackend` 与 `native-proot-aarch64le`；同步扩展 `implant.py`、`runtimes/native_proot_mips32be/loader.py`、`propose.py` 与 `daemon_runtime.py`（64 位 `aarch64le` GDB/QEMU 寄存器解析）全面兼容 `ELFCLASS64`。
  - `tests/test_stage4_ir_and_aarch64.py` 在 WSL 内通过 `clang --target=aarch64-linux-gnu` + `ld.lld` + `qemu-aarch64` 端到端闭环验证（基线崩溃 → MicroIR 分析 → AAPCS64 wrapper 植入 → 正常放行与超长拦截）。
- **阶段 3：数据驱动 `BootPlan` 瘦身与按需环境合成**：
  - 抽取规则表至 `repair_tool/firmware/profiles/boot_plan_rules.py`（将 `boot_plan.py` 由 `1,967` 行精简至 `1,096` 行，新增 `rtspd` 554 / `snmpd` UDP 161 启动证据）；打通 `generic_daemon.py` 与 `http_tunnel.py` 的 UDP/RTSP 隔离 readiness 探针并完成 `30_DAP-3520` `usr/sbin/snmpd` `boot-trial` 启动验证（`2.5s` `booted`）。
  - 新增 `repair_tool/firmware/profiles/env_synthesis.py` 并接入 `auto_profile.py`：在隔离环境按需注入 `DT_NEEDED` 共享库目录、捕获缺失目录/默认配置并一次自动恢复重跑、识别 TeamF1 SQLite 种子，全程保持源 `rootfs` 只读零修改。
- **阶段 2：泛化语义 Oracle 与声明式 `PatchPrimitive` 契约**：
  - 扩展 `repair_tool/firmware/semantic_oracle.py`：支持 `auth_boundary_violation` 与 `info_disclosure_violation` 非崩溃缺陷类、`violation_regex`（上限与语法校验）及 `safe_statuses` 良性状态与防崩溃门禁，并统一多步协议表 `STEP_PROTOCOLS` 与 `http-generic` profile 继承。
  - 新增 `repair_tool/firmware/patch_primitives.py` 并接入 `propose.py`（`branch_guard`、`argument_clamp`、`value_redact`、`zero_return`、`call_replace` 结构校验与审计元数据）。
  - 完成 **`15_DCS-5020L / CVE-2018-18441`**（`bin/alphapd` 未授权 `/common/info.cgi` 信息泄露）真实模型闭环验证：Run `20261216-224647-6e81c33d` 达成 `validated_candidate`，独立 `repair verify --run` 返回 `verified`，脱敏归档至 `cases/dlink/dcs-5020l-a1-1.15b12/cve-2018-18441/`（累计 **25 例 `validated`**）。
- **阶段 1：通用协议原语与统一递归 `CarrierPath`**：
  - 新增 `repair_tool/firmware/generic_protocols.py`（`http-generic`、`rtsp-ascii-port554`、`udp-snmp-v2c-get-port161`）与 `repair_tool/firmware/carrier_path.py`（`CarrierPath` 递归载体定位与保真变异），打通协议编码、会话转发、定位提示、Equivalence 变异与隔离隧道转发。

## 0.4.0 - 2026-12-16

- **文档重构精简与发布收口**：
  - 重写并合并 `docs/` 文档体系，由 19 份精简为 6 份核心文档（`README.md`、`OPERATIONS.md`、`ARCHITECTURE.md`、`MODULES.md`、`SUPPORTED_FIRMWARE.md`、`CHANGELOG.md`），移除过期分拆文档与 `docs/releases/0.3.*.md`，同步清理文末重复历史片段与失效链接，并同步更新顶层 `README.md`、`cases/README.md`、`scripts/package.py` 与 `tests/test_package_contents.py`。

- **阶段 3：ARM32 数据流容量恢复、JSON 嵌入等价性验证、重定位恢复与端到端实测闭环**：
  - `repair_tool/arch/arm32_dataflow.py`：在 `_analyze_call_window` 与 `_stack_destination_capacity` 中新增 `memset`/`bzero` 栈槽尺寸及直接 `sp` 相对偏移追踪（`captivePortalLib.so` 实测恢复 `0x1900` 512B、`0x1960` 50B、`0x19b8` 48B）。
  - `repair_tool/firmware/equivalence_cases.py` 与 `equivalence.py`：新增 `form_dict`/`form` 嵌 JSON 字段抽取与保真变异（`json_key`）、JSON 包装开销扣减、引号/空字节过滤、大小写混合字段解析与重命名字段基线空解引用判别（`_check_renamed_field_baseline_crash`）。
  - `repair_tool/firmware/source_boundary.py` 与 `repair_stage.py`：在 `validation_failed_equivalence` 重定位反馈中保留等价绕过详情并放行多点协同补丁；区分语义拒绝与仅运行时退出的单点失败（`_release_runtime_solo_rejections`、`retired_resubmission` 协同白名单），并在 `relocalize` 后清理过期单点错误提示（`_reset_feedback_after_relocalize`）。
  - 完成首批 ARM32LE `ET_DYN` DSO 真实闭环验证：`DSR-150N A1 3.17B901C / CVE-2024-57376`（Run `20261215-055349-5a7aa9ee`，双位点 `0x1900`/`0x1960` `validated_candidate` 且 `repair verify --run` 为 `verified`）与 `DSR-250N A1 3.17B901C / CVE-2024-57376`（Run `20261215-070135-1436aa99`，双位点 `0x1900`/`0x1960` `validated_candidate` 且独立 `repair verify --run` 为 `verified`）；确认 `DCS-7410 / CVE-2013-1599` 阴性门禁（`/var/www/cgi-bin/rtpd.cgi` `absent`，仅存 `/sbin/rtpd` 守护进程及 `/var/www/cgi/` 等路径，且 `sbin/lighttpd` 为 ARM OABI `e_flags=0x202` `registered=false` 零候选拒入）。
  - 脱敏归档新增 2 例 ARM32 闭环案例至 `cases/dlink/`，总计归档 24 个 `validated` 案例。
- **阶段 2：`native-proot-arm32le` 运行时与 TeamF1 `pfrm2.0` 启动链**：
  - 在 `repair_tool/firmware/runtime.py` 注册权威运行时 `native-proot-arm32le`（绑定 `arm32le` 与 HTTP/SSDP 协议簇）。
  - 在 `profiles/daemon_runtime.py` 适配 ARM32 行为：`probe_unaligned_emulation` 对非 MIPS 返回 `not_applicable`，`parse_gdb_registers(..., architecture="arm32le")` 解码 ARM32 `g` 包 `r0–r3/sp/lr/pc`，`parse_fault_context` 兼容 `qemu-arm` `R00..R15` 转储。
  - 在 `profiles/boot_plan_extensions.py`、`boot_plan.py`、`auto_profile_schema.py` 与 `generic_daemon.py` 新增 `pfrm_lighttpd_launch_evidence`（支持 `pfrm2.0/bin/lighttpd` + `/var/lighttpd.conf` 无 TLS 80 端口 `mod_cgi`）及受限 `library_path`（`LD_LIBRARY_PATH` / `QEMU_SET_ENV`）传递。
- **阶段 1：`arm32le` 架构后端与 22 案例全量脱敏归档**：
  - 新增 `repair_tool/arch/arm32_encoding.py`、`arm32_implant.py`、`arm32_dataflow.py` 与 `arm32.py`，在 `arch/names.py` / `arch/platforms.py` / `arch/registry.py` 正式注册 `arm32le`（ARM32 little-endian EABI5，`armv5te-linux-gnueabi` `-marm -mfloat-abi=soft`，支持 PLT `R_ARM_JUMP_SLOT` 解析、PIC 字面量池与 `add pc` 引用追踪、AAPCS `r0-r3` + `[sp,#0/#4]` 栈参数切片、56 字节 ARM 状态 AAPCS wrapper Trampoline 与 `direct_bl` 重定向），同时在 `firmware/implant.py` 接入 `direct_bl` 封装门禁路径；`tests/test_arm32_backend.py` 已通过 `clang` + `qemu-arm` 6 参实测与 `captivePortalLib.so` 静态解析校验。
  - 将全部 **22 个**历史通过闭环案例（含 `DIR-1960`/`DIR-3060` 升级及 `DCS-935L CVE-2026-12174`、`DCS-5615`、`DIR-600`、`DWR-512`、`DAP-1350`、`DAP-3662`、`DAP-2360`、`DAP-3520`、`DIR-645`）完整脱敏归档至 `cases/dlink/` 并更新 `cases/README.md`。
- **阶段 0：架构后端契约解耦（MIPS32 行为保持不变）**：
  - 新增 `repair_tool/arch/platforms.py` 收口平台元数据（`ArchitecturePlatform`、`ARCHITECTURE_PLATFORMS`、`ELF_MACHINE_NAMES`、`classify_elf_identity`、`architecture_for_elf_bytes`、`runtime_architectures`），消除 `firmware/`、`case.py`、`boot_plan.py`、`auto_profile_schema.py` 与辅助工具链中对 `qemu-mips`/`linux-musl`/MIPS `e_flags` 的散落硬编码。
  - 新增 `repair_tool/arch/mips32_implant.py` 承接 MIPS32/o32 指令级植入原语（对象重定位校验证明、56 字节第 5–6 栈传参转发 wrapper 生成、植入重定位与原调地址回填）；扩展 `ArchitectureBackend` v2 契约与 `backend_for_target_bytes` / `AnalysisView` 导出，`firmware/` 层对 `arch.mips32*` 达成零直接导入并由单测 AST 门禁锁定。
  - 将 `runtimes/native_proot_mips32be/loader.py` 的 `e_machine` 校验参数化（默认读取 `registered_machine_codes()`），为后续阶段接入 `arm32le` 预留清晰扩展点。

## 0.3.5 - 2026-12-14

- **Batch 1–2 通用协议、双 SquashFS 与引导运行时扩展**：
  - `intake.py`（`_retarget_auto_profile`）与 `generic_daemon.py` 支持常驻守护进程绑定及 `/tmp` 到会话 `runtime/` 的 `guest_path_bindings`。
  - 贯通 `http-ascii-hnap-session-port80` 端到端链路；新增 `format_string.py` 与 `template_seed.py` 支持格式串检测/短载荷等价攻击及网页模板字面量定位线索。
  - 新增 `triage_adapters/squashfs.py`（双 SquashFS D-Section 与 `usr/mv2ram` 物化）、`profiles/csman_shim.py`、`profiles/boot_plan_extensions.py`（lighttpd 模块路径解析、RGDB `xmldb`/`prestart_args`/多播路由及 `httpd_upnp.php` CGI 映射）。
- **Sprint 1–2 语义 Oracle、UDP SSDP、MIPS32 o32 栈传参转发与瞬态重连**：
  - 新增 `semantic_oracle.py`（`semantic_response_violation`，支持反射 XSS / SQLi 等非崩溃 HTTP 语义违规裁决与独立重放/等价验证）。
  - 新增 `udp_protocol.py`（`udp-ascii-ssdp-msearch-port1900`）及隔离命名空间 `SOCK_DGRAM` UDP 隧道与 `ssdp_st` 等价性约束过滤。
  - 放宽 `direct_jal` 位点十六进制校验、支持非对齐 ASCII 内包回溯与 PIC `$gp` 偏移溯源、`containing_function` 排除非可执行段并兼容无 GOT 静态 ELF、支持 `mips32_dataflow.py` 第 5–8 栈参数识别及 `implant.py` 56 字节第 5–6 栈传参转发 Trampoline，同时在 `reproduce.py`/`tests.py` 加入瞬态 CGI EOF 重试与测试桩兼容保护。
- **P0 + P1 句柄安全截断、语义种子与通用非 ELF 文本修复器**：
  - 扩充 `propose.py`、`repair_stage.py` 与 `localize_seed.py`：引入 URL 编码 `%`/`%3c` 前置过滤引导、`semantic_seed_literals` 锚点种子，以及跳过非空句柄（如 `popen` 返回 `NULL`）引发调用方 `exit(1)` 时的同位点原地置空 `a0[0]='\0'; return 0` 重试策略。
  - 新增 `text_patcher.py` 并接入 `config.py`/`firmware/case.py`/`cli.py`（`target_kind: text_file`），支持 `adapter: text-policy` 安全正则配置审计与 `SessionSupervisor` 运行时脚本补丁及独立 `repair verify` 闭环验证。
  - 实测闭环验证扩展至 **22/22**（包含 D-Link 60 固件数据集 `20` 对已验证目标与 `2` 条 `DIR-825B` 基线，及 `8` 条 `absent` 阴性门禁零误修）。

## 0.3.4 - 2026-12-11

- **系统性架构重构与静态门禁落地**：
  - 将 `repair_tool/firmware/loop.py` 由 16,173 行按阶段拆解为门面 + 9 个无环单向 Mixin（`capacity_planner`、`site_probes`、`coverage`、`coverage_gates`、`source_boundary`、`localize_seed`、`localize_stage`、`repair_proposals`、`repair_stage`）及下层独立辅助模块（`authorization`、`localization_helpers`、`equivalence_cases`、`manifest`、`reporting`、`credentials`、`errors`、`paths`、`arch/compiler`、`arch/mips32_dataflow`、`arch/mips32_encoding`）。
  - 在 `scripts/audit_package.py` 与 `tests/test_architecture_guards.py` 建立硬门禁：单文件 `<= 2000` 行、`loop.py <= 1850` 行、Tarjan SCC 零运行时循环依赖、零跨模块 `_xxx` 私有导入、零下层反向依赖、零公开 docstring 缺口；同时修复了类级可变缓存共享（D1）、类级计数器污染（D3）、硬编码路径（D4）、独占临时文件原子写入（D9）及相对目录权限清理（D10）等 13 项结构隐患。
- **多维补丁正确性验证体系（`equivalence_cases.py`、`equivalence.py`、`verify.py`）**：
  - 补齐 `PATH`（`path_url_encoded`、`path_traversal`、`repeated_slash`）、超长 `xml_tag_name`（豁免 `normal:omitted`）、容量边界自动回填（`effect.max_offset` 与经验长度差分）、4 类命令注入绕过与反过杀良性对照样本。
  - 修复触发字段提取中误选辅助参数（`wps_pin`、`UID` 与 `xml_tag_name` 优先序），新增同请求共现参数探测（`_probe_co_occurring_fields`）、多步 `step_statuses` 差分、Oracle 质量分级与覆盖分层（`full` / `partial` / `skipped`）、两遍最小化（前缀二分 + ddmin）、ELF/植入结构不变量校验（`verify_patch_invariants`）及 3 轮无重启连续稳定性校验（`run_stability_check`）。
- **运行时、植入与静态分析修复**：
  - 修复 `ET_DYN` PIC `split_t9_jalr`（`return_skip > 0`）在 `_wrapper_source()` 遗漏延迟槽指令重放的 ABI 缺陷，经由 DAP-1620 `CVE-2025-2620` 全流程重跑验证消除。
  - 打通 lighttpd `fastcgi.server` + `bin-path` 常驻 worker 在部署与回滚阶段的自动重建、per-request CGI QEMU wrapper 基于编译期日志目录配置的崩溃捕获、`scripts/qemu-user-unaligned/` `/proc/self/exe` 日志环境变量延续补丁、MIPSel PIC `move $t9, $rX; jalr $t9` 调用识别、`call_output_buffer` 跨调用溯源、`memset` 容量推导与按字节窗口绑定的源边界容量 Oracle。
- **全量验证与质量审计收口**：
  - 全部 11 个固件/CVE 闭环在 0.3.4 强化验证下达成 `validated_candidate` 且独立 `repair verify` 为 `verified`；WSL 部署环境全量 `pytest -q` 通过 `1532 passed, 3 skipped`（0 failed）。
  - 清理 `_AutoProfileView` 死类、补齐 `_LOWER_FIRMWARE_MODULES` 反向依赖检查、对齐 `requirements.txt` 与构建脚本注释，清理工作区废弃临时文件与非规范残余并同步重写全套文档。

## 0.3.3 - 2026-11-13

- 2026-12-02 新增通用 HNAP session 协议
  `http-ascii-hnap-session-port80`：允许 `/HNAP1/` 与 `/HNAP1/Login`，支持
  Cookie、`HNAP_AUTH`、XML 字段捕获和 HMAC-MD5 派生；所有多步输入有界并经过
  header 注入校验。lighttpd FastCGI 路由仅在 CGI 二进制自身声明更深 URI 时关闭
  对应前缀的 `check-local`。DIR-1960 `/HNAP1/Login` 已在真实 rehost 中返回
  HTTP 200 空体；厂商认证状态仍未初始化，该路径没有用于漏洞 PoC。该协议已绑定
  到 MIPS32BE/LE 权威 runtime capability。
- 修复固定功能检查的协议默认值不一致：doctor 将未显式声明协议的 check 解释为
  `firmware.protocol`，执行层此前却固定使用 GET/HEAD，导致合法 HNAP 检查在发出
  请求前报 `Invalid request fields`。基线、轮内、回滚和独立 verify 现在统一继承
  案例协议，并把适用默认值贯穿 `redeploy_and_verify`。
- DIR-1960 / CVE-2022-31414 真实 run `20261202-115134-6e9cba10` 已完成 PoC
  `fatal_exit`、故障上下文回放和固定基线检查，随后因智谱账号额度
  `HTTP 429 / code 1310` 停在首次 `localize` 请求；未产生定位结论或候选补丁。
- 新增 MIPS32LE 动态共享对象修复链路：`ET_DYN` 使用 first-RX-LOAD-tail 位置无关植入，redirect 和 wrapper 内部调用使用 PC-relative `BAL`；PIC wrapper 编译、PC16 relocation、unsafe delay replay 拒绝和 canonical call 保留均已收口。
- destination-capacity 证据支持 `buffer_copy_string` / `buffer_copy_string_buffer`，相关 fatal copy callee 进入 patch-site capability index；evidence-bound 注册路径可由 `argument_flow`、`call_sequence` 和 destination capacity 授权精确位点，不再只依赖 indirect calls。
- fatal-route 定位支持重复 URI path 自身长度差分：不把超长字面量作为协议字段，而是生成 `path`/`uri` seed；缺少 `outcome` 字段时从 `fault_confirmed` detail 推断 `fatal_exit`。
- controller seed 会跳过未对齐地址，避免 `data_references` 诊断异常；evidence-bound exact site 可通过 handler gate，不被 handler sweep 阻挡。
- 新增 controller repeated-URI normalizer：在已证明 request source、capacity 和 site 证据后，扫描 source 最多到授权边界；已终止 source 保留原 `sprintf` 行为，无终止符 source 在边界内单写 NUL 后继续调用原函数。
- wrapper 的 `same_fault_unfixed` / `trigger_still_crashes` 结果立即 retire 并做 semantic reject，避免重复提名已反证位点。
- 完成 DAP-1620 A1 1.03b08 / CVE-2025-2620 首个 MIPS32LE DSO 真实闭环：FirmAE 自动接入 `sbin/lighttpd` 加载的 `lib/mod_graph_auth.so`，模型定位 `0x00002364`，真实 run `20261113-192239-03921eec` 一轮达到 `validated_candidate`，独立 verify 为 `verified`。
- 团队案例 `cases/dlink/dap-1620-a1-1.03b08/cve-2025-2620/` 已按可分享契约归档；支持矩阵、路线图、架构说明和数据集清单同步到六个真实闭环。
- 2026-11-18 追加 DCS-5020L A1 1.15b12 / CVE-2019-10999 MIPS32LE 独立 web daemon 真实闭环：FirmAE intake + auto profile 接入 `bin/alphapd`，认证 GET 查询参数 `WEPEncryption` 触发渲染栈溢出，模型定位 `0x00444538`，静态容量收敛到 16 字节 destination stack slot，wrapper 只做 source predicate 后保留或跳过原 `strcpy`。真实 run `20261118-212916-c82bbbec` 一轮修复达到 `validated_candidate`，独立 verify 为 `verified`。
- 2026-11-18 修复真实 DCS run 暴露的三项问题：栈 destination 容量截止到下一个更高栈保存槽；workflow `event()` 支持结构化详情；generic daemon 每次目标启动都重建 isolated HTTP tunnel 并移除旧 socket，避免长会话 restart/replace 后复用旧传输边界。
- 团队案例 `cases/dlink/dcs-5020l-a1-1.15b12/cve-2019-10999/` 已按可分享契约归档；支持矩阵和数据集清单同步到七个真实闭环。
- 收敛 0.3.3 回归阻断：compact length recovery 保留紧凑提示并正确分类显式失败；项目测试继承构建期 ASan 环境且不得替换 build artifacts；生成测试绑定复用哈希一致产物的构建期 ELF 证据。
- 保持内部测试替身兼容：项目测试通过 `env` 前缀注入 ASan 变量，append-tests 仅在真实 build 返回产物账本时复用该账本。
- 团队案例 `cases/dlink/dcs-960l-a1-1.09b02/cve-2024-44589/` 已按可分享契约归档；支持矩阵、路线图和数据集清单同步到八个真实闭环。
- 2026-11-25 追加同一固件 CVE-2024-48168 真实闭环：异常值是 `soap:Body` 子元素的元素名，落在认证前分发器 `0x00402324`；真实 run `20261125-174230-05fbc870` 一轮修复达到 `validated_candidate`，独立 verify 为 `verified`。
- 2026-11-25 修复 48168 暴露的五项控制器缺陷：(1) Python PoC 的权威 `build_plan()` 未加载，模型转录把 800 字节触发缩成 22 字节——现用 importlib 加载 PoC 文件并走同一 `validate_plan`；(2) `caller_argument` 目的容量恒为 `not_established`——现仅当 callee 恰有一个直接调用者时回溯一层，在调用者帧算容量并报告 `via_caller`，prologue 扫描同时支持 `lui/ori($zero)` 常量 + `subu $sp,$sp,$k`；(3) 结论被 handler gate 拒绝后 nomination lock 不释放，模型连续 20 次提交同一结论直到轮次耗尽——现拒绝时释放 lock；(4) handler coverage 与 registration recovery 互锁，一个门禁要求先 `disassemble(site)`、另一个要求先 `function_calls(handler)`——`_registration_recovery_gate` 现放行 handler coverage 明确要求的 `function_calls`；(5) runtime sink probe 在 localize 首轮模型查询前触发，探到地址最小的无关 sink 后 inconclusive 停止——现延迟到模型 `function_calls` 实际看到 redirectable copy sink 且与候选有交集后再探。
- 容量语义变化：跨调用者解析只影响 destination 为 `caller_argument` 的调用点；CVE-2024-44589 的 `0x00404154` 不走此路径，其历史归档数值不变。
- XML 元素名作为异常字段：元素名达到 128 字节即进入 `xml element name` 异常字段，其父元素作为中性定位种子；44589 的 `<Action>` 值形状回归不变。
- 团队案例 `cases/dlink/dcs-960l-a1-1.09b02/cve-2024-48168/` 已按可分享契约归档；支持矩阵、路线图和数据集清单同步到九个真实闭环。
- 2026-11-28 追加 DIR-865L A1 1.00B24 / CVE-2018-6530 真实闭环：第一个 MIPS32LE 命令注入、第一个非 80 端口 SOAP 协议闭环。`soapcgi_main` 把 `?service=` 之后的全部内容经 `sprintf` 拼成 `sh /var/run/<service>_<pid>.sh` 交给 `system`（`0x00416208`）；wrapper 只读扫描完整命令串，遇 `;` `|` `` ` `` `$` `<` 换行 `\` `"` 跳过 `system`，保留原调用。真实 run `20261128-143723-28f8bbce` 一轮修复达到 `validated_candidate`，独立 verify 为 `verified`。
- 2026-11-28 修复 6530 暴露的五项控制器缺陷：(1) `http_tunnel.framed_delivery` 误调 `connect()`，非 80 请求全被送到 80 端口——改为 `connect_upstream()`，raw 会话下请求声明非 80 端口时自动走 framed envelope；(2) 命令注入门禁强制 URL 字面量链——`call_arguments` 含请求拥有参数即以 `marker_argument_flow` 接受，控制器在普通注册路径主动 seed `call_arguments`；(3) `generate-tests` 校验和示例只认 form/HNAP——放行 `http-ascii-soap-multi-port` 并给 SOAP steps 示例；(4) 良性 SOAP 请求 baseline 返回 500，模型猜 200 被 oracle 拒、接受 500 又被“非 marker 测试不能声明 marker”拒——reproduce 实测 `http_status` 喂给模型并说明以 baseline 为准，纯 `marker_absent` 的 pass 测试允许声明 marker，pass 测试的 marker 和顶层 `response.statuses` 真正传到步骤执行器；(5) **静态分析器不失效 caller-saved 寄存器**——`call_arguments` 的 backward slice 遇到 `jal/jalr` 不失效 `$a0-$a3/$t*`，错误声称 `sprintf` 之后的 `$a3` 仍是请求加载值，导致前一次 run 第一轮 wrapper 守错寄存器；现在调用后标 `clobbered_by_call`（保留 `previous`），调用者重载与上一调用 `$a0` 相同常量地址时标 `call_output_buffer` 并附 producer 参数链，门禁的 `_binding_request_strings` / `_binding_from_confirmed_input` / `_marker_site_evidence_eligibility` 同步识别。
- 新增协议驱动 `http-ascii-soap-multi-port`（49152 端口 SOAP POST，`SOAPAction` + XML body + 查询串）；通用 daemon 启动链补齐 xmldb socket 等长补丁、`tmp -> var/tmp` 链接物化、UPNP.LAN-1 服务先决条件和独立 httpd 实例。
- 团队案例 `cases/dlink/dir-865l-a1-1.00b24/cve-2018-6530/` 已按可分享契约归档；支持矩阵、路线图和数据集清单同步到十个真实闭环。
- 2026-11-28 追加 DCS-935L A1 1.10B01 / CVE-2026-13545 真实闭环：第一个 `popen` 命令注入，第一个靠 httpd 二进制内内置 `runcgi` 前缀表完成自动接入的 per-request CGI。`setconf.cgi` 把未校验的 `UID` 经 `strcpy` 送入调用者栈缓冲区，`sprintf` 拼进 `/mydlink/localrec -f 25 -n %d -v %s -o %d` 后 `popen`（`0x00400f10`）；wrapper 只读扫描完整命令串，命中 shell 元字符即跳过 `popen` 并返回空指针。真实 run `20261128-184612-f2a6ebc3` 一轮修复达到 `validated_candidate`，独立 verify 为 `verified`。
- 2026-11-28 修复 13545 暴露的六项控制器缺陷：(1) 自动接入不认内置 `runcgi` 映射——`boot_plan._httpd_cgi_map` 新增内置前缀映射，二进制含 `runcgi` + `/<name>/` 且 `cgi-bin/<name>/` 存在即绑定；(2) 栈缓冲区重载不识别为 producer 输出——`call_arguments` 的 `same_buffer` 按同一 `$sp+offset` 识别 `call_output_buffer`，`recent_calls` 回看最近 8 次调用；(3) 失效寄存器跨调用仍算请求参数——clobber 阈值改为 `call_vaddr+4`，带 `moved_from_register` 的 `caller_argument` 跨调用失效；(4) `request_owned` 门禁不认 producer 参数链——producer 参数含 `caller_argument` 即视为请求拥有；(5) **植入区与 `.data` 同 64 KiB 页**——loader 把整页改成不可执行，候选 ELF 启动即 SIGSEGV，`implant._plan_appended_placement` 现在把 vaddr 抬到 `mapped_end` 之后的下一个 64 KiB 页；(6) trampoline 拦截分支返回调用前的 `$v0`，调用者对它调 `fgets` 导致良性请求也崩——现在返回 `$v0=$v1=0`。
- 团队案例 `cases/dlink/dcs-935l-a1-1.10b01/cve-2026-13545/` 已按可分享契约归档；支持矩阵、路线图和数据集清单同步到十一个真实闭环。
- 2026-11-28 新增内置提取后端 `shrs`（`repair_tool/firmware/triage_adapters/shrs.py`）：对 D-Link SHRS 加密镜像（AES-128-CBC → uImage → LZMA 内核 → LZMA cpio initramfs）做纯本地、进程内解包，三个 SHA512 完整性检查全部通过才接受明文；不执行镜像内容，输出 Greenhouse/Firmwell 同款的 `export/shrs/minimal/fs`，intake/boot-plan/修复闭环无需改动。级联顺序改为 `shrs -> firmae -> greenhouse -> firmwell`，`shrs` 被禁用时跳过而不记为失败。新增依赖 `pycryptodome`。FirmAE、Greenhouse、Firmwell 对这类镜像全部失败，DIR-3060 是首个受益者。
- 2026-11-28 通用 boot-plan 规则补齐 lighttpd + FastCGI 链路（不含设备名或地址白名单）：(1) `bin/lighttpd` 成为注册启动目标；(2) 新增 `_lighttpd_cgi_map`，从厂商 `fastcgi.server` 的 `bin-path` 与 `cgi.assign` 把 CGI 二进制（含符号链接）绑定到拉起它的 lighttpd；(3) 厂商配置含 `mod_fastcgi`/`mod_cgi`/`mod_scgi` 时，不再退回只服务静态文件的 `lighttpd-minimal`，而是以厂商配置 + 厂商 init 脚本的 `-m` 模块目录启动；(4) 从厂商配置收集 pid-file / error log / upload-dirs / FastCGI socket 的父目录作为 `runtime_dirs`；(5) 会话副本以 `runtime_config: {vendor_config}` 表达，supervisor 生成去掉 TLS 服务器块、把运行时路径指向私有 /tmp、关闭 IPv6 双栈并删除与 `server.port` 重复的 `$SERVER["socket"] == "0.0.0.0:<port>"` 块的副本。
- 2026-11-28 DIR-3060 / CVE-2021-28144 一条龙进度：`shrs` 提取、intake、boot-plan、lighttpd 启动、`mod_fastcgi` 经 Unix socket 拉起 `prog.cgi` 已真实打通；目前阻断在 `prog.cgi` 的依赖 `libapson_nbapi.so`：该库 `.got` 只有 197 个条目，但 MIPS ABI 要求 `GOTSYM+SYMTABNO = 328` 个，uClibc 0.9.33.2 的 `_dl_parse_relocation_information` 越过 `.got` 写入 `.bss` 的 2 字节对齐地址，qemu-user 对未对齐 `sw` 直接发 SIGBUS（`BUS_ADRALN`），而真实 MIPS 内核会模拟该访问。这是厂商二进制缺陷 + qemu-user 不模拟未对齐访问的环境问题，尚未解决；`repair run` 未调用模型。
- 2026-11-29 qemu-user 未对齐访存模拟：`scripts/qemu-user-unaligned/` 提供 QEMU 8.2.2 `target/mips/tcg/translate.c` 的补丁（`CONFIG_USER_ONLY` 下 `ctx->default_tcg_memop_mask = MO_UNALN`，复用 R6 慢路径；系统模式不变）与构建脚本，二进制不进源码树。supervisor 新增 `resolve_qemu_user_dir`（显式参数 > profile `qemu_user_dir` > `REPAIR_QEMU_USER_DIR` > `~/tools/qemu-user-unaligned` > 系统）和汇编探针 `probe_unaligned_emulation`（rc=0 表示模拟生效，系统版 rc=135 SIGBUS），会话报告 `runtime_compatibility` 记录 qemu 路径/来源/SHA/探针结果；`repair.firmware_qemu_user_dir` 为全局配置项，`repair rehost --qemu-user-dir` 为命令行覆盖。未改动的 1960 `prog.cgi` 在系统 qemu 下 SIGBUS `0x2b8066de`，补丁版通过加载期进入 FastCGI 初始化。
- 2026-11-29 修复 1960 暴露的六项通用缺陷：(1) intake 归一化绝对符号链接时用 `os.path.relpath(destination, path)`（以链接文件自身为基准），嵌套目录下多一个 `..`，链接越出 rootfs 且越界检查同基准自洽通过——改为 `path.parent`；(2) lighttpd 的 `fastcgi.server` 路由键是 `"/HNAP1/"`，裸 `/HNAP1` 被 301——协议驱动放行 `HNAP_PATHS = {"/HNAP1", "/HNAP1/"}` 并原样编码请求 path；(3) lighttpd readiness 探测命中 `Index.html`，而 `.html` 被 `fastcgi.map-extensions` 接管——`_lighttpd_static_readiness_path` 从 docroot 挑扩展名不被 map/exclude 接管的静态文件；(4) CGI 身份匹配——lighttpd 按厂商 `bin-path`（符号链接 `prog.fcgi -> /bin/prog.cgi`）exec，包装器按真实路径匹配不上——`boot_plan._cgi_exec_aliases` 收集指向目标的 in-rootfs 符号链接，intake 写入 `supervisor_config.cgi_aliases`，supervisor 把别名加入包装器目标列表并把退出行归一到 `cgi_target`；(5) 包装器 `cgi_match` 只看 `argv[1]`，而 PRoot 以 `qemu -U NAME -0 <guest> ...` 调用——改为对所有 argv 做 skip-first 匹配；包装器在 exec QEMU 前 `unsetenv` 了 `REPAIR_QEMU_WRAPPER_*`，导致常驻进程再 exec CGI 时包装器读不到配置——只清 DEBUG；`REPAIR_CGI_EXIT_LOG` 必须是 guest 路径（包装器在 PRoot 路径翻译下运行）——改为 `/runtime-log/cgi-exits.jsonl`；(6) auto-profile 的 `runtime_dirs` 只收 lighttpd 自己的 socket 目录，漏掉厂商 init 在 `etc/init.d/boot` 里 `mkdir -p` 的 `/var/log` `/var/lock` `/var/state`，且 `mkdir -p` 跨行写法不识别——`_INIT_CANDIDATES` 补 `boot`，正则支持跨行，lighttpd 候选合并 `_init_runtime_dirs`；supervisor 对 per-request-cgi 生命周期补 FHS 标准目录 `/tmp` `/var/tmp` `/var/log` `/run`（缺 `/var/tmp` 时 prog.cgi 解析 XML 落到 `(null)Response` + `SET_JSON_FORMAT_ERROR`）。
- 2026-11-29 协议驱动（HNAP 与 multi-port SOAP）新增请求字段 `soap_action_quoted`（默认 false，旧案例字节不变）：1960 的 `prog.cgi` 只在 `SOAPAction` 带 RFC 3278 引号时才解析出 action 名；GO-RT 的 SOAPAction 本身是溢出载体，不能全局改默认。`plan.py` / `http_multi_step.py` / `loop.py` 的请求重建和 `_hnap_request_view` 同步透传该字段。
- 2026-11-29 DIR-1960 A1 1.11B03 / CVE-2022-31414 一条龙进度：`shrs` 提取 → intake → `repair rehost`（`ready_for_repair_run`，doctor `ready`）→ PoC 验证（`fatal_exit`，`confirmed: true`，退出账本 `cgi / SIGSEGV / pid 38 / source: qemu-wrapper CGI child wait status`）已真实打通，未调用模型。PoC 触发长度实测为 200 字节 `ConfigDNS/Primary`（600 字节不崩：`strcat` 越过栈帧写到无害区域）；`repair run` 待授权。
## 0.3.2 - 2026-10-31

- 新增 `mips32le` 封闭架构后端和 `native-proot-mips32le` 权威 runtime：ELF/指令按端序解析，LE 使用 `mipsel-linux-gnu` 交叉编译目标、`qemu-mipsel` 执行和对应的对象/植入校验；合成 MIPS32LE 多 call-site 候选已在真实 QEMU 中通过崩溃前/修复后差分验证。
- 自动设备接入支持 MIPS32LE 常驻 HTTP daemon，并为 lighttpd 生成受控最小配置（`select` event handler），不执行厂商 init 或信任厂商配置。DAP-1620 A1 1.03b08 的 Greenhouse 导出可自动物化、识别 `sbin/lighttpd`、通过 Boot Trial 和 doctor ready。
- 植入布局支持无空闲 `PT_NULL` 的 ELF：复制并扩展 program header table 后追加 RX `PT_LOAD`，追加区与 QEMU/uClibc 的 `AT_PHDR` 推导保持一致；真实 DAP `lighttpd` 对照候选已通过动态加载和 `-h` 执行验证。
- `request_source_dataflow` 支持有界协议别名和非对齐字段字面量，`uid` 可自动选择 `?uid=` 并恢复真实 handler；relocalize 失败后的无效定位不再误报为完整性错误，重复语义拒绝位点带结构化类别。
- `repair rehost` 的最终 `auto-rehost-workflow.json` 保证失败也落盘：准备、后端、intake、Boot Trial 和 doctor 异常均写入结构化状态/原因；单个后端普通异常会记录为 `infrastructure_failed` 并继续 FirmAE → Greenhouse → Firmwell 级联。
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
- 完成 DAP-1620 A1 1.03b08 / CVE-2025-2621 首个真实 MIPS32LE 闭环：Greenhouse 自动接入 `sbin/lighttpd`，模型定位 `0x00412814` 的 `strcpy` 并生成 88 字节容量 wrapper；真实 run `20261113-021732-6494d4c1` 一轮达到 `validated_candidate`，独立 verify 为 `verified`。
- 修复 MIPS32LE split-JALR replay 的端序错误：`replayed_gap_hex` 按目标字节序解码为指令 word，再交给汇编器，不再把小端原始字节串误当 big-endian 数值导致反转后的非法指令；relocalize prompt 始终暴露已拒绝地址并保持“fresh site”约束，系统提示不再硬编码 big-endian。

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
