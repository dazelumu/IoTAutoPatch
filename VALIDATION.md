# 验证状态账本

## 2026-12-11 0.3.4 全包重构、补丁正确性验证强化与 11/11 实测验收

日期：2026-12-11（Asia/Shanghai）

### 本阶段完成项

1. **全包系统性架构重构与自动化门禁**：
   - 完成 `repair_tool` 99 文件（56,595 行）解耦治理：`firmware/loop.py` 由 16,173 行降为 1,849 行（`-88.6%`），全包零文件超 2,000 行；Tarjan SCC 运行时循环依赖 `0` 处；跨模块私有导入 `0` 处；下层反向依赖 `0` 处；未文档化公开定义 `0` 项；
   - 清理 `profiles/registry.py` 死类 `_AutoProfileView`，将 `authorization`、`equivalence_cases`、`localization_helpers` 纳入反向依赖检查白名单，同步 `requirements.txt` 与构建配方注释，清理临时工作区文件与非规范残余，并完成文档全套重写对齐。
2. **多维补丁正确性验证体系强化（`equivalence_cases.py`、`equivalence.py`、`verify.py`）**：
   - 自动提取并开启纯 URI `path_segment`（`PATH`）及超长 XML 元素名（`xml_tag_name`，豁免必然崩溃基线的 `normal:omitted`）等价性测试，零攻击用例跳过率由 `2/11` 降至 `0/11`；
   - 基于 `command_injection_marker` 与 shell 元字符密度的 `_shell_injection_score()` 修复 `wps_pin`、`UID` 字段错选，新增 4 类命令注入绕过变体、反过杀良性对照（`normal:benign_symbols` / `normal:control_value`）、`effect.max_offset`/经验长度容量回填、共现未补全参数旁路探测（`_probe_co_occurring_fields`）、多步 `step_statuses` 与 `normal_oracle_quality`/`coverage_tier` 分级；
   - `verify_candidate` 新增 `verify_patch_invariants`（ELF 头、字节变更、植入边界）与 3 轮无重启 `run_stability_check`。
3. **关键 ABI 缺陷修复**：
   - 强化 `PATH` 等价验证在 Case `#6`（DAP-1620 `mod_graph_auth.so` `ET_DYN`）暴露 `_wrapper_source()` 遗漏对 12 字节 PIC `split_t9_jalr`（`return_skip > 0`）延迟槽指令进行重放的真实缺陷；修复 `repair_tool/firmware/implant.py` 后完整重跑 `repair run` 与 `repair verify`，全项通过。

### 11/11 案例实测强化验证结果（WSL 固定安装目录）

全部 11 个固件/CVE 闭环在 0.3.4 强化验证逻辑下通过独立 `repair verify`（`11/11 verified`，`6/11 full`，`5/11 partial` 仅欠静态 `argument_flow_empty` 兄弟迁移线索，**0 例零攻击跳过**，11/11 结构不变量与连续稳定性全绿）：

| # | CVE | 固件与目标 | run ID / verify ID | 候选 SHA256 (前12位) | 等价状态 (`tier` / 载体:`field`) | 攻击 / 覆盖 / 变异 | 共现探测 / 不变量 / 连续稳定性 (`n=3`) |
|---|---|---|---|---|---|---|---|
| 1 | CVE-2025-6291 | DIR-825 B 2.03 (`sbin/httpd`) | `20261211-035645-aa661690` / `20261211-130326-826008bf` | `4e675fa4841c` | `passed` (`full` / `path_segment:PATH`) | 11 / 16 / 4 (`True`) | `0` / `True` / `True` (`15.16s`) |
| 2 | CVE-2024-57595 | DIR-825 B 2.03 (`sbin/httpd`) | `20261210-223209-74323ce5` / `20261211-130326-f8c14918` | `20d615c0df7f` | `skipped_incomplete_evidence` (`partial` / `form_dict:wps_pin`) | 23 / 28 / 5 (`True`) | `2` / `True` / `True` (`45.69s`) |
| 3 | CVE-2025-10666 | DIR-825 B1 2.09EU (`sbin/httpd`) | `20261211-023731-32df8362` / `20261211-130326-d51fbc19` | `46ff9404156c` | `skipped_incomplete_evidence` (`partial` / `form_dict:countdown_time`) | 12 / 17 / 1 (`True`) | `2` / `True` / `True` (`45.96s`) |
| 4 | CVE-2024-27683 | GO-RT-AC750 (`htdocs/cgibin`) | `20261211-015209-98503bfb` / `20261211-130326-d1ca42ac` | `084ed813e8e3` | `passed` (`full` / `soap_action:SOAPAction`) | 13 / 18 / 1 (`True`) | `0` / `True` / `True` (`36.12s`) |
| 5 | CVE-2025-2621 | DAP-1620 (`sbin/lighttpd`) | `20261211-001914-d78f18f8` / `20261211-131509-a3db40ee` | `74e29a79b03c` | `passed` (`full` / `query:uid`) | 15 / 21 / 3 (`True`) | `0` / `True` / `True` (`10.01s`) |
| 6 | CVE-2025-2620 | DAP-1620 (`lib/mod_graph_auth.so`) | `20261211-142457-59175b21` / `20261211-144913-4e4e19ce` | `5d80f0927cd3` | `passed` (`full` / `path_segment:PATH`) | 11 / 16 / 3 (`True`) | `0` / `True` / `True` (`10.17s`) |
| 7 | CVE-2019-10999 | DCS-5020L (`bin/alphapd`) | `20261211-025135-b9f17ea8` / `20261211-132345-21e2ea48` | `68235e061e5f` | `skipped_incomplete_evidence` (`partial` / `query:WEPEncryption`) | 14 / 19 / 3 (`True`) | `0` / `True` / `True` (`10.10s`) |
| 8 | CVE-2024-44589 | DCS-960L (`hnap_service` Action) | `20261211-015209-2fa2422f` / `20261211-132359-2ee4877b` | `70e69e7704ec` | `skipped_incomplete_evidence` (`partial` / `xml:Action`) | 14 / 19 / 3 (`True`) | `2` / `True` / `True` (`35.19s`) |
| 9 | CVE-2024-48168 | DCS-960L (`hnap_service` soap:Body) | `20261211-015209-33378917` / `20261211-145636-fef91874` | `4ac2beb4bad4` | `passed` (`full` / `xml_tag_name:A*1600`) | 6 / 10 / 1 (`True`) | `0` / `True` / `True` (`35.09s`) |
| 10 | CVE-2018-6530 | DIR-865L (`htdocs/cgibin`) | `20261211-030420-9457f1ea` / `20261211-133017-9730a23e` | `48c11c00bd63` | `passed` (`full` / `query:service`) | 24 / 29 / 10 (`True`) | `0` / `True` / `True` (`35.07s`) |
| 11 | CVE-2026-13545 | DCS-935L (`setconf.cgi` UID) | `20261210-230052-4a681d15` / `20261211-133017-f9f17b74` | `8864cd24001e` | `skipped_incomplete_evidence` (`partial` / `form_dict:UID`) | 23 / 28 / 10 (`True`) | `2` / `True` / `True` (`10.02s`) |

### WSL 部署环境全量回归与收口验证

- **WSL 全量回归**（Ubuntu-24.04 固定安装目录 `.venv/bin/python -m pytest -q`，代码修改定型后执行）：`1532 passed, 3 skipped in 481.09s (0:08:01)`（0 失败；3 项条件跳过：`tests/test_firmware_arch.py:1940` 合成 ELF 汇编码语法、`tests/test_firmware_rehost.py:340` `unshare` 可用时的慢速替代分支、`tests/test_firmware_implant.py:1452` 合成链接环境）。
- **静态审计与依赖校验**：`python -m pip check` 无依赖冲突；`python scripts/audit_package.py --write --check-docs --check-arch` 全部 0 违例通过。

---

# 0.3.3 验证状态（历史记录）

日期：2026-11-28（Asia/Shanghai）

## 2026-12-02 DIR-1960 HNAP session、固定检查协议继承与真实 run

已实现：

- 注册 `http-ascii-hnap-session-port80`。该驱动在既有 HNAP SOAPAction 能力上
  放行 `/HNAP1/` 和 `/HNAP1/Login`，允许多步 Cookie、`HNAP_AUTH` 与
  `HmacID timestamp` 头值，支持 XML 字段捕获及 HMAC-MD5 派生。
- `validate_steps`、`execute_steps`、Repair Plan 与 fatal multi-step 执行器统一
  支持该协议；cookie 名称/值、认证头和 XML/HMAC 声明均有长度、字符集和引用顺序
  校验。
- FastCGI 会话配置仅在 CGI 二进制内出现声明前缀下的更深 URI 时关闭对应路由的
  `check-local`，避免 `/HNAP1/Login` 被 lighttpd 在进入 CGI 前返回 404。
- `run_fixed_checks` 新增案例默认协议参数；基线检查、候选验证、回滚检查和独立
  `repair verify` 都继承 `firmware.protocol`。此前 doctor 按案例协议验证通过，
  执行层却固定按 GET 发送，真实 HNAP 检查因此以 `Invalid request fields` 提前失败。

定向验证：

- HNAP session/protocol/plan/multi-step/reproduce/verification/runtime capability
  与 doctor 定向集合：**119 passed**。运行能力注册表已把
  `http-ascii-hnap-session-port80` 同时绑定到 MIPS32BE/LE 权威 runtime。
- 真实 rehost：`repair doctor` 为 `ready`，模块从固定安装目录加载。
- `/HNAP1/Login` 经 session driver 返回 HTTP 200 空体，证明 FastCGI 路径可达；
  未出现 CGI 崩溃。由于镜像没有初始化登录处理器依赖的 xmldb/session 状态，
  challenge-response 登录未完成，漏洞 PoC 继续使用已确认的未认证
  `SetWanSettings` 路径。

真实 run：

- run `20261202-115134-6e9cba10`；200 字节 `ConfigDNS/Primary` 产生
  `prog.cgi` `SIGSEGV`，`fatal_exit` 确认。
- 故障上下文回放和固定基线检查通过；流程进入 `localize`。
- 首次 GLM-5.3 请求返回 `HTTP 429 / code 1310`，账号额度提示在
  `2026-12-04 22:37:34` 重置，生成请求没有重放。
- 未产生定位结论、修复提案、候选二进制、`validated_candidate` 或独立
  `repair verify`；额度恢复后需从新一轮 `repair run` 开始。

## 2026-11-29 DIR-1960 A1 1.11B03 / CVE-2022-31414 一条龙到 PoC 验证（未调用模型）

已实现（均为通用逻辑）：

- 补丁版 qemu-user（未对齐访存模拟）接入 supervisor：`resolve_qemu_user_dir`、汇编探针、
  `runtime_compatibility` 事件；补丁与构建脚本在 `scripts/qemu-user-unaligned/`，二进制不进源码树。
- intake 绝对符号链接归一化改用 `path.parent` 作基准（嵌套目录下原实现越出 rootfs）。
- HNAP 驱动放行 `/HNAP1/`，新增 `soap_action_quoted`（默认 false，旧案例字节不变）。
- lighttpd readiness 跳过被 `fastcgi.map-extensions` 接管的扩展名。
- CGI exec 别名：`boot_plan._cgi_exec_aliases` 收集指向目标的 in-rootfs 符号链接，intake 写
  `supervisor_config.cgi_aliases`，supervisor 包装器按别名匹配并把退出行归一到 `cgi_target`。
- qemu 包装器：`cgi_match` 对所有 argv 做 skip-first 匹配（PRoot 以 `qemu -U NAME -0 <guest>` 调用）；
  只 `unsetenv` DEBUG，常驻进程再 exec CGI 时包装器才能读到配置；`REPAIR_CGI_EXIT_LOG` 用 guest 路径。
- `runtime_dirs`：`_INIT_CANDIDATES` 补 `etc/init.d/boot`，`mkdir -p` 支持跨行；lighttpd 候选合并
  `_init_runtime_dirs`；supervisor 对 per-request-cgi 补 `/tmp` `/var/tmp` `/var/log` `/run`。

验证：

- 定向：boot_plan + auto_profile 63 passed；protocol 43 passed；plan/multi-step/quoted 67 passed, 4 skipped；
  intake/rehost/reproduce 32 passed, 1 skipped；generic_daemon 39 passed；包装器在 WSL `cc -Wall -Werror`
  编译通过，CGI 调用写出退出行、daemon 调用不写。
- 全量回归（本版本部署后一次）：WSL 安装目录 `python -m pytest -q` → **1376 passed, 3 skipped**（689 s）。
- 真实一条龙（WSL 安装目录作为 cwd）：`repair rehost` → `ready_for_repair_run`；`repair doctor` → `ready`；
  PoC 验证 → `fatal_exit`，`confirmed: true`，退出账本 `cgi / SIGSEGV / pid 38 /
  source: qemu-wrapper CGI child wait status`，lighttpd 日志 `child signaled: 11`。
- PoC 长度实测：200 字节 `Primary` 崩；400/600/1000/2000/4000 不崩。

未验证：

- `repair run` 未执行（未授权模型调用）；定位、修复、`validated_candidate`、独立 verify 均无证据。
- 当时的通用 HNAP session 登录能力尚未接入；2026-12-02 已补路由与 challenge-response 执行契约，但 1960 的厂商认证状态仍未初始化，PoC 只证明溢出而非认证绕过。
- 补丁版 qemu 对其它 MIPS 固件的行为未回归；supervisor 只在探针确认模拟生效时使用它。
- 报告 `target_exit` 记录里 lighttpd 的 `sha256` 字段取的是 patch target（`prog.cgi`）的 digest，
  是报告标签瑕疵，不影响归因（归因用 `program` + `lifecycle` + `actual_pid`）。待修。

## 2026-11-28 DIR-3060 / CVE-2021-28144 一条龙（未完成，阻断在运行时）

已实现（均为通用逻辑）：

- 内置 `shrs` 提取后端，级联 `shrs -> firmae -> greenhouse -> firmwell`；
- boot-plan 的 `bin/lighttpd` 目标、lighttpd CGI/FastCGI 映射、厂商配置启动、
  `runtime_dirs` 收集、会话副本的 TLS/IPv6/重复 socket 处理。

定向测试：WSL venv 上 boot-plan + triage + intake + doctor 73 passed，
auto_profile 38 passed，shrs/firmwell/intake 40 passed；本版本部署后全量回归
一次 1350 passed, 3 skipped（在 shrs 首次部署后执行，后续小修只跑定向）。

真实验证（WSL 固定安装目录，`repair rehost`）：

- `shrs` 对 `DIR-3060_RevA_Firmware111B01.bin` 2.7 秒完成解包，三个 SHA512 全部
  通过，rootfs 1643 文件 / 263 符号链接，与数据集记录一致；FirmAE 报
  `artifact export failed`，Greenhouse 报 `rehost_failed`，Firmwell 的 FACT 容器
  挂起（CPU 0%）。
- intake、boot-plan 通过：`bin/lighttpd` 以厂商配置 + `-m /etc_ro/lighttpd/lib/` 启动，
  `bin/prog.cgi` 绑定为 per-request CGI（`served_by = bin/lighttpd`）。
- lighttpd 真实启动、绑定 80、加载 `mod_fastcgi`，经 `unix:/var/prog.fcgi.socket-0`
  拉起 `prog.fcgi -> /bin/prog.cgi`。
- 阻断：`prog.cgi` 启动即 SIGBUS。用 `LD_PRELOAD` 逐库定位到唯一肇事的
  `libapson_nbapi.so`；`qemu -d cpu,in_asm` 显示故障在 uClibc `_dl_parse_relocation_information`
  的 `sw v0,0(t0)`，目标 `lib+0x296de`（2 字节对齐，位于 `.bss` 对象 `clt_act`）。
  该库 `.got` 0x314 字节 = 197 条目，而 `DT_MIPS_GOTSYM(0x4c)+DT_MIPS_SYMTABNO(252)`
  要求 328 条目；所有 `-cpu` 型号（24Kf/34Kf/74Kf/4KEc/XBurstR1）结果相同。
- 未调用模型，未运行 `repair run`，未产生 PoC 复现结论。

## 2026-11-28 DCS-935L / CVE-2026-13545 真实闭环成功

已实现（均为控制器通用逻辑，不含设备名/函数名/地址白名单）：

- 自动接入：`boot_plan._httpd_cgi_map` 识别 httpd 二进制内内置的 `runcgi` +
  `/<name>/` 前缀表，把 `cgi-bin/<name>/` 下的 ELF 绑定到常驻 httpd；
- 静态分析：`call_arguments` 的 `same_buffer` 按同一 `$sp+offset` 把栈缓冲区重载
  识别为 `call_output_buffer`；`recent_calls` 回看最近 8 次调用；调用后失效的
  寄存器不再跨调用保留 `caller_argument`；
- 门禁：`request_owned` 接受 producer 参数链中含 `caller_argument`；
- 植入：`_plan_appended_placement` 把植入区抬到 `mapped_end` 之后的下一个 64 KiB 页；
- trampoline：拦截分支返回 `$v0=$v1=0`。

定向测试：WSL 上 arch/implant/boot_plan 139 passed，implant/arch 114 passed，
soap/boot_plan 44 passed；Windows 上 loop 59 passed（errors 为既有 AF_UNIX 限制）。
未运行全量回归。

真实 run `20261128-184612-f2a6ebc3`（FirmAE 接入，`native-proot-mips32be`）：

- 固件 `DCS-935L_A1_FW_1.10.01_20161128_r4156.bin`，SHA256
  `4e27027de45b7d9715cdcae454c1598c95489f41365fa758685e05ca35bf1b06`；目标
  `setconf.cgi` baseline SHA256
  `0d28c18ebac72d6a4456219d2464f61b5d389aad95777f1a9bde7440919a6c65`。
- PoC：两条未认证表单 POST `/localrecording/setconf.cgi`，合法表单 `UID=1`
  marker 不存在，`UID=1;>Q;#` 创建 `/web/Q`；两条都返回 HTTP 200。
- 309.11 秒，9 次模型调用（定位 6 / 生成测试 2 / 修复 1），3 个定位轮次，
  1 轮修复。模型查询：`ascii_search("/mydlink/localrec")`、`function_calls(0x00400e40,
  contains=popen)`、`register_patch_site(0x00400f10)`、`call_arguments(0x00400f10)`。
- 补丁：site `0x00400f10`，wrapper 守 `$a0`（`sprintf` 拼好的完整命令串），
  黑名单 `; & | > < \` $ ( ) \\ " '` 换行回车，良性返回 0 保留原 `popen`，否则
  返回 1 跳过 `popen`；植入区 `0x00424990`，624 字节；候选 SHA256
  `abf28f7dae7a0bee87d149ba3529c3929bbd964e589b2caccf42caa57e3eac49`。
- 结果：`validated_candidate`；fixed checks 1/1、replay 稳定、轮内测试 2/2、
  最终验证 3/3 通过；独立 `repair verify` 回滚 baseline、复现原漏洞、重部署候选、
  3/3 测试通过，结论 `verified`，无清理警告。
- 前三次真实 run 失败：`20261128-160313-63d585d1` `localization_output_invalid`
  （门禁不认 producer 参数链），`20261128-161001-594dfdd9` 和
  `20261128-161604-029cd4d9` `localization_failed`（wrapper 守 `$a3`；候选 ELF
  因植入区与 `.data` 同页而启动即崩）。修复后归档 run 一轮通过。

已验证：上述 run 和独立 verify 的结论限于声明的未认证表单 POST、一个良性控制请求和
一个只差一位数字的 holdout（`UID=2`）；命令注入的验收对象是 marker 文件；per-request
CGI 不提供 PC/RA。

未验证：已认证路径、HTTPS、其他 CGI、其他 935L 版本、物理硬件。

## 2026-11-28 DIR-865L / CVE-2018-6530 真实闭环成功

已实现（均为控制器通用逻辑，不含设备名/函数名/地址白名单）：

- 隧道端口路由：`http_tunnel.framed_delivery` 原误调 `connect()`，所有非 80
  请求被送到 80 端口；改为 `connect_upstream()`，raw 会话下请求声明非 80
  端口时自动走 framed envelope；
- 新协议驱动 `http-ascii-soap-multi-port`：49152 端口 SOAP POST，`SOAPAction`
  + XML body + 查询串；`validate_steps` / `validate_tests` / `tests_prompt` /
  reproduce / verify / loop 的 marker 路径全部按 plan 自身协议分派；
- 通用 daemon 启动链：rootfs `tmp -> var/tmp` 链接物化为目录、xmldb socket
  等长补丁、`Export { * }`、UPNP.LAN-1 服务先决条件与 runtime seed、readiness
  只看 readiness 端口的 Server 块、per-request-cgi profile；
- 命令注入门禁：`call_arguments` 含请求拥有参数即以 `marker_argument_flow`
  接受；控制器在普通注册路径主动 seed `call_arguments`；
- `generate-tests`：允许 `http-ascii-soap-multi-port` 与 SOAP steps 示例；
  reproduce 实测 `http_status` 进入 prompt 并说明以 baseline 为准；纯
  `marker_absent` 的 pass 测试允许声明顶层 marker；pass 测试的 marker 和顶层
  `response.statuses` 真正传到 `execute_steps`（新增 `final_statuses`）；
- **静态分析器 caller-saved 失效**：`call_arguments` 每个调用完成后把未被
  延迟槽重写的 caller-saved 寄存器标为 `clobbered_by_call`（保留
  `previous`）；调用者重载的 `$a0` 与上一调用 `$a0` 同一常量地址时标为
  `call_output_buffer` 并附 producer 参数链；`_binding_request_strings` /
  `_binding_from_confirmed_input` / `_marker_site_evidence_eligibility` 同步识别。

定向测试（未跑全量回归）：

- Windows：`test_firmware_soap_multi_port.py` + `test_firmware_plan.py` +
  `test_firmware_http_multi_step.py` 48 passed；`test_firmware_loop.py -k
  "marker or soap or sink or registration or caller_argument or capacity or
  argument"` 79 passed（24 errors 为 Windows 无 `AF_UNIX` 的既有 fixture 问题）；
- WSL 源码：`test_firmware_arch.py` + `test_arch_registry.py` +
  `test_firmware_implant.py` 122 passed（含新增
  `test_call_arguments_mark_stale_registers_and_output_buffer`）；
- WSL 部署后定向：108 passed。

真实 run：`20261128-143723-28f8bbce`，`validated_candidate`，1007.088 秒，6 次
模型调用（localize 4 / generate-tests 1 / repair 1），4 个定位轮次后 **1 轮
修复**；fixed checks 1/1、replay 稳定、轮内测试 2/2、最终验证 3/3 通过。
补丁点 `0x00416208`（wrapper，植入区 `0x00432630`，判定函数 `0x00432790`，
484 字节），候选 SHA256
`2dcf0aaa77b12301fdc36277e6c06623662645b1ce927b608dc03a95fd20b3e3`。

独立 `repair verify --run`：回滚 baseline、复现原漏洞（marker 再次出现）、
候选重部署、fixed check、replay 和 3/3 测试全部通过，结论 `verified`，无
cleanup warning。

前一次真实 run `20261128-140950-76b385f3` 也达到 `validated_candidate` /
`verified`，但用了两轮：第一轮 wrapper 守 `$a3`（`sprintf` 后已失效），marker
仍被创建；relocalize 后第二轮守 `$a0` 才通过。分析器修复后归档 run 一轮通过。
更早四次失败：`20261128-132147` localization_output_invalid（门禁强制 URL
字面量链）；`20261128-133613` localization_failed（模型未查 call_arguments）；
`20261128-134941` contract_information_required（协议写死）；
`20261128-135712-8f1fe5dc` contract_information_required（baseline 500 与格式
校验互锁）。

归档：

- 团队案例 `cases/dlink/dir-865l-a1-1.00b24/cve-2018-6530/` 已同步案例卡、
  声明式 PoC、候选/来源摘要、生成测试摘要、run 摘要和独立 verify 摘要；
- `docs/SUPPORTED_FIRMWARE.md` 更新为 10 个真实闭环；
- `docs/DATASET_TEST_PLAN.md` 将 `05_DIR-865L` / CVE-2018-6530 标记为
  `completed`，下一个目标为 `22_DCS-935L` / CVE-2026-13545。

边界：

- 结论只覆盖受控 PRoot/QEMU 中的该固件样本、`htdocs/cgibin`、MIPS32LE o32、
  49152 端口 SOAP POST 和声明的 `?service=` 注入请求；
- 良性 SOAP 请求在 baseline 和候选上都返回 HTTP 500，状态码不是本案例的判据；
- 独立 holdout 与回归请求字节相同，是重复观测；
- `call_output_buffer` 只识别“重载与上一调用 `$a0` 相同常量地址”，栈缓冲区
  重载尚未覆盖；
- 不证明其他 UPnP 服务、已认证路径、其他端口、其他 DIR-865L 版本或物理硬件可用。

## 2026-11-25 DCS-960L / CVE-2024-48168 真实闭环成功

已实现（均为控制器通用逻辑，不含设备名/函数名/地址白名单）：

- Python PoC 的权威计划加载：JSON 解析失败且源码含 `build_plan` 时，用
  importlib 加载 PoC 文件取 `build_plan()`，走同一 `validate_plan`；
- 跨调用者栈容量：`call_arguments` 折叠 `register_offset($sp)+常量`；destination
  为 `caller_argument` 且 callee 恰有一个直接调用者时回溯一层，在调用者帧算
  容量并报告 `via_caller`；prologue 支持 `lui/ori($zero)` 常量 + `subu` 累加帧；
- XML 元素名异常字段：元素名 ≥128 字节作为 `xml element name` 异常字段，父元素
  作为中性种子；
- nomination lock：结论被 marker gate 拒绝时释放 `nomination_locked` /
  `conclusion_pending`；
- registration recovery 与 handler coverage 互锁：`_registration_recovery_gate`
  放行 handler coverage 明确要求的 `function_calls`；
- runtime sink probe：localize 首轮不再对 `fatal_exit` 预探，延迟到模型
  `function_calls` 实际看到 redirectable copy sink 且与候选有交集后再探；
  HNAP 调用 `allow_fault_absent=True`，「已送达未崩溃」分类为 `dominating`；
- 全局 `triage:` 配置：WSL 与 D 盘 `config.yaml` 补齐 firmae/greenhouse/firmwell
  的 `enabled/executable/work_root`（安装配置，不入 Git）。

定向测试（WSL 固定安装目录，未跑全量回归）：

- `tests/test_firmware_loop.py -k "conclusion_rejected_by_handler_gate or
  marker_gate_rejects_bypass or handler_coverage or sink_probe or runtime_sink or
  fatal_copy or xml_element or authoritative_poc or registration_recovery or
  deferred"`：34 passed；
- `tests/test_firmware_arch.py -k "caller or capacity or stack_destination or
  prologue or subu"`：7 passed。

真实 run：`20261125-174230-05fbc870`，`validated_candidate`，822.701 秒，7 次模型
调用（localize 3 / generate-tests 3 / repair 1），3 个定位轮次后 1 轮修复；
fixed checks 1/1、replay 稳定、轮内测试 2/2、最终验证 3/3 通过。补丁点
`0x00402324`（wrapper，植入区 `0x00431a48`，wrapper 入口 `0x00431ae4`，284 字节），容量 716 字节，候选
SHA256 `b60ef115836f8ede5c7f6d89c4b3dd5d078685c69087a90e0bc19a9b27a181ad`。

独立 `repair verify --run`：回滚 baseline、复现原漏洞、候选重部署、fixed check、
replay 和 3/3 测试全部通过，结论 `verified`，无 cleanup warning。

前三次真实 run 失败原因：`20261125-164213-34801d9f` reproduction_failed（PoC
转录缩水）；`20261125-164845-77c38097` localization_failed（容量
not_established）；`20261125-170912-b4c9c626` localization_failed（nomination
lock 死锁，20 次相同结论被拒）。

归档：

- 团队案例 `cases/dlink/dcs-960l-a1-1.09b02/cve-2024-48168/` 已同步案例卡、
  声明式 PoC、guard/capacity 摘要、生成测试摘要、run 摘要和独立 verify 摘要；
- `docs/SUPPORTED_FIRMWARE.md` 更新为 9 个真实闭环；
- `docs/DATASET_TEST_PLAN.md` 将 `21_DCS-960L` / CVE-2024-48168 标记为
  `completed`。

边界：

- 结论只覆盖受控 PRoot/QEMU 中的该固件样本、`hnap_service`、MIPS32BE o32、
  80 端口未认证 HNAP 请求 `soap:Body` 子元素元素名输入和已声明的三项测试；
- guard 不处理 `ixmlNode_getLocalName` 返回空指针的情况（与原代码一致）；
- 生成测试中的 independent holdout 与 regression 请求字节相同，是重复观测；
- 跨调用者容量解析只在 callee 恰有一个直接调用者时生效；多调用者情况仍为
  `not_established`；
- 不证明其他 HNAP 动作、已认证路径、其他 DCS 型号或物理硬件已验证。
## 2026-11-25 DCS-960L / CVE-2024-44589 真实闭环成功

已实现：

- 请求字段 input lookup 改为按数据形状识别（被调用函数接收已确认字段字面量），
  不再依赖 `getenv` / `get_cgi` 等函数名白名单；HNAP 的
  `ixmlGetElementValueByTag(doc, "Action")` 因此能进入来源证明；
- `argument_flow` 的历史裁剪保留 `arguments`、`wrapper_guard_evidence`、
  `input_lookup_sites` 和容量；账本是语义拒绝门禁的读取源，裁剪丢键会静默
  关闭同 site wrapper 回退；
- 修复提案把 `argument_flow` 的来源类别、容量和 guard 证据挂到选定 site，
  并向模型说明控制器实测的触发字段长度（本例 84,600 字节）与基线长度；
- `_crash_distinctive_requests` 支持 XML body `<tag>text</tag>` 叶子元素，
  声明式 SOAP 请求无 method/path 时按 protocol + SOAPAction 归组；
- runtime sink probe 对已探过的 site 不重探，且优先探模型已查过的 sink；
- 修复 `tests.py` 复现断言失配分支的 `KeyError: 'baseline_source'`。

定向验证（WSL Ubuntu 24.04 固定 venv）：

- 架构集合：55 passed，1 skipped；
- loop 受影响集合：41 passed；
- query / gort / evidence audit / arch / registry：130 passed，1 skipped；
- implant proposal / candidate payload：9 passed；
- 本版本在版本号未变更时未重复全量回归。

真实模型结果：

- 用户批准外发 DCS 固件证据、PoC 和分析数据后执行 run
  `20261125-151724-a6329abc`；
- FirmAE intake + auto profile 绑定 `web/cgi-bin/hnap/hnap_service`；baseline
  SHA256 `ae932e738c46846d5faaf010464a6bfe0a7b2f8cf9cf33bb1571f5530baef903`；
- `GetDeviceSettings` 控制请求返回 200；`Login` SOAPAction 与 84,600 字节
  `<Action>` 元素触发目标身份绑定 `SIGSEGV`（per-request CGI，无 PC/RA）；
- 模型用 4 个定位轮次注册 fresh site `0x00404154`
  （`strcpy($sp+116, ixmlGetElementValueByTag(doc, "Action"))`，
  split-t9-jalr）。第 1 轮直接注册被控制器拒绝（site 尚无确认的
  request-source lookup），模型补 `argument_flow` 后第 3 轮注册通过；
  `argument_flow` 证明来源类别 direct、destination stack
  offset 116、next stack store offset 32712、capacity 32,596 字节；
- wrapper 只读扫描 source 最多 32,596 字节，有终止符返回 0 并保留原
  `strcpy`，无终止符返回 1 并跳过写入；guard 自身零写内存；candidate
  SHA256
  `aa5febfca2cd8fdf36cc020ae4647d652e0f02a7c8f395a6771f0866d11e1d34`；
- run 结果 `validated_candidate`（`final-verification:complete`），1092.597
  秒，9 次模型调用，1 个修复轮；
  fixed checks 1/1、replay 稳定、轮内测试 2/2、最终验证 3/3 通过。

独立验证：

- `repair verify --run` 结果 `verified`；
- 回滚恢复 baseline SHA 并通过 fixed check；baseline 原漏洞复现
  `reproduction_confirmed=true`（SIGSEGV，`intentional=false`）；
- 候选重部署后 fixed check、replay 和
  `reg-hnap-getdevicesettings`、`vuln-login-action-overflow`、
  `indep-hnap1-root-get` 三项测试全部通过，触发请求返回 HTTP 200；
- cleanup 完成，无 warning。

归档：

- 团队案例 `cases/dlink/dcs-960l-a1-1.09b02/cve-2024-44589/` 已同步案例卡、
  声明式 PoC、guard/capacity 摘要、生成测试摘要、run 摘要和独立 verify 摘要；
- `docs/SUPPORTED_FIRMWARE.md` 更新为 8 个真实闭环；
- `docs/DATASET_TEST_PLAN.md` 将 `21_DCS-960L` / CVE-2024-44589 标记为
  `completed`，下一个目标为同固件的 CVE-2024-48168。

边界：

- 结论只覆盖受控 PRoot/QEMU 中的该固件样本、`hnap_service`、MIPS32BE o32、
  80 端口未认证 HNAP `Login` 请求 `<Action>` 输入和已声明的三项测试；
- 不证明其他 HNAP 动作、已认证路径、CVE-2024-48168、其他 DCS 型号或物理
  硬件已验证；
- 同一 run 中 runtime sink probe 探测了 6 个分发器区域 sink：`0x00402324`
  `strcpy` inconclusive，五个 `snprintf` 为 `path_relevant_non_dominating`，
  均未指向真实位点；本例定位依赖请求来源与静态容量，不依赖 sink probe。
  随后的 patch-site probe 在 `0x00404154` 上 marker 命中（`outcome=hit`），
  证实该位点在触发路径上。

## 2026-11-18 DCS-5020L / CVE-2019-10999 真实闭环成功

已实现：

- stack destination capacity 从整个剩余 frame 收敛到 destination 与下一个更高栈
  保存槽之间的边界；`call_arguments()` 直接携带该 capacity；
- `FirmwareWorkflow.event()` 支持结构化详情，不再把 `context_collected` 误当
  位置参数；
- generic daemon 每次 `start_target()` 都关闭旧 isolated HTTP tunnel、删除
  `http.sock` 并重建，restart / replace 后不再复用旧 target transport。

定向验证：

- WSL Ubuntu 24.04 固定 venv 架构集合：6 passed；
- workflow 受影响集合：2 passed；
- generic daemon restart / rebuild tunnel：1 passed；
- `py_compile` 和 `git diff --check` 通过；
- 本版本在版本号未变更时未重复全量回归。

真实模型结果：

- 用户批准外发 DCS 固件证据、PoC 和分析数据后执行 run
  `20261118-212916-c82bbbec`；
- FirmAE intake + auto profile 绑定 `bin/alphapd`；baseline SHA256
  `3c989fb67804e02e72de358d90b7604dad38b5b83f9790494907606cb27ca81e`；
- 认证 `GET /wireless.htm` 控制请求返回 200；认证
  `GET /wireless.htm?WEPEncryption=<64 A>` 在渲染回调触发目标身份绑定
  `SIGSEGV`；
- 模型经过 9 个定位轮次后注册 fresh site `0x00444538`
  （`strcpy(sp+24, WEPEncryption)`，split-t9-jalr，redirect `0x00444540`）；evidence
  `e52/e51/e54` 证明 destination stack offset 24、next stack store offset 40、
  capacity 16 字节；
- wrapper 只读扫描 source 前 16 字节，有终止符返回 0 并保留原 `strcpy`，无终止符
  返回非 0 并跳过写入；guard 自身零写内存；candidate SHA256
  `4be6bf1a4092f87bfc35d502057045f713f7e8f54c911e669f42195349fe1804`；
- run 结果 `validated_candidate`（`final-verification:complete`），464.133 秒，
  12 次模型调用，1 个修复轮；
  fixed checks 1/1、replay 稳定、轮内测试 2/2 通过。

独立验证：

- `repair verify --run` 结果 `verified`；
- 回滚恢复 baseline SHA 并通过 fixed check；baseline 原漏洞复现
  `reproduction_confirmed=true`；
- 候选重部署后 fixed check、replay 和
  `reg-wireless-page-loads`、`vuln-wepencryption-overflow`、
  `indep-short-wep-value` 三项测试全部通过；
- cleanup 完成，无 warning；run 结束后无遗留 DCS / QEMU / proot / generic daemon
  进程。

归档：

- 团队案例 `cases/dlink/dcs-5020l-a1-1.15b12/cve-2019-10999/` 已同步案例卡、PoC
  契约、guard/capacity 摘要、生成测试摘要、run 摘要和独立 verify 摘要；
- `docs/SUPPORTED_FIRMWARE.md` 更新为 7 个真实闭环；
- `docs/DATASET_TEST_PLAN.md` 将 `15_DCS-5020L` / CVE-2019-10999 标记为
  `completed`。

边界：

- 结论只覆盖受控 PRoot/QEMU 中的该固件样本、`bin/alphapd`、MIPS32LE o32、80 端口
  认证 GET `WEPEncryption` 查询参数输入和声明的 3 项独立测试；
- 不证明 shellcode / 返回地址利用、HTTPS、其他 DCS 型号、其他固件版本或物理硬件
  可用；
- wrapper 只守卫已证明的 `0x00444538` 复制点，不声明 alphapd 其他复制点已加固。

归档核对（2026-11-24）：

- WSL `Ubuntu-24.04` 入口可用；此前“无发行版”是沙箱内调用被拦截造成的误判，
  提权调用后正常；
- 逐项复核真实 run 的 `final/report.json`、`rounds/001/proposal.json`、
  `patch-record.json`、`final-verify/rollback` 与 `final-verify/redeploy`：site
  `4474168` / `0x00444538`、redirect `0x00444540`、implant `0x004f00c0` / 296 字节、
  candidate SHA、464.133 秒、12 次模型调用与归档一致；
- 修正了首轮归档中的两处错误：PoC 是认证 GET 查询参数（64 字节 `A`），不是
  `POST /setform/setSystemWireless` 的 2040 字节表单写入；site 十进制应为
  `4474168`。案例卡、PoC、模板和全部引用该 CVE 的文档已同步修正；
- run 结束后无遗留 `qemu` / `proot` / `generic_daemon` / `alphapd` 进程。

## 2026-11-18 DCS ELF 分析热点与手动中断 run 审计

两次 run `20261118-145143-9a6733e2`、`20261118-151717-71176b8b` 均为用户手动
停止的中断任务，不能作为成功或最终失败结论。中断前的热点定位显示：

- 旧 `ElfAnalysis.load_segments()` 每次 `bytes_at()` / `read_word()` 都重新执行
  `elf.iter_segments()`；pyelftools 重建 `PT_DYNAMIC` segment 时又会反复解析
  dynamic section。cProfile 记录约 81 万次 byte/read 调用，真实 DCS ELF 上仅第一层
  candidate 构建即占用约 75 秒 CPU；
- `_split_redirect_blocker()` 对约 1.1 万个 branch targets 逐候选排序，额外消耗数秒；
- 固定安装目录仍是旧代码。若从 `/tmp/profile_build.py` 直接执行，editable
  安装会加载固定目录旧代码；只有显式 `PYTHONPATH=/mnt/d/IoT` 才加载当前源码。
  此前 75 秒与 0.25 秒两个相互矛盾的结论即来自该路径差异。

本轮修复：

- `ElfAnalysis` 缓存 pyelftools segment 对象与归一化后的 `PT_LOAD` 映射；
- `_gp_value()` 的 `PT_DYNAMIC` 兜底遍历复用同一 segment 缓存；
- `_split_redirect_blocker()` 改为 `{jalr, jalr+4, jalr-4}` 的 set membership；
- 删除迁移过程中误留下的第一个 `indirect_call_at()` 死定义，保留包含
  `preserved_delay_hex` / `replayed_delay_hex` / `replayed_gap_hex` 的完整实现。

当前源码验证：

- 真实 DCS `alphapd` SHA256
  `3c989fb67804e02e72de358d90b7604dad38b5b83f9790494907606cb27ca81e`；
- WSL 当前源码执行第一层 candidate 构建：`0.60s`，CPU `85%`；
- cProfile 复测：`1.569s`，剩余主体为一次性 indirect-call 扫描和约 79 万次
  `read_word`，无重复 dynamic section 解析热点；
- candidate SHA256 保持
  `6f20e8bd72b93a7997acb81d9728ab4775f89589be5158331216963a562af945`；
- WSL 定向架构与植入集合：**103 passed, 1 skipped**。Windows 同集合中 7 个
  失败为本机缺少 `clang` 的既有工具链用例，不能作为产品回归结论；
- `py_compile` 与 `git diff --check` 通过。

部署与验证：

- 最终包 SHA256
  `5b96ee8b5a736190719babc9be0396dde6971a385dc9edd8f10c1f81fb6357b0`；
- 已按固定路径部署到 `/home/lumu/tools/project-vuln-repair/`，旧程序备份到
  `/home/lumu/tools/project-vuln-repair-backup-20261118-current/`；
- `pip install -e '.[dev]'`、`pip check`、版本 `0.3.3` 与模块加载路径检查通过；
- 本部署版本唯一一次部署后全量回归：**1251 passed, 3 skipped**。26 个 warning
  均为 pytest 清理临时 rootfs 时的 `Directory not empty` 噪声，未造成测试失败；
- `repair doctor --config .../case.generated.yaml` 返回 `ready`，确认加载固定
  安装路径的 0.3.3、`native-proot-mips32le`、协议与 API key 均有效。

真实 GLM-5.3 结果：

- 用户明确批准外发 DCS 固件证据、PoC 与分析数据后，run
  `20261118-171857-be237471` 完整执行 **295.805 秒**、16 次模型调用；
- PoC 分析、baseline 触发 SIGSEGV、fresh site 注册和三个候选位点的三层
  runtime probe 均完成；
- `0x004286c0`、`0x00429694`、`0x00421c74` 三层候选的控制请求均为 200，
  无执行失败步骤；marker 均缺失，触发请求仍保持 SIGSEGV，因此三个位点均归为
  `not_observed`，证明它们不在本次崩溃前的实际执行路径上；
- 第 14 轮模型自行输出 `localization_failed`，说明缺少 crash PC/debug context
  与确认污点链；第 15 轮最终提名又重复已被拒绝的 `0x00421c74`，控制器按
  `previously_semantically_rejected_site` 终止；
- 最终状态 `localization_failed`，未进入生成测试或修复轮次，不能执行独立
  candidate verify，也不能声称修复成功；
- run 结束后未残留 `repair run`、QEMU、proot 或 generic daemon 进程。

## 2026-11-17 DCS 定位循环与通用 daemon 取证修复

真实失败输入：

- DCS-5020L A1 1.15b12 / CVE-2019-10999 baseline 可复现：触发请求后目标
  SIGSEGV，`fault_confirmed`；
- run `20261117-210806-f2965b26` 中生成案例把 patch-site probe 预算写成 2，
  `0x00421c74` 只得到 `probe_limit_reached` synthetic 记录；
- 将案例预算临时调为 3 后，run `20261117-212606-46c58cee` 证明
  `0x004286c0` 与 `0x00421c74` 是真实 `not_observed`，随后模型又重复提名
  `0x004286c0`，最终 `localization_failed`。

本轮修复：

- generic daemon 的 CPU fault log 与 gdbstub 默认关闭；正常 repair session
  保持轻量运行，取证必须由显式诊断配置启用；
- gdbstub 启动握手改为主动发送 `?` 并等待初始 stop，不再等待 QEMU 不会主动
  发出的 greeting；
- gdb 寄存器按目标架构端序解码，`mips32le` 不再被误读为大端；
- readiness 不再用“gdb 模式即视为已监听”的临时逻辑，必须看到 namespace
  TCP LISTEN，并继续执行 HTTP readiness 探测；
- 同一个已被 runtime/语义拒绝的精确位点第二次提名时，定位阶段立即以
  `repeated_rejected_patch_site` 终止，报告列出累计拒绝地址，不再继续消耗
  模型预算；
- supervisor 停止时同时关闭 gdb socket，避免诊断连接跨 restart 泄漏；
- `unshare` 参数构造固定包含 user/net/pid/mount namespace；gdbstub 与目标
  同处隔离网络，不需要取消网络隔离，消除原先按下标删参数的脆弱逻辑；
- 真实 run 暴露 DCS ELF 符号/重定位映射在每个候选调用点重复重扫，导致本地
  static inventory 长时间高 CPU；已为两个映射建立分析实例级缓存，并在
  `tests/test_firmware_arch.py` 增加回归。

定向验证：

- Windows 本机：auto profile/generic daemon/rehost launcher/rejected nomination
  相关集合 **24 passed, 2 skipped**；两个 skip 为 Windows 缺 POSIX 能力；
- `py_compile` 与 scoped `git diff --check` 通过。

仍未验证：

- gdbstub 诊断 replay 尚未在真实 DCS 崩溃上取得 PC/RA 现场，不能声称
  crash-context 能力已闭环；
- 本轮修复后未调用真实 GLM-5.3，未执行 DCS `repair run`，未运行全量回归；
- 正式 0.3.3 ZIP 尚未因本轮代码变化重新打包部署。

## 当前范围

0.3.2 收录 0.3.1 之后围绕 DIR-825 B1 2.09EU / CVE-2025-10666 的状态崩溃恢复、调用证据、启发式定位和真实修复闭环，并在发布收尾阶段加入 FirmAE → Greenhouse → Firmwell 的受控 rehost 选择链。原始 run 报告保留当时开发构建的版本字段；发布文档和当前包统一使用 0.3.2。

当前已完成真实端到端修复的固件/CVE 组合见 [docs/SUPPORTED_FIRMWARE.md](docs/SUPPORTED_FIRMWARE.md)。

## 2026-11-17 DCS 部署身份复审后的探针语义修正

最新真实 run 的部署身份链已经通过：patch-site probe 不再出现模糊 target hash
mismatch。后续定位失败暴露出另一层分类缺陷：候选阶段 fatal probe 因
`execute_steps` 不允许确认崩溃，被写成 `failed / target_exited`；controller 再把
marker 缺失归类为 `not_observed`，导致两个候选被提前退役，第三个候选又被默认
2 次探针预算拦截。

已实现修正：

- candidate 阶段默认仍禁止意外崩溃；诊断 probe 显式允许 `fatal_exit`，并要求
  PID、SHA、非 intentional 和致命信号归属一致；
- `fault_confirmed` 在所有多步 HTTP probe 中都视为成功步骤；
- 只有 confirmed trigger 加 control OK 且 marker 缺失才记录 `not_observed`，
  否则记录 `scenario_trigger_not_confirmed`，不退役候选；
- patch-site probe 默认预算从 2 调整为 3；
- runtime miss 后保留查询预算和 `runtime_feedback`，不再立即强制 registration-only；
- localization 每轮模型输出写入最终 `report.rounds`；
- 重复最终提名失败分类携带真实 stage category，不再统一误写为 marker-handler
  coverage。

已验证：

- `tests/test_firmware_http_multi_step.py`：**15 passed**；
- `tests/test_firmware_deployment_verification.py`：**7 passed**；
- WSL `tests/test_firmware_loop.py` 首跑：**292 passed, 4 failed**；失败全是旧
  proposal/prompt fixture 与新 probe fail-fast 合同不兼容，不是产品断言错误。
  改用 `_disable_runtime_hit_gate` 保持用例聚焦原合同后，这 4 个用例
  **4 passed, 292 deselected**；
- WSL `tests/test_firmware_http_multi_step.py` +
  `tests/test_firmware_deployment_verification.py`：**22 passed**；
- WSL `pip check`、版本 `0.3.3` 和实际模块加载路径检查通过；
- `py_compile` 与 scoped `git diff --check` 通过。

部署包最终 SHA256 以
`dist/project-vuln-repair-0.3.3.zip.sha256` 为准；已部署到
`/home/lumu/tools/project-vuln-repair/` 并保持固定路径。尚未验证：修正后未
重新调用真实 GLM-5.3，未执行真实 DCS run；下文旧真实 run 证据只对应当时包
版本，不代表本次修正后的端到端结果。

## 2026-11-13 DAP-1620 / CVE-2025-2620 真实闭环与 0.3.3 发布审计

真实修复闭环已完成：

- run `20261113-192239-03921eec` 状态 `validated_candidate`，351.355 秒，12 次模型调用，
  1 轮修复；
- 修复目标是 DAP-1620 `sbin/lighttpd` 加载的 `lib/mod_graph_auth.so`，位点
  `0x00002364`；
- baseline SHA256
  `5756631204cd150c6962316a9df603bdf4530dba374300c77e0fc58ca2af8ffb`；
- candidate SHA256
  `8b0718acbe0e2e28a174ff8ca540827dce3cfa79de393714c1fd138152894962`；
- 独立 `repair verify --run` 完成 rollback、baseline 复现、candidate 重部署、fixed
  check、replay 和 3/3 测试，结论 `verified`；
- 团队案例已归档到 `cases/dlink/dap-1620-a1-1.03b08/cve-2025-2620/`。

0.3.3 回归收敛与部署审计：

- 第一轮修复后重新打包并部署到固定安装路径；`pip install -e '.[dev]'`、
  `pip check`、版本 `0.3.3` 和模块加载路径检查通过。
- 该部署包执行一次全量回归，结果 **1213 passed, 3 skipped, 1 failed**。唯一失败
  `test_invalid_optional_batch_still_reaches_independent_evaluation` 最终仍得到
  `validated_candidate`，但多消耗一轮；不是模型或固件运行失败。
- 失败根因已确认：项目自带的 `make check` 在源文件 mtime 轻微超前时重编
  `app`，且没有继承控制器的 ASan `CFLAGS/CXXFLAGS/LDFLAGS`，把已构建的 ASan
  产物替换成普通产物。生成测试绑定层正确拒绝该替换，旧流程把问题延迟到
  `generated_test_failed` 并触发第二轮修复。
- 修复内容：
  - compact length recovery 失败后保留 compact payload；违反恢复合同的显式
    `localization_failed` 按 localization conclusion 合同错误处理，不再落入
    no-progress 循环；
  - `run_existing()` 继承与构建一致的 sanitizer flags，并在每个项目测试后校验
    build artifacts；任何替换立即归类 `integrity_failed`；
  - 生成测试消费同一轮 build artifacts，绑定层对哈希一致的产物复用构建期 ELF
    证据，不再重复解析引入第二失败面；
  - hash mismatch、fresh execution 和非 ASan runtime 门禁保持不变。
- 修复后验证：
  - `tests/test_firmware_loop.py` — **290 passed**；
  - 架构、植入、修复模板、诊断查询与 GO-RT 相关集合 —
    **163 passed, 2 skipped**；
  - `tests/test_binding.py` 与 `tests/test_linux_integration.py` —
    **76 passed**；
  - `py_compile` 与 `git diff --check` 通过。
- 第一次最终包复测暴露 6 个测试替身兼容失败：fake build 可不返回 `artifacts`，
  fake execute 保持四参数调用合同。产品已改为仅在真实 build 账本存在时传入账本，
  并用 `env CFLAGS/CXXFLAGS/LDFLAGS` 前缀保持项目测试的 ASan 环境；
  10 个关键复现用例与受影响四文件集合 **190 passed**。
- 代码冻结候选包 SHA256
  `4b3ee7e3926f159652799ba724a09b5d5f41ba268f662aa6b7825f135647a097`
  部署到固定路径后，部署校验与最终全量回归通过：
  **1216 passed, 3 skipped**。3 个 skip 为环境能力缺失，不是失败。

已定位并修复的发布阻断：

- `redirect_words` 在非 PIC 分支也执行 PIC branch-range 检查，导致绝对 redirect
  误报 `position-independent redirect leaves branch range`；范围检查已移入 PIC 分支。
- structured effect 分支少追加一个 `branch_tables` 条目，使 `zip` 截断为空，
  `build_candidate` 返回空 implants；已补齐，synthetic direct-JAL/split-JALR
  定向测试恢复通过。
- canonical PIC wrapper 需要重放被 redirect 窗口取代的 delay；split-JALR 保留原 delay，
  不应重放。`_wrapper_source` 现按 call sequence 区分两条合同。
- controller 没有 recovered handler/eligible calls 时不再用
  `marker_handler_coverage_required` 阻断 fresh site 注册；后续仍保留 fresh
  registration、semantic gate 和 runtime verification。
- proposal runtime-probe 摘要对缺失 probe 不再访问 `None.get`；patch-site plan 缺失时
  显式归类为 preparation failure，不再抛 `AttributeError`。

当前状态：

- 0.3.3 程序代码和测试冻结。随后仅更新本验证文档并重新生成团队 ZIP；程序代码、
  测试和已执行的全量回归对象保持不变。最终分发 checksum 以
  `dist/project-vuln-repair-0.3.3.zip.sha256` 为准。

## 2026-11-13 DAP-1620 DSO 位置无关植入修复

问题：

- CVE-2025-2620 的 runtime sink probe 修改 `lib/mod_graph_auth.so` 后，目标在 HTTP readiness 前退出。受控 strace 显示 `open("/lib/mod_graph_auth.so")` 后立即 SIGSEGV。
- 该 DSO 是 ELF32 MIPS LE / `ET_DYN`，运行时加载基址约为 `0x2b819000`。早期候选按静态 ELF vaddr 安放 wrapper，并用绝对 JAL / LUI+ORI 跳转；启动期调用 `0x19d0` 时跳到未重定位地址，因此 SIGSEGV。
- 先前把 `e_phoff` 移到追加段、合成 `PT_PHDR`，或原地复用 `PT_REGINFO`，只处理了 loader 读取 header 表的位置问题；这些方案没有解决 `ET_DYN` 中绝对跳转依赖最终加载基址的问题，已被真实 loader 行为证伪。

修复：

- dynamic MIPS ELF（`ET_DYN`）改用位置无关植入：wrapper 安放在 first RX LOAD 后的虚拟地址空洞，策略为 `dynamic_first_load_tail`；扩展该 LOAD 的 `p_filesz` 和 `p_memsz` 覆盖新代码。
- `ET_DYN` 的调用点 redirect 和 wrapper 内部调用 `repair_entry` 都使用 PC-relative `BAL`，不再依赖运行时重定位后的绝对地址；植入编译采用 PIC，并支持 `R_MIPS_PC16` relocation。
- canonical `ET_DYN` 序列只替换前 8 字节 `lw $t9` / NOP 为 `BAL` / NOP，保留原 `jalr` 语义所需的 delay 作为 wrapper 决定放行原 sink 前的重放指令；skip 分支先恢复 `$v0/$v1` 再释放 wrapper 栈，避免读取已释放栈槽。
- PIC delay replay 拒绝改写 `$v0/$v1`、`$t9`、`$ra`、`$gp` 或 `$sp` 的不安全指令，保证诊断返回值和调用状态不被重放污染。
- 静态 `ET_EXEC` 目标保留原有迁移 program-header table 能力，避免破坏已支持的静态无 padding ELF。

定向验证：

- 结构测试覆盖静态 ET_EXEC fallback、DSO first-RX-LOAD-tail placement、canonical/split-call PC-relative redirect、delay replay 和 PIC wrapper 编译链路；runtime probe 分流相关检查覆盖 HNAP fatal、简单 GET fatal、协议能力选择、gate 重置和原始 localhost readiness。最终定向集合 **10 passed**；canonical 收口后最新定向集合 **6 passed**。
- 使用真实 DAP `0xe94` canonical `strcpy` 调用静态构建 PIC 候选：redirect 为 `350b110400000000`，自动改写 original GOT offset 为 `0x80f0`，placement 为 `dynamic_first_load_tail`。
- 部署后一次真实 run 曾从 `infrastructure_failed` 推进到 `localization_failed`：PIC probe 候选全部完成构建与回滚，没有再出现植入加载崩溃。该 run 暴露 fatal probe 分类缺陷——候选仍触发 SIGSEGV 的有效观测被误写成 inconclusive；已改为 `path_relevant_non_dominating`，并保留 completed 状态。canonical 收口和分类修复后定向集合 **9 passed**；这两个真实 run 都不是 `validated_candidate`。
- 第三次真实 run 证明分类修复生效：`0x00000e94` 与 `0x00001c94` 均为 `path_relevant_non_dominating`，`0x000019d0` / `0x00002364` 仍是无决定性 runtime 观测。定位死锁源于控制器同时要求“必须注册”和“先完成 handler sweep”；已增加受限 evidence-bound 注册路径：exact site 必须来自 `indirect_calls`、具有 established destination capacity 的 `argument_flow`，且未被语义拒绝或 runtime 排除。正反定向测试后集合 **10 passed**；仍未得到 `validated_candidate`。
- 第四次真实 run 进一步验证 evidence-bound 注册成功：模型注册 `0x00002364` 并生成 diagnostic patch-site probe；随后在简单 GET plan 为 null protocol 时 `_execute_patch_probe_plan` 读取 `plan["protocol"]` 触发 `KeyError`。已改为 `plan.get("protocol")` 并新增定向测试，最终相关集合 **11 passed**。
- 使用真实 DAP-1620 `mod_graph_auth.so` 构建 `0x19d0` readiness-gated probe candidate。
- 受控替换真实 rootfs 副本中的 DSO 后，`sbin/lighttpd` 正常加载并达到 HTTP ready；readiness gate 文件 ready 后存在。受控停止无孤儿进程。该验证没有调用模型，也没有修改正式案例结果。
- `py_compile` 与 scoped `git diff --check` 通过。

边界：

- 本节只证明 DSO 位置无关植入和受控加载验证；尚未用最终 PIC 候选执行新的真实 CVE-2025-2620 `repair run`，未执行全量回归。

## 2026-11-12 MIPS32LE 后端与自动接入验证

已实现：

- `mips32le` 加入封闭架构注册表，与 MIPS32BE 共享分析语义并显式区分 ELF 端序、指令解码、direct JAL / canonical JALR / split JALR 重定向、trampoline word 序列、implant 改写和验证链路。
- `compile_repair_object()` 按注册 backend 选择 `mipsel-linux-gnu` / `-EL` 编译目标；repair object 与目标 ELF 端序不匹配时拒绝。`build_candidate()` 从目标 ELF ident 选择端序。
- 注册 `native-proot-mips32le` 权威 runtime；loader 同时支持 ELF32 MIPS BE/LE，generic supervisor 按架构选择 `qemu-mips` / `qemu-mipsel`。
- 自动 profile 支持 `mips32le`。lighttpd 候选使用私有 `/tmp/lighttpd.conf` 受控最小配置，显式 `server.event-handler = "select"`，不执行厂商 init。
- `repair rehost` 的后端/intake 普通异常会写入 attempt 并继续级联；准备和 doctor 异常也会更新最终 `auto-rehost-workflow.json`。
- generic daemon readiness 改为直连 127.0.0.1 的原始 HTTP status 探测 + namespace TCP LISTEN 表检查，避免 Python proxy/urllib 行为和 PRoot/QEMU 下监听 fd 归属不稳定造成误判。
- 定位与修复提示按当前架构 backend 动态描述端序和 clang target/flags；MIPS32LE 不再接收 `mips-linux-gnu -EB` 合同。

定向验证：

- Ubuntu 24.04 WSL 开发环境（`/mnt/d/IoT` 源码 + 固定安装 `.venv`，仅用于开发定位，不称为部署测试）：
  - `tests/test_firmware_auto_profile.py tests/test_arch_registry.py tests/test_firmware_triage_firmwell.py tests/test_firmware_runtime_capabilities.py tests/test_firmware_doctor_capabilities.py tests/test_firmware_implant.py` — **107 passed**；
  - `tests/test_firmware_implant.py::test_mips32le_candidate_redirect_and_runtime` 使用真实 clang/lld 与 `qemu-mipsel`：原始合成 LE ELF 在目标调用处 SIGSEGV，两个 call-site 植入 bounded leaf 后进程正常退出码 43。
  - 最终定向集合（auto profile、架构注册、异常报告、CLI、runtime、doctor、implant）— **123 passed**。
- 真实 DAP-1620 A1 1.03b08 / Greenhouse run `triage-20261112-195052-4843`：
  - intake 状态 `intake_ready`；
  - 目标 `sbin/lighttpd`，SHA256 `071cf4d4a374055e225cfa42cc3f6d4673314ff54634aa2d854215d390c2f44c`；
  - ELF32 little-endian MIPS/o32，架构 `mips32le`；
  - auto profile 状态 `verified`，生成 `case.generated.yaml`；
  - `repair doctor` 返回 `ready`，runtime `native-proot-mips32le`，工具链和 API key 均可用。

边界：

- 2026-11-12 后续已完成手动 PoC boundary、真实 GLM 修复 run 与失败分析，见下一节。该节中的 doctor ready 不是修复成功证明。
- 未运行全量回归；本节验证来自开发源码和既有 Greenhouse triage 产物。

## 2026-11-12 DAP-1620 / CVE-2025-2621 真实链路失败分析

已执行：

- 手动 declarative PoC baseline：`uid` 长度 1–64 返回 HTTP 401 且目标存活；长度 80 触发 target Bus error；长度 104 及以上触发 target SIGSEGV；重启与 fixed check 均通过。
- 用户批准后执行一次真实 GLM-5.3 `repair run`，run `20261112-225719-4d942c68` 走完 PoC 分析、复现、定位、测试生成与 5 轮修复尝试，最终 **未生成 `validated_candidate`**，报告状态为 `integrity_failed`。
- 失败主因不是模型网络中断：最小 wrapper 也在植入阶段报 `No executable padding for all implants`；随后 relocalize 重复提交已被语义拒绝的 `0x00412814`，无效定位又被下一轮 `propose` 误报为完整性错误。

已修复并部署：

- 无空闲 `PT_NULL` 的 ELF 支持复制并扩展 program header table，再追加 RX `PT_LOAD`；追加区按首个 LOAD 基址与 `e_phoff` 保持 `AT_PHDR` 一致，避免 QEMU/uClibc loader 读取未映射地址。
- `request_source_dataflow("uid")` 支持有界协议别名，优先查找 `?uid=`、`&uid=`、`uid=`，并允许解析非 4 字节对齐的字段字面量；真实 DAP ELF 可恢复 `check_dws_cookie` 引用与内部 sink 列表。
- relocalize 失败后不再带着无效定位进入下一轮 proposal；重复语义拒绝位点会记录结构化 `site_already_semantically_rejected` 类别，终态归类为 `localization_failed` 而非 `integrity_failed`。

定向验证：

- 真实 DAP `sbin/lighttpd` 布局确认：2 个 PT_LOAD 后无可执行 padding、6 个 PHDR 无空闲 `PT_NULL`。
- 使用真实 DAP ELF 生成“仅追加 PHDR/RX LOAD、不改调用点”的对照候选，`qemu-mipsel` 加载目标 rootfs 中的 uClibc 后正常执行 `lighttpd -h` 并输出 493 字节帮助文本；这证明新增布局可被动态加载器解析。
- 定向测试 5 passed：原有 request-source 区分、非对齐协议别名、MIPS32LE 候选真实 QEMU 差分、无 padding PHDR 扩展、rejected-site 结论审计；`py_compile` 与 `git diff --check` 通过。
- 修复包已部署到固定安装路径并通过 `pip install -e '.[dev]'`、`pip check`、版本/模块路径检查；DAP generated case 的 `repair doctor` 返回 `ready`。未重复全量回归。

仍未验证：

- 2026-11-13 已运行一次新的真实 GLM 修复，但在 baseline fixed checks 前置门禁失败，尚未进入定位/修复；见下一节。

## 2026-11-13 DAP-1620 复测暴露的 supervisor 生命周期缺陷

已执行：

- 用户批准后运行真实 GLM run `20261113-001508-39cf16c0`。PoC 分析完成，104 字节 `uid` 触发 SIGSEGV 复现成功，短请求前后均返回完整响应。
- run 在 `baseline-fixed-checks` 终止，状态 `baseline_checks_failed`。该检查实际返回 HTTP 404 且响应完整，本身符合案例配置；失败来自同一观察窗口内的 target exit 记录。

根因：

- `GenericDaemonSupervisor` 以 `start_new_session=True` 启动 PRoot/QEMU 进程组，但 `stop_target()` 原来只 terminate/kill PRoot 父进程，QEMU 子进程可能留在同一 namespace 并继续占用端口；后续 baseline 重启连续秒退。
- `stop_target()` 的 exit 记录路径存在非重入锁嵌套：外层持有 `exit_lock` 后调用 `_record_exit()`，内层再次获取同一 `Lock`，某些 target-start-failure 路径会死锁。

已修复并部署：

- `stop_target()` 改为对独立进程组执行 TERM、等待父进程、再对残留组 KILL，确保 PRoot 和 QEMU 子进程一起退出。
- exit 去重与写入统一收进 `_record_exit()` 的同一把锁，外层不再嵌套加锁；`target-exits.jsonl` 不存在时按空账本处理。
- 修复包已部署到固定路径，`pip check`、版本/模块路径和 DAP doctor 均通过。

定向验证：

- 新增/相关测试 3 passed：进程组 TERM→KILL 顺序与 exit 记录、QEMU target signal 恢复、长路径 AF_UNIX staging。
- 部署后无模型真实 boot-trial：0.651 秒达到 `booted`，HTTP 404 响应完整；受控停止记录 target exit code 0 且 `intentional=true`，检查后没有新增 PRoot/QEMU 孤儿进程。
- `py_compile` 与 `git diff --check` 通过。
- 未运行全量回归，未再次调用模型，也未生成 `validated_candidate`。

## 2026-11-13 DAP-1620 / CVE-2025-2621 真实闭环成功

已执行：

- 修复第二次真实 run 暴露的三个确定性问题：
  - 固件系统提示硬编码 `MIPS32 big-endian`，与 DAP-1620 的 little-endian 用户消息冲突；
  - relocalize 隐藏旧补丁上下文时没有携带 `rejected_sites`，但查询历史仍充满旧 `strcpy` 证据，模型最终重复注册 `0x00412814`；
  - MIPS32LE split-JALR wrapper 把原始小端 gap 字节串当 word 数值，重放指令被反转成非法指令，造成短输入也 SIGILL。
- 修复后 `relocalize` prompt 始终携带已拒绝地址和 fresh-site 规则；重复注册先变成不消耗查询预算的结构化 query feedback，不再进入 final conclusion validator 后终止整个 run。C wrapper 与结构化 split replay 均按目标字节序解码。
- 重新打包并部署到 Ubuntu 固定安装路径 `$HOME/tools/project-vuln-repair`；ZIP 校验、`pip check`、版本/模块路径和 DAP doctor 均通过。
- 用户已批准真实模型外发后执行 run `20261113-021732-6494d4c1`。

定向验证：

- 新增/相关定向测试 9 passed：request-source 2 项、wrapper/relocalize 关键路径 3 项、系统提示、MIPS32LE replay 端序、安全反馈与重复注册 gate。
- `py_compile` 与 `git diff --check` 通过。
- 使用失败 run 的真实第 6 轮 split-JALR proposal 重建候选：修复后 implant 入口 replay 字节为 `70a0a52478a0c624`，与原始 ELF gap 完全一致；旧版为反转后的 `24a5a07024c6a078`。
- 未重复全量回归。

真实结果：

- run `20261113-021732-6494d4c1` 状态 `validated_candidate`，stage `final-verification:complete`，耗时 280.829 秒，12 次模型调用，1 轮修复。
- baseline target SHA256 `071cf4d4a374055e225cfa42cc3f6d467331f9ff54634aa2d854215d390c2f44c`；candidate SHA256 `bb0447b1cc2eda4cff2a9f0dc3d517cfb72d6934ea7c3cdb97b68ba342c7a823`。
- 修复位点 `0x00412814`，`check_dws_cookie` 的 canonical indirect `strcpy`。wrapper 只读扫描 source 最多 88 字节；短 `uid` 放行原调用，超长 `uid` 跳过写入。
- 轮内验证：fixed checks 1/1，replay stable，生成测试 2/2 通过。
- 独立 `repair verify --run`：回滚字节、回滚后 fixed checks、baseline 复现、baseline 重启检查、candidate 重部署和 candidate verification 全部通过，结论 `verified`，无 cleanup warning；独立验证 3/3 测试通过。
- 团队案例已归档到 `cases/dlink/dap-1620-a1-1.03b08/cve-2025-2621/`，并同步 `docs/SUPPORTED_FIRMWARE.md` 与数据集清单。

边界：

- 本结论只覆盖 DAP-1620 A1 1.03b08 的 `sbin/lighttpd`、80 端口 ASCII GET、声明 `uid` 输入和 `native-proot-mips32le` 受控环境。
- 不证明 DAP-1620 的 lighttpd 模块 CVE-2025-2620、HTTPS、其他地区固件、物理硬件或官方升级流程可用。

## 修复规划升级 Phase 7A：fatal-exit 最小线上闭环

2026-11-08 完成线上最小闭环，仍未执行真实模型测试：

- fatal-exit 场景新增 cut-dominance probe：部署只读诊断 skip-wrapper 后重放 normal control 与 fatal trigger，输出 `dominating`、`path_relevant_non_dominating` 或 inconclusive；transport/control 失败不判 miss，probe 后要求恢复 baseline SHA。
- dominating site 自动补 exact-site `call_arguments`；只有确认 request-owned `$a0-$a3` 后才运行 read-only capacity oracle。
- capacity established 后生成并持久化 `repair-plan-v1`、`property-probe-report-v1`、authorization 和 canonical `plan_id`。
- proposal 支持 `capacity_guard` structured effect，并绑定当前持久化 plan 的 site、expected bytes、argument、max offset、fallback 和 source/argument/dominance/capacity 证据。
- 修复授权绑定漏洞：expected bytes 与持久化 authorization 比较，不再允许只匹配模型反馈中的嵌套授权对象；错误 argument、错误 safe prefix、错误 fallback、缺证据、错误 plan_id、额外 C source 和错误编辑数量均拒绝。
- 旧 compatibility proposal 不携带 `plan_id` 时仍进入历史验证路径。

定向验证：

- Windows smoke：4 个关键用例中 2 个运行通过，2 个因 Unix socket fixture 在 Windows 不可用跳过。
- Ubuntu 24.04 WSL 开发定向（从 `/mnt/d/IoT` 加载源码，仅用于开发验证，不称为部署测试）：
  - `tests/test_firmware_implant.py tests/test_firmware_repair_plan.py tests/test_firmware_repair_templates.py` — **76 passed, 1 skipped**；
  - `tests/test_firmware_loop.py -k 'capacity_plan or runtime_sink_probe or proposal_prompt or plan_bound or capacity_guard or validate_proposal or bounded_normalization'` — **10 passed**；
  - `python -m py_compile repair_tool/firmware/loop.py tests/test_firmware_loop.py` 通过。

未执行：全量回归、固定路径部署、真实模型调用、真实 GO-RT repair run、独立 verify。不能把本阶段的 plan/probe/compile 能力称为修复成功。

## Phase 2–6 线上最小接入与 7A/7B 定向验证

2026-11-08 将离线规划层的只读最小闭环接入线上工作流：

- localization 结论和未授权 repair proposal 输入会附带
  `repair-planning-view-v1`；该视图复用线上 ledger 构建 bounded
  Source–Copy–Sink–Capacity graph，并对最多 32 个候选生成四维 property report。
- 图只作 advisory context，不注册补丁点、不隐藏扫描地址、不消耗新的
  discovery budget、不授权写入；图或 property 证据不完整时输出
  `evidence_pending` blocker。
- 线上运行会持久化：
  - `repair-planning/graph.json`
  - `repair-planning/property-reports.json`
  - `repair-planning/view.json`
  - `repair-planning/strategy-events.json`
  - `repair-planning/strategy-ledger.json`
- repair rounds 把部署、runtime contradiction、runtime miss 和 accepted
  candidate 写入策略账本；同一策略两次深挖后 closed，换地址不能复活。
  controller probe failure 与 runtime miss 仍分账。
- Phase 7A 授权链保持不变；legacy DIR-825 proposal 仍可不带 `plan_id`。

定向验证：

- Windows smoke：`tests/test_firmware_loop.py::test_repair_planning_view_is_advisory_and_bounded`、
  `test_repair_strategy_ledger_records_candidate_failure`、两个 capacity plan 用例 —
  **4 passed**。
- Ubuntu 24.04 WSL 开发定向（从 `/mnt/d/IoT` 加载源码，仅用于开发验证，不称为部署测试）：
  - Phase 2–7A 关键集合 — **19 passed, 305 deselected**；
  - implant / repair plan / templates / graph / property / strategy ledger —
    **92 passed, 1 skipped**；
  - loop Phase 7A/7B 相关集合 — **12 passed, 219 deselected**；
  - `python -m py_compile repair_tool/firmware/loop.py repair_tool/firmware/propose.py tests/test_firmware_loop.py` — 通过。

Phase 7B 兼容结论：

- compatibility leaf / wrapper / structured effect、proposal plan 绑定、模板生成、
  graph / property / strategy ledger 定向测试通过；
- legacy proposal 的 `plan_id` 仍为可选字段；
- command marker 与 fatal-exit probe 语义未合并；
- 已完成固定路径部署级验证：发布包
  `dist/project-vuln-repair-0.3.2.zip`（177 个文件；最终 checksum 以
  `dist/project-vuln-repair-0.3.2.zip.sha256` 为准）
  已部署到 `/home/lumu/tools/project-vuln-repair/`，校验通过；
  `pip install -e '.[dev]'` 与 `python -m pip check` 通过；实际模块版本为
  `0.3.2`，`repair_tool` 加载自固定安装路径。更新前备份保留在
  `/home/lumu/tools/project-vuln-repair-backups/20261108-130545-phase7b/`；
  `.venv`、全局 `config.yaml`、案例和历史 `repair-results/` 未被覆盖。
- 固定路径定向验证：
  - loop Phase 7A/7B 相关集合 — **12 passed, 219 deselected**；
  - implant / Repair Plan / repair templates — **76 passed, 1 skipped**。
- 固定路径 CLI 兼容验证：
  - CVE-2024-57595 成功 run `20261023-015556-7ca0e8ea` 可 inspect，状态仍为
    `validated_candidate`，1 个修复轮；
  - CVE-2025-10666 成功 run `20261030-013716-09ee0fad` 可 inspect，状态仍为
    `validated_candidate`，1 个修复轮；
  - CVE-2024-57595 正式案例 doctor 为 `ready`；
  - `01_DIR-825` 既有案例 doctor 为 `ready`。
- 因此 Phase 2–6 与 7A 的线上接入没有破坏既有 DIR-825 compatibility 路线。

7B 边界：本轮没有复跑真实 `repair run`、没有调用模型、没有执行全量回归；
inspect 的旧成功 run 是历史证据，不能当作当前版本的新真实闭环。Phase 7C
仍是 GO-RT 真实模型测试入口。

## 修复规划升级 Phase 7C：GO-RT 真实模型测试

2026-11-08 用户明确批准真实模型外发后，在固定安装路径执行 GO-RT 正式案例
`/home/lumu/firmware-lab/iot-patch-targets/04_GO-RT-AC750/intake/case-doctor-probe.yaml`。
`repair doctor` 返回 `ready`：profile、MIPS32BE、HNAP 协议、
`native-proot-mips32be`、交叉工具和 API key 均可用。

真实 run：

```text
/home/lumu/firmware-lab/iot-patch-targets/04_GO-RT-AC750/repair-results/20261108-132709-d70abbf8
```

结果：

```text
status: patch_capability_insufficient
stage:   repair-round-12
error:   Semantic relocalization allowance was exhausted without a deployable site
```

已经真实通过：

- PoC 分析与 4000 字节 SOAPAction 基线复现；
- baseline fixed checks；
- 模型定位、多次重定位和受限证据查询；
- 生成测试；
- repair graph / property report / strategy ledger 持久化；
- 12 个日志轮次中的 5 个候选实际构建、部署和重放。

候选失败不是基础设施随机失败。控制器反复得到同构事实：

- 阻断 `sprintf` / `strcpy` 单点后，fatal exit 仍在后续复制路径发生；
- exact-site 参数证据显示所选参数不是可授权的 request-owned 写入目标；
- runtime capacity oracle 对 `0x004121c4`、`0x004122e0`、`0x004123c0`
  均得到 `runtime_argument_mismatch`，`safe_to_write=false`；
- 因此单点 wrapper、leaf replacement 和一次原地截断都不能同时阻断所有
  SOAPAction 复制路径并保留合法 `GetDeviceSettings` 行为。

策略账本将 `compatibility:wrapper` 关闭为 `semantic_failure`，缺失原语为
`safe_source_boundary_or_dominating_template`；`repair-graph-investigation`
仍为 `evidence_pending`，并已识别 `soapcgi_main` / `wfadev_main` 中直接
读取 `HTTP_SOAPACTION` 的候选。此次没有生成可部署的 source-boundary 或
multi-site plan，也没有得到 `validated_candidate`。

发现的报告问题：strategy ledger 的 terminal 为
`strategy_search_incomplete`，而最终 report 状态为
`patch_capability_insufficient`。两者不应并存；后续应把终局映射改为
`strategy_search_incomplete` 或补充明确的 allowance 耗尽原因，不能把仍有
待观测策略的搜索说成能力不足。

本节不改变代码，不执行全量回归，不重复模型调用，也不把候选部署或 probe
成功称为修复成功。

## 修复规划升级 Phase 1

2026-11-08 新增只读回放与设计文档，不改线上 `FirmwareWorkflow`：

- `docs/REPAIR_PLANNING.md` 定义 Source–Copy–Sink–Capacity 图、Repair IR v2、property probe、修复节点层级和策略树；
- `docs/workpackages/REPAIR_PLANNING_PHASES.md` 定义 Phase 1–7 的交付物、验收和真实模型入口条件；
- `scripts/repair_planning_replay.py` 从历史 firmware run 提取状态、崩溃上下文、probe 结果、语义拒绝策略、重复位点、`hit_but_unfixed` 和观测失败。

真实回放验证：

- GO-RT run `20261107-160137-1d6765fd`：诊断输出 17 个 probe 观测、4 个 controller infrastructure failure、1 个 `hit_but_unfixed`、7 个语义拒绝；拒绝分布为 in-place normalization denied 4、block-only wrapper 1、leaf replacement 2，且 `0x004122e0` 重复出现。诊断为 `non_dominating_patch`、`observation_gap`、`address_loop`、`strategy_contradicted`，建议 L0/L1/L4/L6/property-probe。诊断文件位于 WSL 临时目录 `/home/lumu/tmp/repair-plan-replay-phase1-final/gort-diagnosis.json`，SHA256 `637135f16b31b6f93d606870e3409e62589ab1fcb7b40e5cabf50ac1bbba4a01`。
- DIR-825 对照组：`20261021-024629-b18f2722`、`20261023-015556-7ca0e8ea`、`20261030-013716-09ee0fad` 均为 `validated_candidate`，回放只产生 `accepted_run`，未产生 `strategy_contradicted` 或 `patch_capability_insufficient`。诊断文件位于 `/home/lumu/tmp/repair-plan-replay-phase1-final/dir825-success-control.json`，SHA256 `b342c7d6628b76022b343cba67a374cfb613a3bf29393f34b03b580f525daeb5`。

本阶段未调用模型、未启动 rehost、未修改工作流，因此不能据此声称 GO-RT 修复能力提升。

## 修复规划升级 Phase 2：Repair Plan 数据合同

2026-11-08 新增独立计划合同，仍未接入线上模型循环：

- `repair_tool/firmware/repair_plan.py` 定义 `repair-plan-v1`、Repair IR v2 策略、Action、EvidenceRef、CapacityClaim、CoverageClaim、计划状态机、canonical `plan_id`、closed-strategy 防复活规则；
- `validate_proposal_plan_binding()` 已离线实现 proposal 与 plan 的 `plan_id`、action site、mode、结构化 in-place effect 和 action evidence 绑定；该函数尚未接入 `validate_proposal()`；
- 缺少容量依据的 `bounded-copy-transform`、partial/unknown/contradicted 覆盖面标记 deployable、单动作 multi-site、缺 missing evidence/primitive 的 capability-insufficient、篡改 `plan_id` 和非法状态迁移均被拒绝；
- 旧单点 leaf / wrapper / in-place proposal 可归一为 compatibility plan，覆盖面保持 `unknown`，不把历史成功升级为新规划能力；
- 用 CVE-2024-57595 已归档 wrapper proposal 做只读兼容验证，得到 `compatibility-wrapper`、site `0x004131ec`、`plan_id=899b65567c5b206aaf815cf87fc3e8cf2d211f158b722fd774a2f55a3c2b5546`。

定向验证：

- `python -m py_compile repair_tool\firmware\repair_plan.py tests\test_firmware_repair_plan.py` — 通过；
- `python -m pytest tests\test_firmware_repair_plan.py tests\test_repair_planning_replay.py -q --basetemp=tmp\pytest-repair-planning-final-2` — **14 passed**；
- 未运行全量回归，未调用真实模型，未启动 rehost，未改变 `validate_proposal()` 或 `FirmwareWorkflow` 行为。

## 修复规划升级 Phase 3：离线图融合

2026-11-08 新增只读 `repair-graph-v1`：

- `repair_tool/firmware/repair_graph.py` 合并已有 `request_source_dataflow`、`function_calls`、`inline_copy_sequence`、`argument_flow` 与 `runtime_capacity_observation`；
- 节点分为 source、buffer、copy、sink、capacity，边携带 `confirmed/unconfirmed/contradicted/probe_failed`；
- 图规模、候选输出和可达性遍历均有界；inline store 仍是 evidence-only，容量未证明时不会获得写授权；
- `scripts/repair_planning_replay.py` 会在存在可用 evidence ledger 时附上图和候选索引。

定向验证：

- `tests/test_firmware_repair_graph.py` 覆盖 source→copy/sink、容量矛盾、inline evidence-only、failed query 不产生 confirmed 边、缺 source 拒绝 — **4 passed**；
- Phase 1–3 合并离线定向：`tests/test_firmware_repair_graph.py tests/test_firmware_repair_plan.py tests/test_repair_planning_replay.py` — **18 passed**；
- 真实 GO-RT run `20261107-160137-1d6765fd` 构建出 graph `90f4a088a4e0b1c20519765fa3260aef577e0501f6584d8fd55dd9ae93041680`：输入 64 个 function_calls、7 个 request_source_dataflow、1 个 inline_copy_sequence，输出 47 节点、44 边、21 个候选。图显示 `HTTP_SOAPACTION` 到 `0x4121a4/0x4121c4/0x412318/0x412344` 等下游 sink，且 `0x4122e0` 的容量状态为 contradicted。诊断 SHA256 `1abc5bccfb402d96de5f1d9dca69776d48ba0b1eda56eb06ce5236ab6de1d639`；
- 本阶段仍不修改线上工作流，不消耗模型预算，不生成补丁。
- 重新打包：`dist/project-vuln-repair-0.3.2.zip` 为 **171 个文件**，SHA256 `bd9b4836f0c71bacfee8897aa68ad91decbcec2d5f64cc1f662f355f43b26c2c`；`python scripts/package.py --check` 通过。该包未部署 WSL，也未执行部署后测试。

## 修复规划升级 Phase 4：Property Probe 离线分类

2026-11-08 新增只读 `property-probe-report-v1`：

- `repair_tool/firmware/property_probe.py` 对图候选输出 Taint、Capacity、Cut Dominance、Semantic Blast Radius 四维状态；
- Controller probe failure 保持 `dominance=probe_failed`，显式携带 `claim_kind/affects_site_fact`，不会降级为 runtime miss；
- `path_hit_only` 只表示 marker 命中，不表示修复有效；
- `path_relevant_non_dominating` 表示路径相关但未覆盖全部危险路径；
- 输出 `deployment_blockers` 和 recommended next，只有 Taint、Capacity、Dominance、Blast Radius 全部满足时才可能没有部署阻断；
- `scripts/repair_planning_replay.py` 已把 property reports 附加到离线回放诊断。

定向验证：

- `tests/test_firmware_property_probe.py` 覆盖 GO-RT 上游非支配、marker-only、controller failure、四维部署门槛、候选不存在和 limit 边界 — **5 passed**；
- `tests/test_firmware_property_probe.py tests/test_repair_planning_replay.py` — **8 passed**；
- 真实 GO-RT run `20261107-160137-1d6765fd`：21 个候选分类为 not_observed 16、probe_failed 4、path_relevant_non_dominating 1；capacity 为 unknown 20、contradicted 1。`0x4122e0` 同时是 derived taint、capacity contradicted、path-relevant non-dominating，明确建议关闭原地写策略并扩展到 source/multi-site；`0x4121c4` 是 controller probe failure，建议一次受控重试而不是当 runtime miss。诊断 SHA256 `30bccedf54746099abe49a0ff098717977b80b94f799ae76f76ba4e8cff7ee55`；
- 本阶段仍是离线解释层，未生成新的 runtime probe，未修改线上 `FirmwareWorkflow`，未调用模型。
- Phase 4 后重新打包：`dist/project-vuln-repair-0.3.2.zip` 为 **173 个文件**，SHA256 `5bda69b83dd68bc565cb3eb99bef10953ca8392570e92f45002e029e2cb807a7`；`python scripts/package.py --check` 通过。该包未部署 WSL，也未执行部署后测试。

### Property Gate 补充

- `property_gate()` / `validate_plan_property_gate()` 将 Phase 4 property report 接入 Repair Plan 决策：新 Repair IR action 缺报告、capacity unknown/contradicted、dominance marker-only/non-dominating、blast radius unknown/shared 时均阻断 `deployable`；
- `evidence_required` 计划必须显式列出 property gate 推导出的缺失证据；
- `compatibility-leaf/wrapper/inplace` 豁免该新 gate，用于保留 DIR-825 三条历史成功路线，不代表这些策略获得新能力；
- Phase 1 回放器会用优先图候选构造一个 proposed-only guard plan，并输出 property gate 的 blockers/required evidence，仅用于暴露证据缺口。
- 定向验证：`tests/test_firmware_property_probe.py tests/test_firmware_repair_graph.py tests/test_firmware_repair_plan.py tests/test_repair_planning_replay.py` — **27 passed**；重新打包后仍为 **173 个文件**，SHA256 `cfc55a6b591451b0e3a24fe571060e8cc3e7f7c65cd0455005f06314c62ea810`。

## 修复规划升级 Phase 5：首个模板意图入口

2026-11-08 新增 `repair-template-intent-v1`：

- `repair_tool/firmware/repair_templates.py` 先只支持已验证的 `input-boundary-normalizer` → 现有 `bounded_normalization` Patch IR 路径；
- 只有 plan 状态 deployable、property gate 无阻断、taint=request_owned、capacity=known_safe、dominance=dominating、blast_radius=single_caller 时才可编译；
- 输出控制器持有的 structured edit 与静态 proof，明确单次 1 字节 NUL 写入、寄存器、offset、保留原调用和 model_source=false；
- capacity unknown/contradicted、marker-only、non-dominating、shared sink、缺容量声明、safe_write_limit 不足、策略不匹配或证据丢失均拒绝；
- structured intent 已接入 `build_candidate()` / `bounded_normalization` Patch IR 链路。

定向验证：

- Windows：`tests/test_firmware_repair_templates.py` — **5 passed, 2 skipped**；skip 原因是本机无 clang/qemu-mips；
- Ubuntu 24.04 开发定向（非部署测试）：`tests/test_firmware_repair_templates.py` — **7 passed**，覆盖 direct-JAL 与 split-JALR 的 baseline 溢出、模板归一化、短输入保留原调用和 property 未闭合拒绝生成；
- Phase 1–5 合并离线定向曾通过 **32 passed**；新增 split-JALR 后需以最终合并结果为准。

### Phase 5 补充：capacity-aware-sink 模板

2026-11-08 新增第二个控制器拥有的模板意图：

- `capacity-aware-sink` 仅在 property gate 全绿时编译，只读扫描已证明容量范围内的请求参数；
- 任一 offset 发现 NUL：恢复 caller state，direct-JAL 尾跳原 target，split-JALR 先重放参数 tail 再恢复 `$t9` 并尾跳原 target；
- 扫描耗尽且无 NUL：恢复 caller state 并直接返回，跳过原 target；
- 模板不写内存，静态 proof 明确 `writes=[]`；
- 修复实现中的两个控制流问题：overflow 与 bounded 不再共享同一个 restore 后误入原 target；split-JALR 的 capacity intent 不再先按 bounded-normalization 字段解析。

定向验证：

- Windows：`tests/test_firmware_repair_templates.py` — **5 passed, 4 skipped**；skip 原因是本机无 clang/qemu-mips；
- Ubuntu 24.04 开发定向（非部署测试）：`tests/test_firmware_repair_templates.py` — **9 passed**，覆盖 direct-JAL 与 split-JALR 的超长输入跳过原调用、容量内终止输入继续原调用、property 未闭合拒绝生成；
- Ubuntu 合并定向：Phase 1–6 测试集合 — **43 passed**；旧 direct/split 兼容子集 `tests/test_firmware_implant.py -k 'direct_jal_bounded_normalization or split_jalr_bounded_normalization or wrapper_external or wrapper_v2 or redirect_passthrough'` — **4 passed, 41 deselected**；
- 未运行全量回归，未部署 WSL，未调用模型，未启动 rehost，未执行真实 GO-RT 修复。

## 修复规划升级 Phase 6：离线策略生命周期账本

2026-11-08 新增 `repair-strategy-ledger-v1`，仍未接入线上 `FirmwareWorkflow`：

- `repair_tool/firmware/repair_strategies.py` 记录策略 open/evidence_pending/closed/accepted 生命周期；
- runtime miss 与 controller probe failure 分账：观测失败不消耗两次深挖终局；
- 同一策略两次 runtime 深挖失败即 closed，换地址不能复活同一 strategy；
- runtime contradiction 可立即 closed，并保留缺失证据/原语；
- 只有全部策略 closed 且列出证据/原语缺口时才输出 `capability_insufficient`；
- `scripts/repair_planning_replay.py` 已把历史 probe 和 semantic rejection 转为策略账本。

定向验证：`tests/test_firmware_repair_strategies.py tests/test_repair_planning_replay.py` — **10 passed**；Phase 1–6 合并定向 `tests/test_firmware_repair_templates.py tests/test_firmware_property_probe.py tests/test_firmware_repair_graph.py tests/test_firmware_repair_plan.py tests/test_repair_planning_replay.py tests/test_firmware_repair_strategies.py` — **39 passed, 2 skipped**。

真实 GO-RT run `20261107-160137-1d6765fd` 离线回放：4 个 controller probe failure 保持 evidence_pending；runtime contradiction 关闭 patch-site 能力并输出缺失 `source boundary or multi-site template`；由于仍有观测缺口，终局为 `strategy_search_incomplete`，未误报 `capability_insufficient`。诊断输出 `/home/lumu/tmp/gort-strategy-ledger.json`，SHA256 `9428a5a572720f1c328b013b3acb71fd3903be955db5a2381d43a321c1c87b07`。

本阶段未修改 `FirmwareWorkflow`，未调用模型，未启动 rehost，未部署 WSL，未执行全量回归。
- Phase 6 后重新打包：`dist/project-vuln-repair-0.3.2.zip` 为 **177 个文件**，最终 checksum 以 `dist/project-vuln-repair-0.3.2.zip.sha256` 为准，`python scripts/package.py --check` 通过。该包未部署 WSL，未执行部署后测试。

### Phase 5 补充：bounded-copy、multi-site transaction、allocation expander

2026-11-08 完成三个新的控制器生成/编排能力，尚未接入线上 `FirmwareWorkflow`：

- `bounded-copy-transform`：source/destination 必须是不同 `$a0-$a3` 参数，`safe_write_limit` 必须精确等于 `max_bytes`；复制后最后一个授权字节写 NUL，恢复 caller state 并继续原 target。direct-JAL 与 split-JALR synthetic fixture 均显式初始化真实 destination，避免“目的寄存器为空导致崩溃”的假失败；
- `multi-site-transaction`：每个 action 复用单点模板并重新计算单 action plan id，逐点绑定 expected bytes、evidence、property report 和参数；任一 action 拒绝则事务在生成 edits 前失败，`partial_deployment_allowed=false`；
- `allocation-expander`：第一阶段只允许 request-owned 尺寸参数从已证明 `old_size` 扩为两倍，`new_size<=4096`；控制器只重写参数并尾跳原 allocator，不伪造分配成功，不改变持久化格式。

定向验证：

- `allocation-expander` 已补 direct-JAL synthetic MIPS 正例：baseline allocator 参数 32 返回 32，控制器把已证明尺寸参数扩为 64 并继续原 allocator，QEMU 返回 64；
- `validate_proposal()` 已支持三类新增 structured effect 字段合同，并保持模型站点、字节和账本证据绑定；旧 bounded_normalization 合同不变；
- Windows：`tests/test_firmware_repair_templates.py` — **8 passed, 7 skipped**；skip 均为本机缺少 clang/qemu-mips；
- Ubuntu 24.04 开发定向（非部署测试）：`tests/test_firmware_repair_templates.py` — **14 passed, 1 skipped**；Phase 1–6 合并定向 — **48 passed, 1 skipped**；
- Ubuntu 24.04 开发定向（非部署测试）：`tests/test_firmware_implant.py -k 'structured_effect or proposal_roundtrip or wrapper_proposal_roundtrip'` — **3 passed, 43 deselected**；
- `python -m py_compile repair_tool/arch/mips32.py repair_tool/firmware/implant.py repair_tool/firmware/repair_templates.py tests/test_firmware_repair_templates.py` 通过；
- `git diff --check` 通过；
- 未运行全量回归，未部署 WSL，未调用模型，未启动 rehost，未执行真实 GO-RT 修复。
- 本次最终重新打包：`dist/project-vuln-repair-0.3.2.zip` 为 **177 个文件**，最终 checksum 以 `dist/project-vuln-repair-0.3.2.zip.sha256` 为准，`python scripts/package.py --check` 通过；该包未部署 WSL。

## CVE-2025-10666 最终闭环

- 固件：D-Link DIR-825 Rev. B1，2.09EUb09beta03；官方 ZIP SHA256 `13dbbd03a317ef3d80f07a4d967a73b3025c7baa574bed7ee109f15673dbfca1`。
- 目标：`sbin/httpd`，baseline SHA256 `460426b52bd08a826e9bb239d05dbe60f60b982510261de5dd90f696b8c08b85`。
- PoC：登录后写入 4096 字节 `countdown_time`，再渲染 `reboot.asp`；基线出现目标身份绑定的非自愿 `SIGSEGV`。
- 定位：`countdown_time` 字符串 `0x00462844` → GP 引用 `0x004105c0/0x00410614` → stripped handler `0x00410518-0x004106d4` → `get_cgi` 输入链 → `0x00410618` 的 `nvram_set`。`call_arguments` 证明 `$a0=countdown_time`，`$a1=get_cgi` 返回值或默认值。
- Runtime marker：diagnostic call-through wrapper 在 `0x00410618` 命中；baseline 仍崩溃，故 marker 只证明路径，不证明修复。
- 修复：模型提交 wrapper，`$a1` 长度达到 64 字节即返回非零并阻断 `nvram_set`，短值返回 0 并恢复参数后调用原函数。candidate SHA256 `8cee03261e39d055b28e26e7532013b9a87a95b0b9a6531a416f0885f23a57b8`。
- 真实 run：`20261030-013716-09ee0fad`，`validated_candidate`，耗时 2059.881 秒；基线 fixed checks 1/1，首轮候选 replay 身份稳定，生成测试 4/4。
- 独立 verify：回滚恢复 baseline SHA 并复现原漏洞；同一候选重部署后 fixed checks 1/1、replay 稳定、生成测试 6/6，结论 `verified_with_cleanup_warnings`。警告是非 root 进程无法删除 root 持有的临时 `host-rootfs` 目录。
- 团队案例卡与脱敏证据：[cases/dlink/dir825b1-2.09eu/cve-2025-10666/README.md](cases/dlink/dir825b1-2.09eu/cve-2025-10666/README.md)。

## 0.3.2 检查

- 架构、植入和证据定向：`tests/test_firmware_arch.py tests/test_firmware_implant.py tests/test_evidence_audit.py` — 73 passed。
- 固件工作流：`tests/test_firmware_loop.py` — 114 passed。
- 修改范围定向回归：8 个相关测试模块 — 225 passed。
- 外部诊断查询：`tests/test_firmware_diagnostic_query.py` — 11 passed。
- 定位核心定向：marker/fatal handler 覆盖、二级 dispatch、crash route 和状态写入链 — 5 passed。
- 开发过程中最近一次全量回归：825 passed, 1 skipped。唯一 rehost readiness 失败单独复跑通过，记录为运行环境抖动。
- 真实 DIR-825 `httpd` 只读验证：`0x00410518-0x004106d4` 函数边界正确；`0x00410618` 是 `nvram_set` canonical site；`call_arguments` 能识别 `countdown_time` 与 `get_cgi` 条件返回链。
- 收录范围复核：CVE-2025-10666 团队案例保留 13 个文件；11 份完整过程 JSON 移入被忽略的本地压缩归档。发布/打包/重置卡定向测试 `14 passed, 1 skipped`。
- `git diff --check` 与发布包校验结果以最终源码为准。

## 0.3.2 Firmwell 与自动 rehost 级联

日期：2026-11-05（Asia/Shanghai）

已实现：

- 新增 `firmwell` diagnostic-only runtime 能力：显式声明非权威验证、需要 privileged container，并纳入 doctor capability 展示。
- 新增 `triage.firmwell` 配置、`firmwell-report-v1` 导入/归一化和受限 execute adapter；执行使用独立 work root、固件副本、原始输入前后 SHA 校验、最小环境、进程组终止和 16 MiB 有界捕获。
- 新增 `scripts/firmwell_wrapper.py` 和安装脚本：固定调用本地 `firmwell:local`，不接受调用方提供镜像名、Docker 参数或任意命令；输入必须是 `firmware-lab` 下 Firmwell work tree 中的控制器副本。
- `repair triage --backend auto` 按固定顺序执行 FirmAE analysis → Greenhouse rehost → Firmwell rehost。FirmAE 需要报告确认可启动；Greenhouse 需要显式 `results.rehost: success`；Firmwell 需要官方输出确认 `REHOST STATUS ... SUCCESS`。三项都失败时返回 `adaptation_required`，再进入新 profile/适配设计。
- Greenhouse 报告即使因 crash context / patch suggestion 成功导入诊断账本，只要未显式确认 rehost 成功，状态为 `greenhouse_rehost_failed`，不会被 auto 级联选中。
- Firmwell privileged 容器执行后，控制器除了校验原始固件未变化，也校验控制器副本 SHA 未变化；副本被改动时状态为 `firmwell_copy_changed`，不会导入诊断。

定向验证：

- `python -m py_compile repair_tool\config.py repair_tool\cli.py repair_tool\firmware\runtime.py repair_tool\firmware\triage.py repair_tool\firmware\diagnostics_intake.py repair_tool\firmware\triage_adapters\firmae.py repair_tool\firmware\triage_adapters\greenhouse.py repair_tool\firmware\triage_adapters\firmwell.py scripts\firmwell_wrapper.py` — 通过。
- Windows 本机相关定向集合：
  `tests\test_firmware_triage_firmwell.py tests\test_firmware_triage_firmae.py tests\test_firmware_triage_greenhouse.py tests\test_firmware_runtime_capabilities.py tests\test_firmware_doctor_capabilities.py tests\test_config_validation.py tests\test_firmware_diagnostics_normalization.py tests\test_firmware_diagnostics_ledger.py tests\test_firmware_triage_cli.py` — **113 passed**。
- 首次执行中 1 个新增测试因夹具参数漏传失败，修正后复跑全部通过；未执行全量回归。
- wrapper 固定为 `firmwell:local` 后，`python -m py_compile scripts\firmwell_wrapper.py` 通过，`tests\test_firmware_triage_firmwell.py` 为 **5 passed**；重新打包并通过 `python scripts/package.py --check`，包为 **161 个文件**，SHA256 为 `58bdd912436367ec4ee237d5f7c1810b27be5bbd35c50b282f16876fdb7c8734`。

WSL 部署检查：

- 固定安装路径仍为 `/home/lumu/tools/project-vuln-repair/`。更新前校验 ZIP SHA256，旧程序移入备份目录，新程序复制到原路径；未触碰 `.venv`、`config.yaml`、案例和 `repair-results/`。
- `python -m pip install -e '.[dev]'` 与 `python -m pip check` 通过；版本 `0.3.2`，`repair_tool` 与 `FirmwareWorkflow` 均从固定安装目录加载。
- Firmwell 仓库安装于 `/home/lumu/tools/Firmwell/`，wrapper 安装于 `/home/lumu/tools/firmwell-controller/firmwell-wrapper`；wrapper `--help` 返回 0，镜像常量为 `firmwell:local`。
- 本地镜像存在：`sha256:5c03a16e5bc132b18a2ba33e7349e632778aa82d1c198ce40eb8c276b632edf7`。Docker 报告压缩层约 5.95 GB，`docker images` 显示约 20.9 GB。
- 使用仓库保留的真实 DIR-825 MIPS32BE ELF 构造临时只读 doctor case，在固定安装目录运行 `repair doctor` 返回 `ready`；输出包含 Firmwell runtime，且其 `authoritative_verification=false`。
- 按版本规则未重复执行部署后全量回归，未调用真实模型。

### Greenhouse 受控 wrapper 补充

2026-11-06 继续补齐 Greenhouse 控制器入口：

- 新增 `scripts/greenhouse_wrapper.py`：固定调用 `greenhouse:usenix-eval-jul2023`，只接受 diagnostic rehost、有限品牌和 service；输入必须是 `firmware-lab` 下 Greenhouse work tree 的控制器副本。
- 官方容器内固定复制输入、执行 `bash -o pipefail /gh/run.sh <brand> /tmp/firmware.bin`，导出 `/gh/results/<sha>`，并输出绑定固件 SHA 的 `greenhouse-report-v1`。`pipefail` 防止官方脚本中 `python | tee` 掩盖失败。
- wrapper 双流各限制 16 MiB，进程组终止，执行后校验控制器副本 SHA；只有官方真实退出码为 0 且结果目录导出才报告 `results.rehost=success`。
- 新增 `scripts/install_greenhouse_wrapper.sh`，安装到 `/home/lumu/tools/greenhouse-controller/greenhouse-wrapper`，并把已有 `capysix/greenhouse-ae:latest` 打成官方运行标签。
- Greenhouse adapter/CLI 增加 `--brand` 显式参数；auto 级联把同一个 brand 传给 FirmAE/Greenhouse/Firmwell。Greenhouse 仍只开放 rehost 诊断模式。

定向验证：

- `python -m py_compile repair_tool\cli.py repair_tool\firmware\triage.py repair_tool\firmware\triage_adapters\greenhouse.py scripts\greenhouse_wrapper.py` — 通过。
- WSL `/bin/sh -n scripts/install_greenhouse_wrapper.sh` — 通过。
- Windows 本机相关集合：
  `tests\test_greenhouse_wrapper.py tests\test_firmware_triage_greenhouse.py tests\test_firmware_triage_firmwell.py tests\test_firmware_triage_firmae.py tests\test_firmware_triage_cli.py tests\test_firmware_runtime_capabilities.py tests\test_firmware_doctor_capabilities.py tests\test_config_validation.py tests\test_firmware_diagnostics_normalization.py tests\test_firmware_diagnostics_ledger.py` — **116 passed**。

尚未用真实固件启动 Greenhouse 官方容器，也未验证其真实固件兼容性；本节只证明 wrapper/adapter 契约和定向测试。

2026-11-06 真实 DIR-825 三后端冒烟补充：

- 输入为 DIR-825 Rev.B 2.03 官方固件副本，SHA256 `379836b8625f32fb3c2642656f056e9bf43f929101e2ff758bb5049c5373ef2d`。测试根目录为 `/home/lumu/firmware-lab/dir825-b-2.03/rehost-smoke-20261106/`。
- FirmAE analysis run `triage-20261106-121208-8064`：状态 `diagnostics_generated`，官方 returncode 0，耗时 90.741 秒；报告 compatibility yes、boot yes、network observed、rootfs extracted、architecture `mipseb`、analysis true。原始固件与控制器副本 SHA 均不变。
- Greenhouse rehost run `triage-20261106-121601-5942`：状态 `diagnostics_generated`，官方 returncode 0，耗时 1553.315 秒；日志显示解包、MIPS32 big-endian 识别、`sbin/httpd` 注入、QEMU 启动、HTTP 200 / well-formed / connected，且 `results.rehost=success`、结果已导出。原始固件与控制器副本 SHA 均不变。第一次失败 run `triage-20261106-121424-2813` 的原因是官方容器内 Docker daemon 未初始化；受控 wrapper 已补 `bash /gh/docker_init.sh`。
- Firmwell run `triage-20261106-125325-4442`：官方日志显示解包、识别 MIPS32 big-endian、HTTP 200 / wellformed / connected、输出导出成功标记并保留结果目录；但当时安装的 wrapper 仍用旧判定，控制器报告为 `firmwell_nonzero_exit`，raw report 是 `boot: failed` / `rehost: failed`。该旧 run 不能作为 adapter 成功证据，只在失败原因分类时保留。
- Firmwell 成功契约已修正为：非超时/非输出截断、官方输出包含 `export rehosting result success!!!` 且导出目录存在。首跑 run `triage-20261106-124957-1335` 未执行 `docker_init`，原因是受控入口曾指向旧文件；该部署错误已修正。2026-11-07 使用当前 wrapper 重跑 `triage-20261107-151019-1151`，官方 returncode 0、耗时 477.779 秒、`boot=yes`、`rehost=success`、结果已导出，原始固件和控制器副本 SHA 均不变。
- 修正后定向验证：`tests\test_firmware_triage_firmwell.py tests\test_greenhouse_wrapper.py` 共 **9 passed**；相关 Python 文件 `py_compile` 通过。未重复执行真实 Firmwell，避免再次消耗约 20 GB 镜像的十分钟级容器运行；真实成功证据以上述官方日志和导出为准。
- 0.3.2 重新打包为 **164 个文件**，`package.py --check` 通过；已部署到固定路径 `/home/lumu/tools/project-vuln-repair/`，ZIP 校验、`pip install -e '.[dev]'`、`pip check`、版本与模块加载路径通过。按版本规则未重复执行部署后全量回归。

2026-11-07 rehost 使用逻辑收口：

- 已实现软件级 `config.yaml` 合并 `triage` 配置；相对路径按全局配置所在目录解析。`load_config`、`load_triage_config`、`load_rehost_execute_config` 和 `load_intake_config` 统一读取该层，案例值仅在迁移期覆盖全局值。
- 已实现路线 A 生成 `case.generated.yaml` 时剥离 `triage`，权威修复 case 不携带 rehost 执行配置。
- 已实现固定级联失败账本：`adaptation_required` 下的 `failures` 按顺序记录每个后端的 `status`、`run_id`、`output` 和 `failure_reason`；未配置、执行错误、官方退出码和归一化/身份错误都会归入原因。
- Greenhouse/Firmwell 与 FirmAE 的共同接入面确认为受控固件副本、SHA 前后绑定、有界输出、结构化报告、诊断归一化和 `diagnostics_generated` 门禁。FirmAE 额外提供 transformed image/fileList；Greenhouse/Firmwell 额外导出已验证可启动的 `minimal/fs` 和 `debug/fs`。这些导出仍包含 rehost 注入文件，必须经过私有副本、清单、目标 SHA 和 doctor 门禁后才能进入权威修复 case。
- 定向验证：`tests/test_config_validation.py`、FirmAE/Greenhouse/Firmwell adapter、triage CLI 和 intake 共 **80 passed**；相关源码 `py_compile` 通过。未运行全量回归，未调用模型，未启动新 rehost。

2026-11-07 通用后端接入与自动链路：

- 已实现 `repair intake` 按 `triage-report-v1.backend` 自动分派：FirmAE 继续走 transformed image/fileList 物化；Greenhouse/Firmwell 走 `export/**/minimal/fs` 私有复制。两者成功报告都要求 rehost success、结果导出、固件 SHA 和控制器副本 SHA 不变。
- Greenhouse/Firmwell intake 会规范化 guest 绝对符号链接为 chroot 等价相对链接，拒绝逃逸链接、setuid/setgid、设备/socket 和越界路径；由于复制后不再保留外部硬链接关系，复制扫描允许源文件的多链接计数。所有识别到的 QEMU、greenhouse、`gh_*`、启动脚本、trace 和日志路径写入 `rehost_runtime_paths`。
- 通用 intake 生成 `firmware-intake-v1`、绑定目标 ELF SHA/架构、导入对应后端 raw report，并生成不含 `triage` 的权威 `case.generated.yaml`。它不把 Greenhouse/Firmwell 升级为权威验证 runtime；权威验收仍由 `native-proot-mips32be` 执行。
- 新增 `repair rehost`：按全局 `triage` 固定级联，选中任一后端后自动 intake、生成 case 并运行 `repair doctor`。成功状态为 `ready_for_repair_run`；模型修复必须显式 `repair run`。全部失败仍返回 `adaptation_required` 和逐项原因。
- 已移除 intake loader 的 DIR-825-only 阶段限制，改为接受已注册 profile 并强制 target/protocol 匹配；实际兼容性仍由 doctor/profile/架构/协议门禁决定。
- 定向验证：intake/config/triage CLI/Firmwell adapter 共 **30 passed, 1 skipped**（Windows 跳过 Linux symlink fixture）；新增 CLI 级联/intake/doctor 分派和 `adaptation_required` 返回码用例。未运行全量回归，未调用模型，未启动新 rehost。

2026-11-07 后端衔接收口：

- 已修复 `cli.main()` 内延迟导入遮蔽顶层 `load_config` 的问题；此前 `repair triage` 后同一进程进入 doctor/run 可能报 `UnboundLocalError`。定向 doctor capability 测试暴露并覆盖该回归。
- 已把 Greenhouse 新报告的固件副本状态规范为 `copy_unchanged`；`repair intake` 继续接受旧成功报告中已验证为 true 的 `copy_integrity`，缺失两个事实仍拒绝。
- DIR-825 真实 Greenhouse 导出包含 1,304 个 rehost 注入路径，旧 1,000 上限会误拒正常导出；安全清单上限调整为 4,096，并新增 1,001 个注入文件的边界测试。
- 当前 wrapper 真实 Firmwell rehost run `triage-20261107-151019-1151`：状态 `diagnostics_generated`，官方 returncode 0，耗时 477.779 秒；`boot=yes`、`rehost=success`、`exported=true`，原始固件和控制器副本 SHA 均不变，诊断账本 2 条。
- Greenhouse 真实成功 run `triage-20261106-121601-5942` 离线 `repair intake`：`intake_ready`，私有 rootfs 1,746 个文件、80 个符号链接、1,304 条 rehost 注入路径；目标 ELF SHA256 `a7b4741736dd3f5572da480deb3a785fb17d3b5b60e7bf82f686b9844b5097b7`；`repair doctor` 返回 `ready`。
- Firmwell 当前成功 run `triage-20261107-151019-1151` 离线 `repair intake`：`intake_ready`，私有 rootfs 693 个文件、176 条 rehost 注入路径；目标 ELF SHA256 与 Greenhouse 物化结果一致；`repair doctor` 返回 `ready`。
- 定向验证：intake、Greenhouse/Firmwell/FirmAE adapter、triage CLI、runtime/doctor capability 和 config 共 **106 passed, 1 skipped**；后续补上限后相关集合 **65 passed, 1 skipped**，`py_compile` 通过。未运行全量回归。
- 边界：两项 doctor ready 只证明“真实 rehost 报告 → 私有 rootfs → 权威 case → 能力门禁”准备链可通，不代表 Greenhouse/Firmwell 产物已进入真实模型修复闭环，也不能授予 `validated_candidate`。权威验收仍只能来自 `native-proot-mips32be`。

WSL 部署补充：

- 最新 0.3.2 包重新部署到 `/home/lumu/tools/project-vuln-repair/`，ZIP 校验、`pip install -e '.[dev]'`、`pip check`、版本与模块加载路径检查通过。
- Greenhouse wrapper 安装于 `/home/lumu/tools/greenhouse-controller/greenhouse-wrapper`，`--help` 返回 0；固定镜像标签 `greenhouse:usenix-eval-jul2023` 已存在，镜像 ID 为 `sha256:944b54820cc6c23a1e51fe7f58cf4f85466513796bc2e694cfc54b0bd45f5b43`。
- 本轮重新打包为 **164 个文件**，`python scripts/package.py --check` 通过；最终 checksum 以 `dist/project-vuln-repair-0.3.2.zip.sha256` 为准。

未验证：

- `ghcr.io/qc9c/firmwell:latest` 匿名拉取返回 unauthorized；已在 WSL 用官方源码构建 `firmwell:local`（镜像约 20.9 GB）。
- Firmwell/Greenhouse 已完成当前 DIR-825 2.03 样本的真实 rehost 冒烟；尚未验证其他固件、品牌或架构。
- Greenhouse/Firmwell 仍为 diagnostic-only；即使 auto 级联选中它们，也不能授予 `validated_candidate` 或替代已注册 native runtime 的权威验收。
- 三个后端均已接入自动 intake 和 `repair rehost` 准备链；Greenhouse/Firmwell 的权威修复工作流尚未用真实新生成 case 做端到端 run。

## 0.3.2 WSL 部署检查

日期：2026-10-31（Asia/Shanghai）

- 固定安装路径：`$HOME/tools/project-vuln-repair/`；部署脚本先校验 ZIP SHA256 并备份旧程序，保留 `.venv` 和用户案例/结果。
- 部署后执行 `python -m pip install -e '.[dev]'`、`python -m pip check`，版本输出 `0.3.2`，`repair_tool` 与 `FirmwareWorkflow` 均从固定安装目录加载。
- 安装目录定向测试：
  - `tests/test_package_contents.py tests/test_packaging.py tests/test_glm_reset_cards.py` — 15 passed；
  - `tests/test_arch_registry.py tests/test_firmware_arch.py tests/test_firmware_implant.py` — 61 passed, 1 skipped；
  - `tests/test_firmware_supervisor_restart.py` — 18 passed；
  - `tests/test_firmware_loop.py` 状态型崩溃、二级 dispatch、参数 follow-up 和注册门禁选择 — 6 passed。
- 首次安装目录测试暴露二级 CGI 表部分覆盖时 eligible fatal sink 注册被误拦。修复为同侧 handler 覆盖完成且 `function_calls` 已返回 eligible sink 时允许注册该 exact sink；源码单测 1 passed，重新部署后上述 6 项定向测试通过。
- `repair doctor --config <现有 DIR-825 案例 case.yaml 路径>` 返回 `ready`：GLM-5.3、API key、MIPS32BE、`native-proot-mips32be`、受限表单多步协议、rootfs、目标 ELF 和所需工具均通过。
- 2026-10-31 复核中发现 Windows 全量 pytest 会因缺少 AF Unix socket 与交叉编译工具产生环境性错误，不作为发布结论。WSL 对 marker/fatal GP 门禁定向集合复验 `9 passed`；此前 Windows 环境失败的建筑、参数恢复、runtime marker、Unix socket 和模型流式组装测试点复验 `9 passed`。
- 按本轮操作要求未重复执行全量回归，未调用真实模型修复。

## 开发过程记录

以下记录保留 0.3.2 迭代中的失败原因和修正链，用于解释最终定位策略的来源。

- 真实 PoC 已复现 `countdown_time=4096 -> render reboot.asp -> SIGSEGV`。
- 崩溃后 NVRAM 恢复与 `/sbin/rc init` 重启已验证；新 `httpd` PID 变化、ELF SHA256 保持一致。
- 外部 Greenhouse crash context 已作为只读提示导入；补丁点仍由模型重新查询并注册。
- 前两次正式 run 在 localization 失败：第一次未查询诊断详情耗尽预算，第二次误把崩溃 PC 当补丁点。随后将已绑定 crash context 摘要加入提示，并明示 PC/RA 不能注册。
- 第三次为模型连接 `infrastructure_failed`。第四次模型停留在 `countdown_time` 第一级配置表，未继续检查二级 CGI 分发表；随后补充通用 crash localization 查询策略。
- 第五次模型已进入二级 CGI 分发表，但 split 位点注册时缺少 `got_value` 触发 `KeyError`。已补齐记录并加入架构回归断言。
- 第六次模型选择了紧邻的无关 `do_auth_pic` handler，修复轮语义拒绝后 relocalize 失败。随后策略要求检查字段表指针附近四个 word 内全部 executable pointers。
- 第七次 generate-tests 中步骤级 `statuses: null` 触发控制器 `TypeError`。已按未声明断言处理，并加入真实输出形态回归。
- 后续 run 暴露 render sink 优先级、marker gate 绕过和 GP 邻近候选误判问题。最终加入参数证据 follow-up、marker gate 复查和“输入读取 → 状态写入”优先链。
- 真实 DIR-825 restart 抖动定位为固定 4 秒等待不足；`rc init` 改为 15 秒轮询并保留一次 rc 重试。


## 0.3.0 检查

以下检查在 2026-10-21 的 Windows 源码工作区执行：

1. `python -m py_compile scripts\package.py scripts\firmae_route_a_wizard.py repair_tool\__init__.py tests\test_package_contents.py tests\test_firmae_route_a_wizard.py` — 通过。
2. `python -m pytest tests\test_firmae_route_a_wizard.py tests\test_package_contents.py -q --basetemp=tmp\pytest-0.3.0-ui-final` — **10 passed**。
3. `python -m pytest tests\test_package_contents.py -q --basetemp=tmp\pytest-0.3.0-roadmap` — **2 passed**，覆盖新增路线图文档的打包断言。
4. 首次向导测试尝试因 pytest 默认外部临时目录无法创建 `tmp_path` 而在 fixture setup 报 7 个环境错误；改用项目内 `--basetemp` 后同一测试集合通过。该失败不涉及产品代码断言。
5. `python scripts\package.py` — 生成 101 个文件的 `dist/project-vuln-repair-0.3.0.zip` 与同名 `.zip.sha256`。
6. `python scripts\package.py --check` — 压缩包 checksum、固定根目录、文件列表、CRC 和逐文件源码字节一致性通过。
7. `git diff --check` — 通过，无空白错误。

本轮 session/runtime/profile 重构和候选 BootPlan 追加以下检查：

1. 对 profile 注册表、BootPlan、DIR-825 profile supervisor/wireless、通用 session 进程与 HTTP 隧道、MIPS32BE runtime loader、rehost/case/intake/config/CLI 执行 `python -m py_compile` — 通过。
2. `python -m pytest tests\test_firmware_boot_plan.py tests\test_firmware_doctor_capabilities.py tests\test_config_validation.py tests\test_firmware_intake.py tests\test_firmware_triage_cli.py tests\test_firmware_fault_context.py tests\test_firmware_supervisor_restart.py tests\test_package_contents.py -q --basetemp=tmp\pytest-profile-refactor-final` — **62 passed, 1 skipped**。跳过项为 Windows 无法创建 POSIX symlink。
3. `python -m pytest tests\test_firmware_case.py -q --basetemp=tmp\pytest-profile-refactor-case-final -k "firmware_mode or request_bytes or doctor"` — **20 passed, 1 skipped, 7 deselected**。跳过项同为 POSIX symlink 环境限制。
4. `python scripts\package.py` — 重新生成 110 个文件的 `dist/project-vuln-repair-0.3.0.zip` 与同名 `.zip.sha256`。

部署前补充检查发现并修复三个 0.3.0 文档/测试遗留问题：打包测试夹具缺少 `.gitattributes`、README 快速开始缺少 ZIP checksum 校验、源码示例仍使用字符串命令且配置 schema 与 argv 数组契约不一致。修复后：

- `python -m pytest tests\test_packaging.py tests\test_config_validation.py -q` — **14 passed**；
- 重新生成 110 个文件的 0.3.0 包并通过 `python scripts\package.py --check`。

## Ubuntu 24.04 WSL 部署与全量回归

- 固定安装路径：`$HOME/tools/project-vuln-repair/`。
- 包先复制到 Ubuntu 下载目录并通过 `sha256sum -c`；checksum 以 `dist/project-vuln-repair-0.3.0.zip.sha256` 为准。
- 旧管理目录已先备份到安装目录旁的备份目录，随后完整替换 `repair_tool/`、`tests/`、`scripts/`、`docs/` 和顶层项目文件；原 `.venv`、案例、诊断和历史结果保留。
- `python -m pip install -e '.[dev]'` 与 `python -m pip check` 通过；模块版本 `0.3.0`，实际加载路径位于固定 Ubuntu 安装目录内。
- 第一次全量回归为 **3 failed, 5 errors, 720 passed, 1 skipped**。失败原因是 0.3.0 文档重构后打包测试仍按旧 README/夹具断言，并暴露 `*.command` 配置 schema 与 argv 数组契约不一致；已修复并重新打包部署。
- 修复后同一部署版本的全量回归：**728 passed, 1 skipped, 531.78 seconds**。日志保留在部署备份目录的 `pytest-full-0.3.0-final.log`。

最终压缩包 SHA256 不复制到会被打包的文档中，避免自引用。当前摘要以 `dist/project-vuln-repair-0.3.0.zip.sha256` 为准。

## 已验证固件/CVE 清单补充检查

发布后新增 `docs/SUPPORTED_FIRMWARE.md`，登记当前唯一真实闭环样本 DIR-825 B 2.03 / CVE-2025-6291、run `20261021-024629-b18f2722`、独立验证结果和 GET 场景边界；README、路线图、架构说明和发布记录均已链接该矩阵。

该补充为文档和打包清单变更，不修改程序代码，不重新部署，也不重复全量回归。定向检查和重新打包结果见本文“最终清单补充验证”。

## 源码树与归档状态

当前团队源码树包含控制器、测试、脚本、精选文档、打包元数据、本地依赖目录、被忽略的本地配置和被忽略的工作目录。

历史资料保留在被忽略的本机归档目录，包括：

- 旧顶层 README 和 VALIDATION；
- 已被替代的设计文档与任务书；
- 历史 0.2.x 发布 ZIP 和 checksum；
- 实验、历史修复结果、临时资料和缓存。

归档被有意排除在 Git 和发布包外。它是审计轨迹，不是运行时依赖。

## 0.3.0 真实 DIR-825 / CVE-2025-6291 路线 A 验证

- CVE-2025-6291 case 已整理为团队可上传的 PoC、输入模板、修复源码和脱敏结果；完整 run 身份见 `cases/dlink/dir825b-2.03/cve-2025-6291/results/result-summary.json`。
- 原始固件：`dir825_revB_fw_203NA.bin`，SHA256 `379836b8625f32fb3c2642656f056e9bf43f929101e2ff758bb5049c5373ef2d`。
- FirmAE diagnostic-only analysis run：`triage-20261021-024422-5551`，状态 `diagnostics_generated`，`returncode=0`，耗时 91.809 秒；报告兼容、启动、网络、rootfs 提取和 `mipseb` 架构，原始固件执行前后 SHA 不变。
- `repair intake` 状态 `intake_ready`：物化 521 个文件、80 个目录、78 个符号链接；目标 `sbin/httpd` SHA256 `a7b4741736dd3f5572da480deb3a785fb17d3b5b60e7bf82f686b9844b5097b7`，身份为 ELF32 big-endian MIPS/o32 `mips32be`。
- 真实 rootfs 上 `repair boot-plan` 找到 `sbin/httpd`，架构和协议均已注册，置信度 0.93，并识别 `sbin/rc`、`etc/rc.d/rcS` 等 init 线索。
- `repair doctor` 输出 profile `dlink/dir825b-2.03`，runtime/architecture/protocol 全部 supported，状态 **`ready`**。
- 真实 GLM-5.3 `repair run`：`20261021-024629-b18f2722`，状态 **`validated_candidate`**，耗时 855.539 秒；基线固定检查 1/1 通过，最终生成测试 3/3 通过，PoC 重放身份稳定。
- 修复位点：十进制 `4236836`；候选 `sbin/httpd` SHA256 `464832db54db8c4dec28c3d7ef335a2313d172a3144bf50a52db92ce6f1d8ddd`。
- 独立 `repair verify`：**`verified_with_cleanup_warnings`**。警告仅是非 root 控制器无法删除 root 持有的临时 `host-rootfs` 目录，候选验证本身通过。

该组合的固件/CVE 矩阵、证据摘要和解释边界见 [docs/SUPPORTED_FIRMWARE.md](docs/SUPPORTED_FIRMWARE.md)。

## CVE-2024-57595 PoC 方法验证

2026-10-21 使用 0.3.0 已部署的 DIR-825 profile 在 WSL 中启动一次性隔离 PRoot/QEMU session，验证同固件的 CVE-2024-57595 PoC 方法。该实验不调用模型、不生成候选、不运行 `repair run`，也不是部署版本全量回归。

- 静态检查确认 `sbin/httpd` 含 `apc_client_pin.cgi`、`wps_pin`、`wpatalk ... 'configme pin=%s clean' ...` 命令模板，并导入 `system` 与 `popen`。
- 登录后 `GET /lan.asp` 出现 `login_who="admin"`。
- 合法 PIN `12345670` 返回 HTTP 200，未创建 marker；目标保持存活。
- 正好 8 字节的 `wps_pin=';>/Q ;#` 返回 HTTP 200，并在隔离 rootfs 根创建空文件 `/Q`。
- 注入后再次提交合法 PIN，服务仍可响应，`/Q` 保持不变。
- 观察窗口内目标退出记录为 0；源 rootfs 中 `sbin/httpd` SHA256 保持 `a7b4741736dd3f5572da480deb1a785fb17d3b5b60e7bf82f686b9844b5097b7`。
- 脱敏证据见 `cases/dlink/dir825b-2.03/cve-2024-57595/results/poc-validation.json`。

该结果证明隔离 PoC 方法。0.3.0 源码随后实现了受限表单 POST、Cookie 捕获/重放、多步 HTTP 和空文件 marker 验收；控制器 doctor/reproduce 的真实验证见下一节。该 CVE 仍未完成模型修复 run 与独立 verify，因此不进入已验证固件清单。

## CVE-2024-57595 控制器 doctor / marker reproduce

2026-10-21 将 0.3.0 部署到 WSL 固定安装路径后执行：

- 压缩包 checksum、固定根目录、文件列表、CRC 和逐文件源码字节一致性通过；部署保留 `.venv`、本机配置、案例和历史结果。
- `python -m pip install -e '.[dev]'`、`python -m pip check` 通过；模块版本 `0.3.0`，实际加载路径位于固定安装目录内。
- 真实 `repair doctor` 返回 **`ready`**；profile 为 `dlink/dir825b-2.03`，runtime `native-proot-mips32be`、architecture `mips32be`、protocol `http-ascii-auth-form-multi-step-port80` 全部 supported。
- 真实控制器 marker reproduce 返回 **`marker_reproduced`**；`home`、`login`、`authenticated_page`、`valid_pin_control` 和 `marker_trigger` 全部 `ok`。
- 合法 PIN 未创建 marker；正好 8 字节注入 PIN 创建空文件 `/Q`；target PID/SHA 前后一致；无非预期 target exit；复现结束后 `/Q` 清理成功。
- 认证页是慢速 close-delimited 响应，只有在步骤显式声明 `accept_timeout: true`，并同时匹配声明状态码和 `login_who= "admin"` 内容时才被接受。无自描述分帧的普通 timeout 仍失败。
- 脱敏结果见 `cases/dlink/dir825b-2.03/cve-2024-57595/results/controller-marker-reproduction.json`。
- 本次未调用模型、未生成候选、未执行 `repair run` 或独立 verify。

为到达最终状态，先修复了 framed envelope 超时竞态、close-delimited 响应验收、固定 checks 校验改写输入导致 lineage 哈希漂移，以及旧测试对配置隐式改写的过时断言。最终部署包全量回归：**749 passed, 1 skipped, 549.84 seconds**。

## 能力边界

当前固件能力必须区分“已注册实现”和“已有真实闭环证据”：

- 运行时：`native-proot-mips32be`；
- 架构：ELF32 big-endian MIPS32/o32（`mips32be`）；
- 已注册协议：80 端口 ASCII HTTP GET/HEAD，以及受限表单 POST、有限 Cookie、声明式多步 HTTP 与空文件 marker 验收；
- 已有真实修复闭环证据的协议和漏洞类型：ASCII HTTP GET/HEAD 与栈溢出类致命内存破坏；
- 已有真实控制器 marker reproduce 证据的协议和漏洞类型：受限表单 POST、认证多步 HTTP 与 OS command injection marker；
- 已验证修复路线：仅 D-Link DIR-825 B 2.03 / CVE-2025-6291 路线 A；
- FirmAE 角色：diagnostic-only compatibility/analysis 与文件系统 intake；
- Greenhouse 角色：仅 adapter 契约，真实 CLI 兼容性未验证。

`repair boot-plan` 只是只读候选推断。受限 POST/多步协议已有 CVE-2024-57595 doctor 与 marker reproduce 证据，但尚无 `validated_candidate` 和独立 verify，不改变已验证修复矩阵。

## 最终清单补充验证

- `python -m pytest tests\test_package_contents.py tests\test_packaging.py -q --basetemp=tmp\pytest-supported-firmware-doc` — **9 passed, 1 skipped**。跳过项为既有 Windows 环境限制。
- `python scripts\package.py` 与 `python scripts\package.py --check` — 重新生成并校验 **111 个文件**的 0.3.0 包。
- `git diff --check` — 通过，无空白错误。
- 该变更只影响文档和发布清单，未修改程序代码，未重新部署 WSL，未重复全量回归。

## 案例索引补充验证

2026-10-21 新增 `cases/` 案例说明索引后执行：

- `python -m py_compile scripts\package.py tests\test_package_contents.py` — 通过。
- `python -m pytest tests\test_package_contents.py tests\test_packaging.py -q --basetemp=tmp\pytest-case-index-final` — **9 passed, 1 skipped**。跳过项为既有 Windows 环境限制。
- `git check-ignore` 验证 case 的固件、rootfs、生成配置和 `repair-results/` 会被排除；案例 README、PoC、模板、修复源码和脱敏结果 JSON 不会被忽略。
- `python scripts\package.py` 与 `python scripts\package.py --check` — 重新生成并校验 **114 个文件**的 0.3.0 包。
- `git diff --check` — 通过，无空白错误。

后续案例精简复核：不保留原始固件、完整 rootfs 或完整 run 压缩包，只保留 PoC、示例配置、修复源码、PoC 计划、生成测试和结果摘要；固件来源、大小和 SHA256 已写入案例卡。

2026-10-21 按上述精简规则复核后执行：

- 删除 case 本地 `archive/`、`archive-manifest.json` 和临时提取目录；保留的 case 内容合计 **15,996 bytes**。
- `result-summary.json` 只保留 0.3.0 run `20261021-024629-b18f2722`，不再登记旧版本 run。
- 3 个结果 JSON 解析通过。
- `python -m py_compile scripts\package.py tests\test_package_contents.py` — 通过。
- `python -m pytest tests\test_package_contents.py tests\test_packaging.py -q --basetemp=tmp\pytest-case-slim-final` — **9 passed, 1 skipped**。跳过项为既有 Windows 环境限制。
- ZIP 边界检查确认包含 PoC、修复源码、PoC 计划、生成测试和结果摘要，不包含 `archive/`、`.ZIP`、`.bin` 或 `.tar.gz`。
- `git check-ignore` 确认固件、rootfs、生成配置和 `repair-results/` 被排除；案例 README、PoC、模板、修复源码和结果 JSON 不被排除。
- `python scripts\package.py` 与 `python scripts\package.py --check` — 重新生成并校验 **120 个文件**的 0.3.0 包。
- `git diff --check` — 通过，无空白错误。

## CVE-2024-57595 案例补充验证

2026-10-21 完成 PoC 方法验证并整理团队案例后执行：

- `python -m py_compile cases/dlink/dir825b-2.03/cve-2024-57595/poc/poc_trigger.py` — 通过。
- `python -m json.tool cases/dlink/dir825b-2.03/cve-2024-57595/results/poc-validation.json` — 通过。
- `python -m pytest tests/test_package_contents.py tests/test_packaging.py -q --basetemp=tmp/pytest-cve2024-poc-doc` — **9 passed, 1 skipped**。跳过项为既有 Windows 环境限制。
- `git check-ignore` 确认本地官方固件 ZIP 位于被忽略的 `cases/**/archive/**`，不会进入 Git 或发布包。
- `python scripts/package.py` 与 `python scripts/package.py --check` — 重新生成并校验 **122 个文件**的 0.3.0 包。
- `git diff --check` — 通过，无空白错误。

本补充未调用模型、未执行 `repair run`、未部署新版本，也未重复全量回归。

## 受限 POST/多步协议实现验证

2026-10-21 为 CVE-2024-57595 增加受限 `http-ascii-auth-form-multi-step-port80` 协议和空文件 marker 验收后，在 Windows 源码工作区执行定向测试：

- 协议、多步执行、runtime 能力、doctor、plan、验证安全、配置和发布清单：
  `python -m pytest tests/test_firmware_protocol.py tests/test_firmware_http_multi_step.py tests/test_firmware_runtime_capabilities.py tests/test_firmware_doctor_capabilities.py tests/test_firmware_plan.py tests/test_firmware_verification_safety.py tests/test_config_validation.py tests/test_package_contents.py -q --basetemp=tmp/pytest-cve2024-protocol-core` — **69 passed, 4 skipped**。跳过项为 Windows 无法创建 Unix socket 的既有集成用例。
- intake/profile/BootPlan 兼容性：
  `python -m pytest tests/test_firmware_intake.py tests/test_firmware_boot_plan.py -q --basetemp=tmp/pytest-cve2024-protocol-intake` — **17 passed, 1 skipped**。
- 旧 GET/HEAD 案例兼容子集：**3 passed**。
- 所有主要修改模块执行 `python -m py_compile` — 通过。
- 文档更新后复核发布清单和打包契约：
  `python -m pytest tests/test_package_contents.py tests/test_packaging.py -q --basetemp=tmp/pytest-cve2024-protocol-final-doc` — **9 passed, 1 skipped**。
- 首次真实 marker reproduce 暴露 `execute_steps()` 未把 `firmware.poc_request_timeout` 传给 `SessionControl.deliver()`，认证页仍受默认 6 秒传输超时影响。修复后新增超时传递测试：
  `python -m pytest tests/test_firmware_http_multi_step.py tests/test_firmware_plan.py tests/test_firmware_verification_safety.py -q --basetemp=tmp/pytest-marker-timeout-fix` — **18 passed, 4 skipped**。

实现范围包括：封闭协议驱动、URL 编码表单 POST、有限 Cookie/隐藏字段捕获与重放、声明式多步执行、marker 路径和文件类型安全检查、doctor 能力判断、fixed checks、PoC plan、生成测试、reproduce、replay、redeploy verify 和模型摘要脱敏。默认 GET/HEAD 请求在不新增协议字段时保持原语义。

本节只证明定向测试和代码集成。未在 WSL 部署该未打包源码状态，未执行真实 CVE-2024 doctor/reproduce/run/verify，未调用模型，未启动真实 FirmAE/Greenhouse，也未重复全量回归。

完成上述实现和文档同步后重新执行：

- `python scripts/package.py` — 生成 **125 个文件**的 `dist/project-vuln-repair-0.3.0.zip` 与同名 `.zip.sha256`；
- `python scripts/package.py --check` — checksum、固定根目录、文件列表、CRC 和逐文件源码字节一致性通过；
- ZIP 边界检查确认不包含本地配置、固件 ZIP/BIN、rootfs、历史 `repair-results/`、归档、虚拟环境或临时目录；
- `git diff --check` — 通过。

超时修复后的最终 0.3.0 包以 `dist/project-vuln-repair-0.3.0.zip.sha256` 为准；本页不复制最终自引用 checksum。

## wrapper 同位点修正与 relocalize 预算补充

2026-10-22 针对 CVE-2024-57595 的真实失败证据补充以下控制逻辑：

- wrapper 候选因正常控制请求被破坏、触发请求传输/功能失败、marker 仍创建或生成测试回归而失败时，先保留原 site 和 `mode=wrapper`，给模型一次只修正 `repair_entry` 判定逻辑的机会；第二次失败仍按旧策略 relocalize，leaf 候选不启用该重试。
- 同位点修正由控制器硬校验：模型不能把该修正换成新 site 或 leaf；如果证明该调用层无法保留必要行为，仍必须使用 semantic rejection。
- 修正提示包含模型上一版 `repair_entry` 源码、结构化 replay/测试反馈，并明确禁止“整条厂商命令出现任意 shell 元字符就阻断”的粗策略。
- regression/independent 的 pass 测试复用已确认恶意触发时，在 baseline oracle 前直接判为测试设计错误；若变体仍进入 oracle，反馈会明确 marker 触发不能作为 pass 测试。
- relocalize 默认查询预算调整为 16；案例 YAML 显式配置仍优先，当前 CVE-2024-57595 案例若写为 8，需要按续测命令改为 16。
- wrapper patch record 记录最终写入 candidate 的 implant bytes、改写前 bytes、原 callee GOT offset、改写后的 load 指令和 trampoline offset，避免审计记录与候选二进制不一致。

定向验证在 Ubuntu-24.04 / WSL 的项目测试虚拟环境中执行，pytest 临时目录位于 Ubuntu 原生 `/home/lumu/tmp`：

- 精确节点组合首轮 **13 passed, 1 failed**；唯一失败是新增 prompt 测试断言未考虑提示文本换行，修正测试断言后该用例单独复跑通过。
- 相关覆盖包括 wrapper 植入和原调用保留、leaf 旧失败路径、同 site/mode 硬约束、pass 测试复用恶意触发拒绝、marker 验证分类、配置默认值与案例覆盖、patch record 和 proposal prompt。
- 修改模块与测试执行 `python -m py_compile` 通过；`git diff --check` 通过。
- 重新执行 `python scripts/package.py` 与 `python scripts/package.py --check`，生成并校验 **127 个文件**的 0.3.0 包。

本补充未部署 WSL 固定安装路径，未执行全量回归，未调用真实模型，也未运行新的 `repair run` 或独立 verify。

## baseline 复用与受控重试补充

2026-10-22 针对 CVE-2024-57595 真实 run `20261022-181026-c76a4396` 暴露的冗余 `httpd-2` 重启和 `httpd-3` readiness 前崩溃补充以下控制逻辑：

- `baseline-fixed-checks` 在执行前先读取当前 live target 身份；PID/SHA 均仍绑定到 baseline 时直接复用该实例，不再无条件重启。
- 当前 target 缺失、SHA 不匹配或身份查询失败时，仍按原安全规则重启到 baseline。
- baseline 重启若因 `target_start_failed` 失败，只立即受控重试一次；第一次失败的 launch exit 以 PID、信号、阶段和 PC/RA 等中性字段保存到 warning，不携带本地日志路径。
- 非 `target_start_failed` 不重试；连续第二次启动失败直接失败并保留第一次 warning。
- 候选 replace/restart 与候选 pre-ready 崩溃不启用该重试。候选启动失败仍作为候选失败证据进入 failure triage / relocalize，不会被 baseline 重试掩盖。
- 复现成功后的 baseline 恢复同样复用该受控重启入口。

定向验证在 Ubuntu-24.04 / WSL 的项目测试虚拟环境中执行，pytest 临时目录位于 Ubuntu 原生 `/home/lumu/tmp`：

- `python -m pytest tests/test_firmware_loop.py -q -k "baseline_checks_reuse_ready_baseline_without_extra_restart or baseline_checks_restart_when_live_target_is_wrong or baseline_restart_retries_one_target_start_failure or baseline_restart_does_not_retry_non_start_or_repeated_failure or pre_ready_candidate_exit_relocalizes_with_sanitized_fault or reproduction_failure_surfaces_restart_failure"` — **6 passed**。
- `python -m py_compile repair_tool/firmware/loop.py tests/test_firmware_loop.py` — 通过。
- `git diff --check -- repair_tool/firmware/loop.py tests/test_firmware_loop.py` — 通过。
- 重新执行 `python scripts/package.py` 与 `python scripts/package.py --check`，生成并校验 **127 个文件**的 0.3.0 包；最终 checksum 以 `dist/project-vuln-repair-0.3.0.zip.sha256` 为准。

本节只证明源码逻辑与定向测试。该 baseline 复用/重试修复尚未部署到 WSL 固定安装路径，尚未通过新的真实 CVE-2024-57595 run 验证，未执行全量回归，也未调用模型。

## wrapper 参数保存与 semantic rejection 合同修复

2026-10-22 分析真实 run `20261022-183103-44c71de6` 后修复两个问题：

- 第 1、2 轮 wrapper 候选都在合法 PIN 请求上出现 `valid_pin_control: incomplete_response`。第 2 轮判定函数对合法 PIN 明确返回 0，本应原样调用原函数；根因是 controller 生成的 trampoline 调用 `repair_entry` 后未恢复 MIPS o32 参数寄存器。`repair_entry` 可以破坏 `$a0-$a3`，随后尾跳原函数时原 callee 收到损坏参数。
- trampoline 现在在调用判定函数前保存 `$ra/$gp/$a0-$a3`，调用后恢复全部参数，再根据返回值尾跳原 callee 或阻断。
- 第 3 轮模型返回了 `edits=[] + rejection_reason + retry_scope` 的正确 semantic rejection 形式，但顶层合同校验先按普通 edits 提案拒绝这两个字段。现在空 edits 会先进入既有 semantic rejection 校验；非空 edits 携带 semantic rejection 字段仍被拒绝。
- 保留候选启动安全规则，不改变 relocalize 的 fresh site 要求。

定向验证：

- Ubuntu-24.04 / WSL 既有测试虚拟环境：
  `pytest tests/test_firmware_implant.py -k "wrapper_preserves_original_arguments_across_helper_call or wrapper_implant_preserves_original_call or semantic_rejection_top_level_contract"` — **3 passed**。
- 新增用例中的判定函数显式清空 `$a0/$a1`，若 trampoline 不恢复参数则两个原调用都会跳过副作用；修复后 QEMU 仍保留原调用副作用。
- Ubuntu-24.04 / WSL：
  `pytest tests/test_firmware_loop.py -k "semantic_rejection_relocalizes_without_deploying_candidate or repeated_semantic_rejection_does_not_observe_missing_candidate"` — **2 passed**。
- 未执行全量回归，未部署新版，未再次调用真实模型。

## 测试生成 canonical 触发场景归一化

2026-10-22 分析真实 run `20261022-185908-d1654e62` 后修复测试生成阶段的重复失败：

- 该 run 的 PoC 复现、baseline fixed checks 和 localization 均已完成；失败发生在 `generate-tests`，最终 `contract_information_required`。
- 4 次模型输出中，第 1 次为 JSON 语法错误；第 2 次漏洞场景已完全匹配但部分测试携带无语义空占位；第 3 次把需要认证/timeout 前缀的页面压缩成独立请求；第 4 次漏洞测试遗漏 host/form/step expect 等默认字段，触发“必须逐字复放确认场景”校验。
- `tests_prompt()` 继续提供 controller-owned `confirmed_trigger_scenarios`，并明确要求复制该对象而不是重新默写。
- validator 现在丢弃空 `request:{}` 或空 `steps:[]` 占位；两个非空表示仍会被拒绝。
- 接受 `form_encoding` 作为 `content_type` 的无歧义别名，随后仍进入封闭字段和值校验。
- 当 marker 漏洞测试的 marker、最终 method/path/form 与确认触发场景完全一致时，控制器用自己保存的 canonical 多步场景替换模型重述的前缀。模型修改 payload、path 或 marker 时不会归一化，仍按 near-miss 拒绝。
- 需要认证或 `accept_timeout=true` 的路径仍禁止压缩成独立 request，安全规则未放宽。

定向验证：

- Ubuntu-24.04 / WSL 既有测试虚拟环境：
  `pytest tests/test_firmware_loop.py -k marker_tests_must_preserve_confirmed_trigger_scenario` — **1 passed**。
- 用该真实 run 的 4 次原始模型输出回放新 validator：
  - 第 1 次：仍因 JSON 语法错误拒绝；
  - 第 2 次：通过，生成 4 个测试；
  - 第 3 次：仍因压缩确认多步路径拒绝；
  - 第 4 次：通过，生成 4 个测试。
- 未执行全量回归，未部署新版，未再次调用真实模型。

## candidate 传输重试与 marker 错位 site 修正

2026-10-22 继续分析真实 run `20261022-193857-68a86758` 和无模型对照诊断：

- 无模型 QEMU 诊断确认 `/Q` marker 确实来自 shell `open("/Q", O_WRONLY|O_CREAT|O_TRUNC)`；诊断脚本最初漏传 candidate marker，后续修正后重新判定。
- 在模型曾选择的 `0x00413540` 部署“包含 `/Q` 即阻断”的 wrapper，合法 PIN 可通过但 marker 仍会创建；该 site 未拦截确认触发流。
- 在 handler `0x00412f0c` 内的 `0x004131ec` 部署同一 wrapper，合法 PIN 通过且 candidate 阶段 marker 不再创建。该结果证明 wrapper/trampoline、参数恢复和原调用保留机制可用，失败主因是 localization 选错 command sink。

依据上述证据调整控制策略：

- marker replay 中仅当候选 SHA 身份稳定、失败仅为 `incomplete_response` 且没有任何进程退出时，允许一次审计记录的同 SHA candidate restart 后重放。该规则只作用于 candidate 已完成 fixed checks 后的 replay，不改变候选 pre-ready 崩溃不可重试的安全边界。
- marker 仍创建、响应语义失败或进程退出均不允许 transport retry，保留为决定性候选失败。
- `marker_still_created` 不再触发 wrapper 同 site predicate 修正，直接 relocalize；该类反馈明确提示旧 wrapper site 未拦截确认 marker，应重新对已恢复 handler 做窄过滤 `function_calls` 并选择另一个 command sink。
- 反馈记录失败 wrapper site 和 mode，避免模型重复注册同一错误位点；仍要求 fresh `register_patch_site`，不向模型提供控制器硬编码答案。

定向验证在 Ubuntu-24.04 / WSL 项目测试虚拟环境执行：

- `pytest tests/test_firmware_verification_safety.py tests/test_firmware_loop.py::test_wrapper_same_site_refinement_is_single_and_leaf_compatible tests/test_firmware_loop.py::test_candidate_failure_triage_separates_new_fault_from_unfixed -q --basetemp=/home/lumu/tmp/pytest-marker-retry-focused` — **19 passed**。
- `py_compile repair_tool/firmware/verify.py repair_tool/firmware/loop.py tests/test_firmware_verification_safety.py tests/test_firmware_loop.py` — 通过。
- `git diff --check`（限定上述修改文件） — 通过。
- 重新执行 `python scripts/package.py` 与 `python scripts/package.py --check` — 生成并校验 **127 个文件** 的 0.3.0 包；最终 checksum 以 `dist/project-vuln-repair-0.3.0.zip.sha256` 为准。

本节的无模型诊断只证明 `0x004131ec` 对当前 CVE-2024-57595 触发流有效，不把它写入通用核心或跳过模型 fresh localization。尚未用新版执行真实 `repair run`，未执行全量回归，未调用模型。

## marker 数据表 handler 覆盖门禁

2026-10-22 分析真实 run `20261022-205754-c24ef788` 后补充控制器级约束：

- 该 run 的 PoC 复现、baseline fixed checks、16 次静态查询和 9 次模型调用均完成；失败主因是模型在 `data_table_context` 同时恢复 `0x0041322c` 与 `0x00412f0c` 两个 executable handler 后，只检查前者并把剩余预算用于错误 handler 的 sink 反汇编，最终诚实报告证据不足。
- 新增通用 marker handler coverage 状态：仅当确认故障为 `command_injection_marker`，且模型已经通过确认请求 path/form 字符串的 `ascii_search -> data_reference -> data_table_context` 链恢复出相邻 executable pointer 时才启用。
- 对每个确认字符串的 bounded window 只取最近的左右 executable handler，最多 8 个；地址全部来自模型已经收到的查询答案，不写入 DIR-825 profile 地址，也不把这些 handler 宣称为补丁点。
- 未覆盖 handler 前，控制器拒绝无关 `disassemble`、`register_patch_site` 和 “证据不足”结论；拒绝被写入 query trace，且不消耗主定位查询预算。反馈明确列出未覆盖 handler 的来源和必查 `function_calls` 地址。
- `function_calls` 覆盖规则为：带 `contains` 的过滤查询必须返回至少一个 call；过滤空结果不算覆盖。未过滤查询即使为空也可作为该 handler 无调用的中性证明。
- 覆盖完成后，模型仍必须自己筛选 sink、反汇编精确 site、执行 fresh `register_patch_site` 并输出结论；控制器不指定 site 或补丁模式。

定向验证在 Ubuntu-24.04 / WSL 的项目测试虚拟环境执行，pytest 临时目录位于 Ubuntu 原生 `/home/lumu/tmp`：

- 新增 helper 与集成测试：
  `python -m pytest tests/test_firmware_loop.py -q -k "marker_handler_coverage or localization_marker_gate"` — **2 passed**。
- 现有 marker/localize 相关回归子集：
  `python -m pytest tests/test_firmware_loop.py -q -k "marker or localize"` — **19 passed, 80 deselected**。
- `python -m py_compile repair_tool/firmware/loop.py tests/test_firmware_loop.py` — 通过。
- `git diff --check -- repair_tool/firmware/loop.py tests/test_firmware_loop.py VALIDATION.md` — 通过。
- 重新执行 `python scripts/package.py` 与 `python scripts/package.py --check` — 生成并校验 **127 个文件**的 0.3.0 包；最终 checksum 以 `dist/project-vuln-repair-0.3.0.zip.sha256` 为准。

本节只证明源码逻辑和定向测试。该覆盖门禁尚未部署到 WSL 固定安装路径，尚未用新的真实 CVE-2024-57595 run 验证，未执行全量回归，也未调用模型。

## marker 候选验证窗口与 relocalize 证据合并修复

2026-10-22 继续分析真实 run `20261022-215428-bddc458c`：

- 两轮 wrapper 候选都完成编译、植入、部署和身份校验，目标无崩溃、candidate SHA 稳定，但 `valid_pin_control` 在 5 秒 exploratory 窗口内被误判为 `incomplete_response`。baseline 复现与独立诊断均显示同一合法 PIN 请求需要接近案例的 15 秒请求预算；候选行为验证现在直接使用 `firmware.poc_request_timeout`，不再用较短的 exploratory 值做最终功能判定。旧配置键仅保留兼容，报告中同时记录 `observation_seconds` 和旧字段。
- 同一 handler 的 `function_calls` 宽泛分页与后续 `contains=system` 过滤结果现在合并保留，不再让过滤结果覆盖先前已经看到的 exact call site。该 run 中 `e26` 曾暴露 `0x00413338`，随后 `e32` 的过滤结果把它从 eligibility 状态中抹掉，导致重复注册。
- 已 deferred 的 nomination 会记录原 site entry 和缺失证据；同一 site 在缺失证据未补齐前重复提交会被拒绝且不消耗主查询预算。补齐只读证据后允许重新注册。
- 对 `command_injection_marker`，已知非 command-execution callee（如 `nvram_safe_get`）不能仅凭 request-handler exact-call 链注册为修复点；无 callee 身份时先 deferred。该约束基于漏洞类别通用生效，不写入 DIR-825 地址。

定向验证在 Ubuntu-24.04 / WSL 的项目测试虚拟环境执行，pytest 临时目录位于 Ubuntu 原生 `/home/lumu/tmp`：

- 核心新增/受影响用例：
  `pytest tests/test_firmware_loop.py -q -k "candidate_iteration_uses_full_request_observation_window or marker_call_evidence_merges_broad_and_filtered_pages or command_marker_requires_command_execution_sink or duplicate_deferred_nomination_does_not_burn_query_budget or localization_marker_gate_rejects_bypass_without_charging_budget"` — **5 passed, 97 deselected**。
- marker 子集复验：
  `pytest tests/test_firmware_loop.py -q -k "marker"` — **7 passed, 95 deselected**。
- `python -m py_compile repair_tool/firmware/loop.py tests/test_firmware_loop.py` — 通过。
- `git diff --check -- repair_tool/firmware/loop.py tests/test_firmware_loop.py` — 通过。

本节尚未重新打包、尚未部署 WSL 固定安装路径、尚未执行全量回归、尚未调用真实模型，也不能把上一轮真实 run 解释为新逻辑的成功证据。

## runtime sink differential probe

2026-10-23 针对 CVE-2024-57595 多个静态 `system/_system` 调用点实现受控差分探测：

- 仅当确认故障为 `command_injection_marker` 时启用。首轮 localize 在 marker handler 覆盖完成且模型已看到至少两个 redirectable command sink 后动态执行一次；relocalize 阶段仍可在候选失败后使用剩余候选继续探测。
- 候选只来自 evidence ledger 中模型已经收到的 baseline `function_calls` 答案，必须是 redirectable command-execution 调用；真实候选反馈中已失败的 wrapper site 会被排除。控制器不写入 DIR-825 地址，也不把探测结果变成补丁答案。
- 每个探测使用控制器固定生成的 wrapper：发现 shell 元字符返回非零阻断原调用，否则返回 0 保留原调用。模型不能提供该诊断 wrapper 的判定代码。
- 探测在私有 session 副本上部署，只重放 reproduction 已确认的 marker 触发步骤，观察 marker 是否消失、目标身份是否稳定和失败步骤状态；随后必须回滚 baseline。回滚失败记录为 `infrastructure_failed`，不允许被后续步骤掩盖。
- 探测结果写入 `runtime_sink_probe` evidence 与 `runtime-sink-probes/` 工件，并提供给后续重定位 prompt；结果标记为 diagnostic-only，不能替代新鲜 `register_patch_site`。
- 默认 `firmware_runtime_sink_probe_limit=6`，找到 marker 被阻断的 site 后停止后续探测。
- 修复部署 RPC 哈希读取：probe 现在校验 `replace_target()` 返回的 `target.sha256`，而不是顶层不存在的 `sha256` 字段；部署后成功回滚记录为 `baseline_restored`。

2026-11-13 针对 DAP-1620 / CVE-2025-2620 的简单 GET 致命溢出补充：

- 兼容旧版 PoC 分析结果只包含中性 `requests`、缺少 `protocol/outcome` 汇总字段的格式；仅当所有请求都是 GET/HEAD、无 body 且存在已确认 `fatal_exit` 触发器时，推导为 `http-ascii-get-head-port80` 场景，POST/多步/HNAP 不放宽。
- generic daemon 每次目标启动前清除私有 rootfs 的 `/tmp/.repair_runtime_probe_active`，HTTP readiness 后再创建。fatal 探针 wrapper 在 gate 不存在时返回 0 并调用原 callee，ready 后才返回 1 阻断原 callee，避免启动期必需的 `strcpy/sprintf` 让服务在 readiness 前退出。
- wrapper 通过 MIPS o32 `openat/close` syscall 检查 gate，路径在栈上逐字节构造，避免生成 implant 不允许的 `.rodata` 节；已用真实 DAP-1620 `mod_graph_auth.so` 的 `0x19d0` redirectable call sequence 完成 MIPS32LE 交叉编译、PIC first-RX-LOAD-tail 植入和受控启动验证。
- `firmware_runtime_sink_probe_limit` 默认从 3 调整为 6，保证小型 stripped ELF 中超过 3 个的 redirectable fatal sink 能被完整轮询；仍会尽早停止在决定性结果。

2026-10-23 依据真实 run `20261023-002636-64322675` 继续收口四个控制流问题：

- marker handler coverage 在 reproduction 缺少 confirmed request 明细时，会使用 `fault.request` 中已被 marker 复现确认的同一个请求作为兜底；地址仍只能来自模型已收到的静态查询答案，不引入设备地址。
- nomination 被 deferred 后进入 `registration_recovery_required`：下一轮允许精确 site 反汇编或对应 handler 的 `function_calls`，拒绝无关宽泛查询和重复注册；重复注册保留 `already deferred`、缺失证据和 `budget_charged=false` 语义，不消耗主查询预算。对没有函数元数据的 stripped ELF，可从已返回的 `function_calls` 页面恢复暴露该 site 的查询地址。
- 最终 localization 写入前重新执行语义门禁；cited `model_code_site` 若仍是 deferred/rejected，会被持久化为对应 nomination 状态并拒绝写入成功定位，防止绕过 registration gate。
- marker 查询策略明确优先 `function_calls(handler, contains="system")`，过滤为空才扩展 `_system/popen/exec` 或宽泛分页；同参数重复查询会继续消耗预算，必须在 `next_offset` 或过滤条件上推进。
- 首轮 localize 的 runtime sink probe 改为动态触发：本轮 `function_calls` 答案写入 ledger 后重新计算候选，在 handler coverage 已闭合、确认 marker、模型可见 command sink 至少两个时执行一次受控探测，并把 diagnostic-only 结果放入下一轮 prompt。

定向验证在 Ubuntu-24.04 / WSL 既有项目测试虚拟环境执行，pytest 临时目录位于 Ubuntu 原生 `/home/lumu/tmp`：

- `pytest tests/test_firmware_loop.py tests/test_firmware_verification_safety.py -q -k "marker_handler_coverage or registration_recovery or runtime_sink_probe or runtime_probe_candidates or marker or candidate_iteration_uses_full_request_observation_window or marker_call_evidence_merges_broad_and_filtered_pages or command_marker_requires_command_execution_sink or duplicate_deferred_nomination" --basetemp=/home/lumu/tmp/pytest-four-fixes-final` — **21 passed, 105 deselected**。
- `python -m py_compile repair_tool/config.py repair_tool/firmware/loop.py tests/test_firmware_loop.py` — 通过。
- `git diff --check -- repair_tool/config.py repair_tool/firmware/loop.py tests/test_firmware_loop.py docs/ARCHITECTURE.md VALIDATION.md` — 通过。
- 重新执行 `python scripts/package.py` 与 `python scripts/package.py --check` — 生成并校验 **127 个文件**的 0.3.0 包；交付时以同目录 `project-vuln-repair-0.3.0.zip.sha256` 的实际值为准。

本节只证明源码逻辑和定向测试。runtime sink probe 尚未部署到 WSL 固定安装路径，尚未通过新的真实 CVE-2024-57595 run 验证，未执行全量回归，也未调用模型。

## runtime sink probe 完整场景重放修复

2026-10-23 分析真实 run `20261023-012839-580c22a7` 后修复诊断探针自身的误导性结果：

- PoC 复现计划包含 `home -> login -> authenticated_page -> valid_pin_control -> marker_trigger -> post_trigger_control` 六步；`reproduction.confirmed_ids` 只记录最终确认步骤 `marker_trigger`。旧实现错误地用该集合筛选计划，导致 runtime probe 只发送最终恶意 PIN POST，没有先捕获 `graph_id`、登录和进入认证页面。
- 三个静态 command sink 的 probe 均在 `marker_trigger` 得到 `incomplete_response`，却被记录为 `marker_blocked=false`、`marker_present=false`。模型据此把历史验证有效的 `0x004131ec` 也理解为“未拦截”，最终在 16/16 查询耗尽后诚实拒绝定位。
- probe 场景现在从已验证计划第一步切片到最后一个确认的 `marker_created` 步骤，保留 capture fields、cookies 和认证前缀；确认步骤之后的控制请求不参与诊断触发。
- `incomplete_response`、HTTP/内容/cookie/capture 字段失败现在归类为 `transport_or_session_failure`，结论为 `inconclusive`，`marker_blocked` 与 `marker_present` 均为 `null`，不再冒充“未阻断”或“marker 不存在”。
- marker 仍被创建时明确记录 `marker_present=true`、`marker_blocked=false`；场景完整且 marker 不存在才记录 `marker_blocked=true`。目标崩溃等其他候选失败仍为 `inconclusive`。
- 同一探测阶段出现 `transport_or_session_failure` 时立即停止后续 sink，写入 warning，避免把同一个无效场景重复烧完 3 个候选。
- 复查同类错误后进一步收口：传给模型的 runtime probe 投影保留 `failure_kind` 和 `failed_steps`；此前差分探针已证明 `marker_present=true` 的 site 不再进入后续候选；candidate replay 的受控传输重试若仍失败，分类使用第一次可重试失败的位置，避免第二次执行推进到更晚步骤后把诊断从 pre-trigger 误标为 trigger。

定向验证在 Ubuntu-24.04 / WSL 既有项目测试虚拟环境执行，pytest 临时目录位于 Ubuntu 原生 `/home/lumu/tmp`：

- `pytest tests/test_firmware_loop.py -q -k runtime_sink_probe --basetemp=/home/lumu/tmp/pytest-runtime-probe2` — **7 passed, 105 deselected**。
- 同类错误复查子集：
  `pytest tests/test_firmware_loop.py -q -k "runtime_sink_probe or runtime_probe_candidates" --basetemp=/home/lumu/tmp/pytest-similar-errors-a3` — **9 passed, 104 deselected**。
  `pytest tests/test_firmware_verification_safety.py -q -k "transport_retry or transport_failure or marker_still_created" --basetemp=/home/lumu/tmp/pytest-similar-errors-b3` — **4 passed, 14 deselected**。
- `python -m py_compile repair_tool/firmware/loop.py tests/test_firmware_loop.py` — 通过。
- `git diff --check -- repair_tool/firmware/loop.py tests/test_firmware_loop.py docs/ARCHITECTURE.md VALIDATION.md` — 通过。

本节修复后的包尚未部署到 WSL 固定安装路径，尚未再次调用真实 GLM-5.3，也未执行全量回归。旧 run 中“`0x004131ec` 可拦截当前 marker”的结论只保留为此前无模型诊断证据，不能当作新版真实修复成功。

## offline verify 多步 fixed-check 协议兼容

2026-10-23 真实 run `20261023-015556-7ca0e8ea` 已得到 `validated_candidate` 后，独立 `repair verify` 首次在离线校验处失败：

- run 内部证据完整：final rollback/redeploy、fixed checks、marker replay 和 4 个生成测试均通过；失败不是候选证据被篡改。
- `verify_firmware_run()` 校验存储 fixed checks 时未传入 run config 中的 `http-ascii-auth-form-multi-step-port80`，导致 `_validate_checks()` 回退到默认 `http-ascii-get-head-port80`，随后拒绝同一协议的合法多步 check。
- 现在离线 verify 会按 `firmware.protocol`（缺省才是旧 GET/HEAD 协议）校验 stored checks。

定向验证：

- Ubuntu-24.04 / WSL：
  `pytest tests/test_firmware_loop.py -q -k "verify_firmware_run or record_baseline_bytes" --basetemp=/home/lumu/tmp/pytest-verify-protocol` — **2 passed, 112 deselected**。
- `python -m py_compile repair_tool/firmware/loop.py tests/test_firmware_loop.py` — 通过。

## CVE-2024-57595 真实闭环与团队案例归档

2026-10-23 真实 run `20261023-015556-7ca0e8ea` 在 0.3.0 固定安装中完成闭环：

- PoC 复现：六步首页字段捕获、登录、认证页确认、合法 PIN、8 字节注入 PIN 和触发后控制全部通过；baseline 中 `wps_pin=';>/Q ;#` 创建 `/Q`。
- 模型定位：GLM-5.3 通过受限 ELF 查询定位 `0x004131ec` 的 `_system` 调用，并完成本会话 fresh `register_patch_site`。
- runtime sink differential probe：完整重放认证前缀和 marker 触发步骤，证明阻断该调用后 marker 消失、目标身份稳定，并成功回滚 baseline；该证据保持 diagnostic-only。
- 修复：模型提交 `mode=wrapper`，模型函数仅判定 shell 元字符；控制器生成 trampoline，合法命令重调原 `_system`，恶意命令直接返回，不再破坏合法 PIN 保存。
- 最终验证：固定检查 1/1，marker replay 稳定，生成测试 4/4，状态 `validated_candidate`。
- 独立 verify：修复 offline fixed-check 协议兼容问题后，对同一 run 复核为 `verified_with_cleanup_warnings`。回滚 baseline、基线漏洞复现、候选重部署、fixed checks、marker replay 和 4 个测试均通过；两个 warning 均为非 root 进程无法删除 root 持有的临时 `host-rootfs` 目录。

团队归档目录为 `cases/dlink/dir825b-2.03/cve-2024-57595/`，已保留声明式 PoC、输入模板、模型 proposal、`repair.c`、`repair.o`、实际 patched candidate、patch record、run 报告、生成测试、定位与差分探测结果、独立验证证据和团队摘要。已校验 candidate SHA256 为 `9045157760a96ef8b8a046b3f1d90356960e5ec05b86fda62fc445276c5798bf`，源码与对象 SHA256 分别为 `f95f9a690791818580ac55feed80f2bc2c6f325e57149622045a74cefc2976aa`、`094d18d81fc030d918ebb89b23f5e43f61a540ae739fd598e56b0d4b1d5543e6`。

归档整理已完成个人路径、挂载路径和 API key 扫描，未发现泄漏；未保存原始固件、rootfs、完整模型响应或完整 `repair-results/`。本次归档未调用模型，未执行全量回归；只保留上述真实 run 与独立 verify 证据。

## 0.3.1 专业项目文档重构

2026-10-25 参考 uv、pytest 与 Binwalk 等开源项目的文档分工，重构 0.3.1 文档但不改变程序行为：

- 新增 `docs/README.md` 文档地图、推荐阅读顺序和写作规则；
- 新增 `docs/CONTRIBUTING.md`，覆盖开发环境、定向测试策略、代码分层、提交前检查、PR 描述和案例/文档贡献；
- 新增 `docs/SECURITY.md`，覆盖安全报告流程、信任边界、运行时隔离、FirmAE wrapper、模型数据外发和关键不变量；
- 重写顶层 README：保留入口定位、当前能力、系统要求、Ubuntu 快速开始、最小工作流、命令参考、文档索引、仓库布局和验证状态；
- 重写 `docs/OPERATIONS.md`：按安装、配置、路线 A、wrapper、结果解释、更新、打包、隐私和故障处理组织；
- 修正 `docs/ARCHITECTURE.md` 末尾旧结论，明确当前真实闭环为同一 DIR-825 样本上的 CVE-2025-6291 与 CVE-2024-57595。

定向验证：

- Windows 本机：`PYTHONPATH=.test-python;.linux-python` 下执行 `python -m pytest tests/test_packaging.py tests/test_package_contents.py tests/test_config_validation.py -q --basetemp=tmp/pytest-docs-rewrite` — **16 passed, 1 skipped**；跳过原因是 Windows 缺少 POSIX `fcntl`，与既有测试说明一致。
- `python -m py_compile scripts/package.py` — 通过。
- `python scripts/package.py` 与 `python scripts/package.py --check` — 生成并校验 **141 个文件**的 0.3.1 包；发布包 SHA256 以 `dist/project-vuln-repair-0.3.1.zip.sha256` 的当前值为准。
- 对 README/docs/cases 的 Markdown 文本扫描个人路径、挂载路径和用户名，未发现泄漏；`REPAIR_API_KEY` 仅作为环境变量示例出现。

本节仅为文档与发布包检查。未修改程序代码，未部署 WSL，未执行部署后全量回归，未调用模型，也未产生新的固件修复结论。

## 0.3.1 产品定位收敛补充

2026-10-25 按项目决策将当前产品定位收敛为 **IoT 固件大模型自动漏洞修复系统**：

- README、架构说明、操作手册、贡献指南、安全策略和变更记录不再把历史源码项目修复路线作为当前能力或使用方式介绍；
- 顶层流程、系统要求、配置示例和代码组织说明改为固件路线优先；
- 0.0.x–0.1.x 仅作为控制器早期执行、测试、模型契约、报告和打包机制的历史阶段保留，不再作为当前产品卖点；
- `repair_tool/workflow.py` 及相关历史实现未删除，代码仍保留在仓库中，只是不再作为当前团队文档的推荐工作流。
- `tests/test_packaging.py` 的文档示例测试同步改为校验固件案例配置，不再强制操作手册包含源码项目 YAML。

定向验证：

- Windows 本机：`PYTHONPATH=.test-python;.linux-python` 下执行 `python -m py_compile tests/test_packaging.py` — 通过。
- `python -m pytest tests/test_packaging.py tests/test_package_contents.py tests/test_config_validation.py -q --basetemp=tmp/pytest-firmware-docs-2` — **15 passed, 1 skipped**；跳过原因仍为 Windows 缺少 POSIX `fcntl`。
- 对 README、docs、cases、本验证账本的当前产品说明和 AGENTS 执行历史源码模式关键词扫描；除本节记录本次收敛决策外，当前使用文档无匹配。

本节只改变文档与发布一致性测试，不删除历史实现，未部署 WSL，未执行全量回归，未调用模型。

## GO-RT HNAP probe 与请求源头定位修复

- 2026-11-03 针对 GO-RT 连续失败完成三项定向修复：HNAP patch-site probe 的正常控制请求显式使用 session transport 响应窗口；marker 命中但控制响应不完整时标记 `probe_contract_failed`，不再记录为干净 hit；新增只读 `request_source_dataflow` 查询并自动播种，用于区分确认请求字段的直接源参数和派生指针。
- Ubuntu 24.04 WSL 定向验证：`7 passed`，覆盖 HNAP probe 响应窗口、marker/control 组合分类、查询审计与历史压缩、自动播种、真实 MIPS 合成 ELF 直接/派生来源区分。随后补跑相关兼容定向集合 `15 passed`。
- 对当前 GO-RT 目标 ELF 做只读静态解析：`HTTP_SOAPACTION` 有三处读取函数；`hnap_main` 后续调用主要是派生指针，`soapcgi_main` 存在直接源参数调用。该检查未启动 rehost、未修改固件、未调用模型。
- 重新执行 `python scripts/package.py` 与 `python scripts/package.py --check`，0.3.2 发布包为 157 个文件；最终 SHA256 以下方发布记录和 `dist/project-vuln-repair-0.3.2.zip.sha256` 为准。
- 本节修复尚未经过新的真实 GO-RT `repair run` 验证；不能据此声称 GO-RT 已修复成功。未执行全量回归。

## Phase 7E 控制器计划直执行与事务授权隔离

2026-11-08 完成 Phase 7E 收口，未调用真实模型、未部署固定路径、未执行全量回归。

已实现：

- 新增 fresh `controller_code_site` 证据。单点 source plan 授权前会重新读取当前 baseline ELF 的完整 redirectable call bytes，并绑定 direct source、capacity、dominance、source field 与 argument index；派生指针不能注册为 source anchor。
- 新增 controller proposal 通道。单点 `input-boundary-normalizer` 直接复用 controller intent 的 structured edit；multi-site 直接复用最终 transaction edits。`propose()` 在 `trigger_still_crashes` 后得到有效 controller plan 时保存 `controller-proposal.json` 并直接返回，不再调用修复模型抄写 JSON。
- 新增 controller proposal 强绑定校验：plan id、site、expected bytes、effect 参数、termination/fallback、required evidence、edit 数量、顺序和 transaction id 必须与当前授权完全一致。
- multi-site 事务拆分 replay-only draft 与最终授权。draft 只构建、部署、执行 normal/trigger 差分并回滚；失败不会进入 `_controller_transaction_plans`，也不能转换为 proposal。combined replay 成功后才生成最终 authorization 并写入 transaction id。
- 修复两个测试暴露的兼容问题：最小化 workflow 缺少 `_semantically_rejected_sites` 时不再 AttributeError；无 reproduction 的 conclusion payload 不强制构建 planning view。

定向验证：

- Windows：`python -m pytest tests/test_firmware_loop.py -k "source_boundary_probe_promotes or multi_site_transaction_selects or multi_site_replay_failure" -q` — 3 passed。
- Ubuntu-24.04 WSL 既有项目 venv（开发定向验证，不是部署测试）：
  - `tests/test_firmware_loop.py -k "source_boundary or multi_site or controller_proposal or capacity_plan or runtime_sink_probe"` — 14 passed, 221 deselected。
  - `tests/test_firmware_implant.py tests/test_firmware_repair_plan.py tests/test_firmware_repair_templates.py tests/test_firmware_repair_graph.py tests/test_firmware_property_probe.py tests/test_firmware_repair_strategies.py tests/test_evidence_audit.py` — 119 passed, 1 skipped。
- `python -m py_compile repair_tool/firmware/evidence.py repair_tool/firmware/loop.py repair_tool/firmware/repair_plan.py tests/test_firmware_loop.py` — 通过。
- `git diff --check` — 通过。

边界：以上证明 controller source plan、multi-site draft/final 隔离、proposal 绑定和合成 MIPS 模板链路可用；不表示 GO-RT 已修复成功。本节修改尚未经过真实 GLM-5.3、真实 GO-RT candidate 部署、独立 verify 或部署后全量回归。

## GO-RT controller plan 触发修复

2026-11-08 部署前检查发现真实候选失败反馈的分类位于 `failure_triage.category`，而 `propose()` 仅读取顶层 `category`，导致 `trigger_still_crashes` 后 Phase 7E 源头/多位置 controller plan 不会启动。

- 已新增统一分类读取：顶层 `category` 优先，缺失时读取嵌套 `failure_triage.category`。
- 其他失败类别仍不触发 controller plan，也不会调用修复模型。
- 该修复只改变 controller plan 的触发入口，不放宽 source boundary、dominance、capacity 或 multi-site replay 授权门禁。

定向验证：

- Windows：`tests/test_firmware_loop.py -k "controller_source_plan_accepts_nested_failure_triage_category or source_boundary or multi_site or controller_proposal or capacity_plan"` — **7 passed, 231 deselected**。
- `python -m py_compile repair_tool/firmware/loop.py tests/test_firmware_loop.py` — 通过。
- scoped `git diff --check` — 通过。

本节尚未经过真实 GO-RT `repair run` 验证，不能据此声称 GO-RT 修复成功。

## Phase 7E input lookup return 源头修复

### 2026-11-09 capacity oracle 观测链路修复

已实现：

- request-scoped capacity decision：normal / trigger 记录分别必须有观测，
  normal NUL 决定 safe bound，trigger 在 safe bound 前提前终止会显式拒绝；
- capacity marker audit：记录 guest marker 路径、存在性、大小、SHA-256，
  并保留 `capacity-marker.raw`；
- `records=[]` 的零观测被分类为 `probe_observation_missing` /
  `probe_marker_missing` / `probe_marker_empty`，不再误报
  `normal_terminated_prefix_missing`；
- source boundary 的 probe infrastructure failure 显式为
  `capacity_probe_failed`，evidence `affects_site_fact=false`，候选保持 open；
- source-first 升级视图携带 `infrastructure_pending`，下游
  `hit_but_unfixed` 位点不得重新注册；
- 模型 payload 携带 capacity failure、marker audit 和明确语义，防止把
  控制器观测失败当作源头能力不足。
- normal 多样本采集边界：capacity replay 复用 confirmed normal control，
  并重放 generated tests 中已通过 baseline oracle 的去重 HNAP pass 请求；
  不凭空合成 near-boundary 值；trigger 仍来自 confirmed plan；decision
  记录样本数和来源。

定向验证：

```text
Windows 定向集合：
tests/test_firmware_loop.py -k "runtime_capacity or source_probe_failure or source_capacity_probe_failure or request_scoped_capacity or capacity_infrastructure"
8 passed, 1 skipped

Ubuntu 24.04 WSL /home/lumu/tools/project-vuln-repair/.venv 定向集合：
tests/test_firmware_loop.py -k "runtime_capacity or source_probe_failure or source_capacity_probe_failure or request_scoped_capacity or capacity_infrastructure or workflow_ask_passes_firmware_deadline or firmware_round_cap_and_shared_repair_deadline"
+ tests/test_firmware_repair_strategies.py
11 passed
```

未执行：

- 未调用真实模型；
- 未运行全量回归；
- 尚未证明 GO-RT `0x00411f8c` 的 return capacity 可建立。

已重新打包并校验：

```text
dist/project-vuln-repair-0.3.2.zip
Files: 179
最终 checksum 以 `dist/project-vuln-repair-0.3.2.zip.sha256` 为准。
```

该包尚未部署到固定路径。

2026-11-08 完成 input lookup return 源头的机器码级修复，未调用真实模型、
未部署固定路径、未执行全量回归。

已实现：

- source boundary 候选按真实 crash route 过滤，confirmed input lookup 优先于
  非路径上的低地址 direct consumer；
- `return_normalization` gate 保留原 lookup 的 `$v0/$v1`，只恢复参数和调用
  控制状态，不再把调用前返回寄存器写回 caller；
- controller-only `return_capacity_gate` 的调用顺序为先调用原 lookup、再进入
  只读 observer、最后恢复并返回原 lookup 结果；
- return capacity observer 仅由控制器生成，模型 proposal 不能提交
  `diagnostic_return_capacity` effect；
- 移除 structured gate 在最终写入 implant 阶段的重复重发，保留一次以最终
  implant 地址为基准的 Patch IR 重发。

定向验证：

- Ubuntu-24.04 WSL 既有项目 venv（开发定向验证，不是部署测试）：
  - `tests/test_firmware_arch.py` bounded normalization / return capacity /
    split replay 3 个用例；
  - `tests/test_firmware_implant.py` direct-JAL bounded normalizer、
    direct-JAL return normalizer、return capacity gate、split-JALR
    normalizer、structured effect schema 5 个用例；
  - `tests/test_firmware_loop.py` actual crash handler lookup 选择、
    return normalization plan 绑定 2 个用例；
  - 合计 **11 passed**。
- `python -m py_compile` 与 scoped `git diff --check` 通过。

边界：静态测试证明 return capacity gate 先调用原 lookup 再进入 observer；
合成静态 MIPS 二进制没有 `/proc/self/mem` 运行环境，因此该用例不宣称完成
真实只读读数。真实容量证据仍必须在 GO-RT runtime session 中产生。本节修改
尚未经过真实 GLM-5.3、真实 GO-RT candidate 部署、`validated_candidate` 或
独立 verify。

## GO-RT 真实流中断与受控恢复

## GO-RT 真实流中断与受控恢复

2026-11-08 用户批准真实模型外发后，Phase 7E input lookup return 包已部署到
固定路径并运行 GO-RT 正式案例。doctor 为 `ready`。run
`20261108-214116-0608ddb2` 在 `runtime-sink-probe` 阶段结束：

- 真实通过：PoC 分析、normal HNAP control、4000 字节 `SOAPAction`
  fatal 复现、baseline fixed checks、测试生成、baseline oracle 3/3、
  runtime target identity，以及前 17 次模型调用。
- 第 18 次 relocalize：已连接并收到 42893 字节，下载线程停止，但没有
  `[DONE]` 或 `finish_reason`；旧版本按
  `Model stream ended without finish_reason; partial response saved`
  终止为 `infrastructure_failed`。
- 该 run 的 `request_source_dataflow` 已确认真实 crash route 内
  `hnap_main` 的 `0x00411f8c getenv("HTTP_SOAPACTION")`，并列出
  `soapcgi_main`/`wfadev_main` 中不在当前 crash route 的其他 lookup。
  因此后续源头探测应优先 `hnap_main:getenv`，不能退回更低地址的非路径
  direct consumer。
- 未进入 return capacity oracle、source boundary plan 或 candidate 部署；
  不能声称 GO-RT 修复成功。

针对该失败新增的安全恢复边界：

- 只有部分流响应未被控制器消费、下载线程已停止、已连接且收到非零字节、
  `complete=false`、`finish_reason=null` 时才可恢复；
- 仅 `poc-analysis`、`localize`、`generate-tests` 三个幂等调查/生成阶段
  可同参数重试一次，`repair` 提案阶段仍禁止重放；
- 每次恢复前归档 `progress.json`、`partial-response.json` 和包含 stage、
  字节数、reasoning/answer 长度、worker 状态的 `stream-retry.json`；
- 超时、HTTP 错误、零字节连接、非流式损坏和完整输出解析失败维持旧规则。

定向验证：Windows 本机 `python -m pytest tests/test_model.py -q` —
**33 passed**；`python -m py_compile repair_tool/model.py tests/test_model.py`
通过。未执行全量回归，未重复真实模型调用；新包部署后的 GO-RT 复测结果
需在运行后追加。

## 0.3.0 未验证项

- 未执行 Greenhouse，也未验证其兼容性。
- 未验证额外固件架构、协议或 runtime 后端。
- 未验证真实 DIR-825 硬件。

后续部署必须遵循 `AGENTS.md`：安装或更新固定 Ubuntu 路径，保留用户资料，对该部署版本只执行一次全量回归，并把结果记录到本页或新的对应发布记录。
## P0–P2 source-first 升级与共享约束账本（2026-11-09）

### 已实现

- `source-first escalation gate`：
  - 触发条件为至少 2 个 downstream site 被真实 runtime 证明
    `hit_but_unfixed`；
  - 且存在真实 crash route 内未失效的 confirmed input lookup；
  - 触发后搜索层从下游 copy/sink 切换到 lookup return boundary。
- exact-site navigation packet：
  - 提供唯一要求的 redirectable lookup 地址；
  - 包含 call bytes、序列、函数范围、source evidence 和允许动作；
  - 不允许模型继续把附近地址当作位点。
- gate 硬约束：
  - exact lookup 注册放行；
  - 已 retired 的下游位点重新注册被拒绝；
  - 错误注册反馈携带 required exact site、retired sites 和共享约束；
  - 不消耗 query budget。
- `repair-shared-constraints-v1`：
  - downstream 假设标记为 `contradicted_by_runtime`；
  - source 假设保留 `not_probed` / controller probe 结果；
  - 同步进入 localization payload、repair planning view 和 gate feedback。

### 定向验证

命令（Windows 开发环境，仅定向测试）：

```text
python -m pytest tests/test_firmware_loop.py -k "source_boundary_candidates or source_boundary_prefers or source_first_escalation or source_boundary_probe_promotes" -q --basetemp=tmp/pytest-source-first6
```

结果：`4 passed, 237 deselected`。

同时通过：

```text
python -m py_compile repair_tool/firmware/loop.py tests/test_firmware_loop.py
```

追加 proposal 阶段穿透验证：

```text
python -m pytest tests/test_firmware_implant.py -k "proposal_prompt" -q --basetemp=tmp/pytest-p0-p2-prompts-all
```

结果：`2 passed, 3 skipped`。skip 为 Windows 缺少 POSIX 编译工具链的既有
集成用例；两条 prompt 逻辑测试通过，确认共享约束和 source-first 边界语义
进入 repair prompt。

追加 P2 相似案例检索验证：

```text
python -m pytest tests/test_firmware_repair_analogy.py tests/test_firmware_implant.py -k "repair_analogy or proposal_prompt" -q --basetemp=tmp/pytest-p2-analogy
```

结果：`4 passed, 3 skipped`。确认 HNAP fatal 事实可检索
`input_lookup_return` 类比，proposal prompt 会展示 lesson/avoid，且类比
结果不包含地址、不证明 ownership、不授权编辑。

触发链路追加验证：

```text
python -m pytest tests/test_firmware_loop.py -k "source_first_escalation" -q --basetemp=tmp/pytest-source-first-live2
```

结果：`2 passed`。覆盖两个 decisive runtime non-dominating 结果将 site
加入 retired 集合，并使 confirmed lookup 升级为 required exact site。

Capacity 共享性记录追加验证：

```text
python -m pytest tests/test_firmware_loop.py -k "runtime_capacity_records" -q --basetemp=tmp/pytest-capacity-shared
```

结果：`1 passed`。确认 normal/trigger 多指针、多映射时 decision 显式输出
`multiple_pointers_observed`、`multiple_mappings_observed` 和
`unknown_multiple_pointers`，不会误称稳定单一存储。

### 未验证

- 未部署 WSL 固定路径。
- 未调用真实模型。
- 未执行 GO-RT 真实 repair run。
- 未运行全量回归。
- source capacity / dominance / return normalization 仍需真实 run 中
  controller probe 证明；升级 gate 本身不授权补丁。

## 2026-11-09 return capacity 阶段 marker 与终局分类修复

- `diagnostic_return_capacity` observer 新增 `/tmp/PSE<site>` 和 `/tmp/PSF<site>` 阶段 marker：entry marker 证明 observer 已进入，complete marker 证明容量记录写出流程完成；完整记录仍写入 `/tmp/PSC<site>`。
- controller 读取并审计三个 marker 的 guest 路径、存在性、大小和 SHA-256，原始字节分别保存为 `observer-entry-marker.raw`、`observer-complete-marker.raw` 和 `capacity-marker.raw`。
- 零观测细分：entry 缺失为 `probe_gate_not_reached`；entry 存在但 complete 缺失为 `probe_observer_incomplete`。二者均为 controller diagnostic failure，不影响 site 事实。
- source capacity probe 对新的阶段失败沿用同 site 一次受控重试；重试耗尽后，若只剩 input-boundary 开放策略，外层终局映射为 `infrastructure_failed / controller_capacity_probe_failed`，不再误报为 `localization_failed`。
- 定向验证：`python -m pytest tests/test_firmware_loop.py -k "capacity_plan or source_capacity or probe_terminal or return_capacity or strategy_search or stage_markers or capacity_stage" -q --basetemp=tmp/pytest-capacity-stage3` — **6 passed, 252 deselected**；`py_compile` 与 `git diff --check` 通过。
- 本节尚未重新打包、尚未部署 WSL、尚未调用真实模型，也未执行全量回归。

### 真实 run 复验与补充修正

- 包 `838d9a58778cd0d52118e01279cf1d9a5a1dd5fa038f94583e532c29ecdaaa04` 部署到
  `/home/lumu/tools/project-vuln-repair` 后，GO-RT doctor 为 `ready`。
- 真实 GLM-5.3 run `20261109-223942-a28f2696` 通过 PoC 复现、baseline fixed
  checks、测试生成、首轮定位和候选验证，进入第 3 轮时发现补充代码存在
  `NameError: name 'cls' is not defined`。该异常来自 `_return_capacity_proposal`
  所在方法缺少 `@classmethod` 装饰器，不是模型或 runtime 行为。
- 已补充装饰器并复跑同一定向集合：**6 passed, 252 deselected**，`py_compile`
  与 `git diff --check` 通过。该修复尚未重新打包、部署或再次调用真实模型。

### 第二次真实复验

- 修正包 `63277aa9dcc8a0b7203968325c9f7a0a30cf973c3df1573e13c0aacbf04f618c`
  部署后 doctor 为 `ready`。真实 run `20261109-230129-905e485a` 复现 PoC、
  baseline、定位、测试生成和首轮语义裁决；模型明确拒绝下游
  `sobj_add_string` block-only 方案，并把 `0x00411f8c` 的
  `getenv("HTTP_SOAPACTION")` 源头列为首选。
- 第 2 轮进入容量探针时仍报 `NameError: name 'cls' is not defined`。进一步
  定位发现还有第二处实例方法内直接使用 `cls` 构造 stage marker 字典；
  旧包的第一个装饰器修复有效，但该调用点未被单元测试覆盖。
- 已将 stage marker 构造改为 `self` 调用，复跑同一定向集合：
  **6 passed, 252 deselected**，`py_compile` 与 `git diff --check` 通过。
  该第二个修正尚未重新打包、部署或再次调用真实模型。

### 第三次与第四次真实复验

- 第三次 run `20261109-232006-1a94d830` 暴露 `_runtime_capacity_probe()`
  中 marker path 字典仍引用 `cls`；第三次修复后 `inspect` 确认该方法运行时
  源码中 `cls.` 引用数为 0。
- 第四次 run `20261109-233256-95830244` 暴露同一改造块中遗留未定义的
  `raw_marker_path`。已恢复该变量为 `directory / "capacity-marker.raw"`。
- 两次真实 run 均诚实终止为 `infrastructure_failed`，没有生成候选或修复
  成功；不能把任何一次作为 GO-RT 修复成功证据。
- 修复后定向集合仍为 **6 passed, 252 deselected**，`py_compile`、
  `git diff --check` 与打包校验通过。当前最终包 SHA256：
  `dist/project-vuln-repair-0.3.2.zip.sha256` 为准。
  该包尚未部署，也未再次调用真实模型。

## 2026-11-10 direct capacity observer 与 source plan 复验

### 已实现

- `FirmwareWorkflow._direct_capacity_proposal()` 生成的 `PSE/PSF/PSC`
  路径数组均显式包含真实 NUL；`PSC` 使用非 `O_APPEND` 打开，先以
  `SEEK_END` 取得本条 record 起点，请求前缀和 maps 写完后按
  `record_start + 28` 回写 read result。per-request CGI 的多条记录可同时
  保留正确长度。
- `_annotate_runtime_capacity_request_provenance()` 要求 `read_length > 0`
  且 observed bytes 非空；零长度观测不再因 expected prefix 截断后为空而
  被误判为 `prefix_match=true`。
- `_execute_hnap_fatal_plan()` 新增 `allow_fault_absent`。baseline 复现保持
  默认严格崩溃；候选/诊断 replay 允许 confirmed trigger 记录
  `fault_not_observed` 并继续分类 dominance。
- `_probe_source_boundary()` 初始化 state，异常路径恢复 baseline 后不再因
  `UnboundLocalError` 掩盖原始错误。
- capacity marker audit 为 `PSE/PSF/PSC` 分别记录各自 guest 路径。

### 定向验证

- WSL Ubuntu 24.04 固定 venv：
  `tests/test_firmware_source_probe.py`、direct observer、observer ABI、
  trigger fault、content mismatch、zero-length provenance 集合：
  **11 passed**。
- 合成 MIPS/QEMU 双请求 observer 测试证明两条 marker record 均
  `read_length=64`；normal NUL offset 为 47，trigger 无 NUL，前缀与输入
  一致。
- HNAP fault-absent / response window / source capacity 相关检查：
  **3 passed**。
- `py_compile`、`git diff --check`、`python scripts/package.py --check`
  通过。

### WSL 部署与无模型真实 probe

- 最新 0.3.2 包部署到 `/home/lumu/tools/project-vuln-repair/`；ZIP checksum
  校验通过，`pip check` 通过，模块加载自固定路径，GO-RT doctor 为
  `ready`。
- `repair probe-source` 使用历史 run
  `20261110-141917-c63c51da/poc-analysis/plan.json` 及其 evidence ledger：
  导入 215 条同 SHA 证据，其中 6 条 `request_source_dataflow`，
  **model_calls_performed=0**。
- 最终 run：
  `/home/lumu/firmware-lab/iot-patch-targets/04_GO-RT-AC750/repair-results/20261110-193823-4848297f`
- capacity marker：`PSE/PSF/PSC` 均存在。normal 与 trigger 各 1 条记录，
  `read_length=64`；normal NUL offset 47，trigger 无 NUL，两条 prefix 均
  与请求 `HTTP_SOAPACTION` 匹配；decision 为 `established`，
  `safe_max_offset=48`。
- source boundary 候选 `hnap_main:getenv("HTTP_SOAPACTION")` /
  `0x00411f8c` 的 `return_normalization` 诊断候选部署后：
  `normal_control_ok=true`，`fault_absent=true`，`outcome=dominating`，
  baseline 恢复成功。
- 控制器生成 plan
  `0910dfa6b190579e71c88c70b0059c1bbde22b58f76c37bb1d3026cafcffe88b`，
  strategy 为 `input-boundary-normalizer`，effect 为
  `return_normalization`，max offset 48，fallback `return_original`，
  绑定 `e7/e217/e216/e218` 证据链。

### 边界

- 本节证明 controller source plan 在真实 GO-RT runtime 中完成容量、支配
  和计划生成；不表示完整 `repair run` 已通过。
- 尚未执行新的真实 GLM-5.3 run，尚未产生 GO-RT `validated_candidate`，
  尚未执行独立 verify。
- 未运行全量回归，未调用真实模型，未上传 GitHub。

## 2026-11-10 fault 精确分类与容量边界证据

### 已实现

- `_execute_hnap_fatal_plan()` 的 `allow_fault_absent` 路径不再把所有
  `crash_evidence()` 异常折叠成 `fault_not_observed`。控制器现在直接
  交付 trigger、保留 delivery、完整观察目标退出，并输出：
  - `trigger_delivered_no_fault`：`sent=true`、无上游失败，且完整窗口内
    无目标退出；
  - `trigger_delivery_failed`：发送或上游交接失败；
  - `trigger_fault_observation_uncertain`：观察窗口中断或出现无法归因退出。
- `_fatal_exit_probe_observation()` 只有接受 `trigger_delivered_no_fault`
  才允许 `dominance=dominating`；delivery failed、observation uncertain
  和旧版缺少送达证明的 `fault_not_observed` 均保持 inconclusive。
- request-scoped capacity decision 对 trigger delivery / observation
  failure 给出独立 `claim_kind=controller_diagnostic_failure` 原因，不影响
  站点事实。
- baseline `crash_evidence()` 支持 HNAP response window，trigger 请求不再
  回落 6 秒默认窗口。
- 新增 baseline ELF 静态 HNAP action inventory，并写入 capacity evidence、
  property report 与 `capacity_claim`：action 数量、最长完整 SOAPAction
  长度、SHA-256、尾斜杠变体和剩余风险均保留。静态最长 action 的 NUL
  位置超过 runtime safe bound，或 inventory 缺失时，不授权 source boundary
  写入计划。

### 定向验证

- Windows 新增核心用例：**7 passed**。
- Ubuntu 24.04 WSL 固定 venv 新增核心用例：**8 passed**。
- Ubuntu 24.04 WSL 固定 venv 相关集合：HNAP fault 分类、request-scoped
  capacity、静态 inventory、MIPS direct observer、return-capacity 内容
  冲突与 repair-plan schema，**11 passed, 270 deselected**。
- `py_compile` 通过；未运行全量回归。

### 边界

- 本节只证明分类与容量证据合同，不表示新的真实 GLM-5.3 GO-RT run 已通过。
- 静态 inventory 不能证明所有客户端变体合法；未观察尾斜杠变体仍作为
  residual risk 记录，而不是被声明为已验证 normal 样本。

### WSL 部署与首次真实复测

- 首次部署包 180 个文件，ZIP checksum、`pip install -e '.[dev]'`、
  `pip check`、版本/模块路径和 GO-RT doctor `ready` 均通过。
- 真实 run：
  `/home/lumu/firmware-lab/iot-patch-targets/04_GO-RT-AC750/repair-results/20261110-205444-8422e796`
- 已通过：PoC 分析与复现、baseline fixed checks、测试生成、定位、
  两次模型 repair/relocalize 交互和候选 runtime 部署。
- 失败点：`normalization-capacity/02` 的 trigger 分类调用漏传 `request`，
  报告 `TypeError: _hnap_trigger_fault_record() missing 1 required
  keyword-only argument: 'request'`，终局 `infrastructure_failed`。
- 该次 run 共 20 个模型调用，前序调用均完成；失败是控制器 P0，不是模型
  网络或 API 中断。
- P0 已修复为显式传入 trigger request，并新增
  `test_capacity_scenario_passes_trigger_request_to_fault_classifier`。
  修复后 Windows 单测 **1 passed**，WSL P0/分类/容量边界集合 **7 passed**。
- 修复后的 0.3.2 包已重新部署到 WSL 固定路径，ZIP checksum、
  `pip install -e '.[dev]'`、`pip check`、版本/模块路径和 GO-RT doctor
  `ready` 均通过。
- 按用户“跑一次真实测试”的边界，本次未自动重复真实模型 run；下一次
  真实 GLM-5.3 调用需用户明确批准。

## 2026-11-10 模块间证据合同审查与收口

### 已实现

- `_execute_hnap_fatal_plan()` 在 `allow_fault_absent` 路径下，只要
  trigger 被确认为目标 fatal fault，就同步写入 `confirmed_ids`；执行层
  request 状态和汇总层 confirmation 不再相互矛盾。
- HNAP trigger delivery 的 `OSError` / `TimeoutError` 归类为
  `trigger_delivery_failed`；观察窗口同类异常归类为
  `trigger_fault_observation_uncertain`，不再升级为基础设施异常。
- `_execute_capacity_scenarios()` 根据执行前后 target SHA 计算
  `stable_identity`；`_runtime_capacity_probe()` 在身份变化时强制
  `candidate_target_identity_changed`，不让 marker 记录进入授权。
- request-scoped capacity decision 拒绝
  `trigger_delivered_no_fault`：该状态在候选诊断中可作为 dominance 证据，
  但在只读容量 oracle 中表示 observer 改变了 trigger 语义。
- source boundary 策略层把 delivery failed、observation uncertain 和
  trigger no-fault 统一保留为 controller diagnostic failure，
  `affects_site_fact=false`，不关闭源头候选。
- 静态 HNAP action inventory 使用 URI 字符集边界，不跨 XML 标签拼接；
  未观察尾斜杠和未知更长客户端 action 分别保留 residual risk。
- source boundary 授权前检查 normal 样本数、静态 inventory 证据 ID、
  尾斜杠布尔值和 residual risk 列表；property report、strategy event、
  capacity claim、authorization 与 structured edit 引用同一静态证据。
- 修复一个此前未覆盖的调用边界错误：`baseline_bytes` 是路径，静态
  inventory 显式 `read_bytes()` 后再扫描，避免 source boundary 阶段
  `TypeError`。

### 定向验证

- HNAP fault / capacity / static inventory / source boundary 衔接集合：
  **11 passed, 260 deselected**。
- Repair Plan、GO-RT profile 与 HNAP 协议集合：
  **47 passed, 2 skipped**。跳过项为 Windows Python 缺少 `AF_UNIX`。
- Repair templates 集合：**9 passed, 7 skipped**。
- `python -m py_compile repair_tool/firmware/reproduce.py
  repair_tool/firmware/loop.py tests/test_firmware_loop.py` 通过。
- `git diff --check` 通过（仅输出既有 CRLF 提示）。

### 边界

- 本节是模块合同与定向测试，不表示新的真实 GLM-5.3 GO-RT run 已通过。
- 未运行全量回归，未部署新包，未调用真实模型，未上传 GitHub。

## 2026-11-10 GO-RT 真实闭环成功

### WSL 部署验证

- 部署包：`project-vuln-repair-0.3.2.zip`，180 个文件，SHA256
  `6bb3782d72a2c6e42fcb4e20eecb03d4fcdd074ddfec455dc57be905c8bfe099`。
- 本节 SHA 是真实测试当时部署的代码包身份；案例归档和文档同步后的最终
  发布包 checksum 以 `dist/project-vuln-repair-0.3.2.zip.sha256` 为准。
- 部署路径：`/home/lumu/tools/project-vuln-repair`。
- ZIP checksum、editable install、`pip check`、版本号、模块加载路径和
  GO-RT doctor `ready` 均通过；`.venv`、全局配置、案例和历史结果保留。

### 真实模型 run

- Run：
  `/home/lumu/firmware-lab/iot-patch-targets/04_GO-RT-AC750/repair-results/20261110-222246-ef8b1acd`
- 结果：`validated_candidate`，stage `final-verification:complete`。
- 耗时 889.017 秒，9 次模型调用，2 个修复轮。
- 第 1 轮下游 wrapper 候选仍触发原崩溃，被 runtime 反证并关闭该策略。
- 第 2 轮在 `hnap_main:getenv("HTTP_SOAPACTION")` 返回边界
  `4267916` / `0x00411f8c` 生成 `return_normalization`：
  safe max offset `48`，termination byte `0`，fallback `return_original`。
- Baseline SHA256：
  `afcf73f2856228f5c67b6e7f1122dae0a222c8e50185a26c280151c514728`。
- Candidate SHA256：
  `38b02cae99df74873ec56664ca2c075a4a007da48802089b0fedf757df9e1665`。
- Controller code SHA256：
  `09065c921c3e8ab8c5e8ccbef1dc5a7073bbf44cad3ff2a7a1756174608f6821`。
- 最终 fixed checks 通过、replay 身份稳定，3/3 生成测试通过：
  `reg-normal-getdevicesettings`、`vuln-long-soapaction-crash`、
  `indep-hnap1-get-501`。

### 独立验证

- `repair verify --run` 结果：`verified`。
- 回滚恢复 baseline SHA 后 fixed check 通过，原 fatal fault 可复现。
- 同一 candidate SHA 重部署后 fixed check 通过、replay 身份稳定，
  3/3 独立复验测试通过。
- 无 cleanup warning。

### 团队归档

- 已归档声明式 PoC、输入模板、补丁身份与语义、容量摘要、生成测试摘要、
  最终结果摘要和独立验证摘要：
  `cases/dlink/go-rt-ac750-a1-1.01b03/cve-2024-27683/`。
- 未上传原始固件、rootfs、候选 ELF、完整模型响应或本机路径。
- 本节没有重复全量回归，没有重复真实模型调用，没有上传 GitHub。

## 2026-11-11 GO-RT 稳定性复测

### 部署与 doctor

- 复测继续使用 WSL 固定路径：
  `/home/lumu/tools/project-vuln-repair`。
- 版本 `0.3.2`，模块加载路径为固定安装目录。
- GO-RT doctor：`ready`；API key present；runtime/architecture/protocol
  capability 均为 supported。
- 本节未因文档归档重新部署程序，未运行全量回归。

### 第二次真实 run

- Run：
  `/home/lumu/firmware-lab/iot-patch-targets/04_GO-RT-AC750/repair-results/20261111-130702-957ac9e8`
- 结果：`validated_candidate`，stage `final-verification:complete`。
- 耗时 984.024 秒，20 次模型调用，3 个修复轮。
- 轮次结果：
  1. `site_semantics_rejected`
  2. `verification_failed`
  3. `candidate_accepted`
- Baseline SHA256：
  `afcf73f2856228f5c67b6e7f1122dae0a222c8e50185a26c280151c514728`。
- Candidate SHA256 与首次成功 run 完全一致：
  `38b02cae99df74873ec56664ca2c075a4a007da48802089b0fedf757df9e1665`。
- Site 仍为 `4267916` / `0x00411f8c`，implant vaddr `4420808`，
  size `688`。
- 最终 fixed checks 通过、replay 身份稳定，3/3 测试通过：
  `reg-get-device-settings`、`vuln-long-soapaction-crash`、
  `indep-hnap1-get`。

### 稳定性独立验证

- `repair verify --run` 结果：`verified`。
- 回滚、baseline fixed checks、原漏洞复现、baseline restart check、
  candidate redeploy 和 candidate verification 全部完成。
- 无 cleanup warning。

### 结论

两次真实 GLM-5.3 run 均达到 `validated_candidate`，并且收敛到同一
baseline/candidate/site/implant 身份；两次独立 verify 均为 `verified`。
当前可以表述为 GO-RT CVE-2024-27683 案例在当前受控输入和 0.3.2 部署上
具备可重复修复证据。该结论仍不扩展到任意 HNAP action、其他固件版本或
物理硬件。

## 2026-11-11 代码审查与团队化收口

### 已修复

- FirmAE 受控 root wrapper 不再包含固定用户名或固定个人 firmware-lab
  路径。运行时只信任 sudo 设置的 `SUDO_USER/SUDO_UID`，并与 passwd 记录
  交叉校验；固件根目录由该验证用户的 home 派生，TAP 用户使用同一身份。
- FirmAE、Greenhouse、Firmwell 安装脚本从 sudo 调用用户推导默认工具
  目录和 wrapper 位置；仍允许显式覆盖，但团队脚本不再默认写入个人路径。
- 修复 source-boundary proposal prompt 与测试契约不一致的措辞；修复
  direct-JAL QEMU 测试夹具未传递 `$v1` 的问题；Windows 缺 clang/QEMU 时
  相关集成测试显式 skip，而不是因 `FileNotFoundError` 失败。
- rehost `triage` 配置曾短暂收紧为全局独占；随后已按最新要求调整为
  软件级全局默认加案例字段覆盖。
- Greenhouse/Firmwell wrapper 使用调用用户 home 派生 firmware-lab；
  团队源码、案例和普通文档中不再残留 `/home/lumu` 或用户名。

### 已验证

- Python 编译检查、测试收集、静态危险调用扫描和 `git diff --check`
  通过。
- 自动 profile 相关源码 `py_compile` 通过。
- 配置、intake、triage CLI、打包和 FirmAE root wrapper 定向集合：
  **54 passed, 1 skipped**。跳过项是 Windows 环境限制。
- Ubuntu 24.04 目标环境只读语法检查通过：三个安装脚本 `bash -n` 通过，
  FirmAE root wrapper 在固定 venv Python 下 `py_compile` 通过。

### 边界

- 本节是静态审查和定向验证，未调用真实模型，未运行全量回归。
- 修改后的安装脚本尚未在新的 WSL 安装中重复执行；既有受控安装不受影响。

## 2026-11-11 rehost 配置案例覆盖语义修正

### 已实现

- `triage` 合并改为深度合并：软件级全局配置先提供默认值，案例配置按
  字段覆盖；案例只写 `output_root`、单个后端或单个字段时，不会清除
  其他全局后端配置。
- 案例相对路径按案例文件解析，全局相对路径按软件级配置解析；合并后
  仍执行既有 schema 和 rootfs/work/output 重叠检查。
- `case.generated.yaml` 只回写案例显式覆盖的 triage 字段，不把全局
  executable/work root/timeout 快照进生成案例；未覆盖字段继续跟随
  安装配置。
- README、操作手册、架构说明、变更记录和 0.3.2 发布记录已同步该语义。

### 已验证

- `python -m py_compile` 覆盖 `config.py`、`intake.py` 和相关测试文件，
  通过。
- 配置、intake、triage CLI、打包和发布内容定向集合：
  **46 passed, 1 skipped**。跳过项是 Windows 环境缺少 POSIX `fcntl`
  导致的预期限制。
- 后端契约补充集合覆盖 FirmAE / Greenhouse / Firmwell adapter、triage CLI、
  配置和 intake：**89 passed, 1 skipped**。

### 边界

- 后端固定顺序仍为 FirmAE → Greenhouse → Firmwell，案例配置只影响
  执行参数，不改变选择顺序。
- 未调用真实模型，未运行全量回归，未部署 WSL，未上传 GitHub。

## 2026-11-12 自动 profile 接入链路收口

### 已实现

- FirmAE intake 支持 `firmware.adapter: auto`：transformed image 先完整
  物化为私有 rootfs，再推断 BootPlan，不再要求模板预先写固定 target。
- Greenhouse/Firmwell 与 FirmAE 共用多候选 Boot Trial：按静态置信度最多
  尝试 3 个已注册 MIPS32BE、HTTP 80 端口、常驻 daemon 候选；每个候选有
  独立报告，成功即升级 verified auto profile，全部失败返回
  `adaptation_required`。
- 自动 profile 校验增加 argv[0]/target 绑定、guest 内路径约束和 readiness
  path 约束，拒绝任意 shell 或逃逸路径。
- `repair boot-trial` 改为真实的单 profile 受控复验命令，参数为
  `--profile/--rootfs/--output/--timeout`；不再要求先通过 doctor，也不再是
  “只能检查 already verified”的死接口。
- `repair rehost` 的自动级联修正为以后端整体可接入性为准：FirmAE 诊断成功
  但自动 intake/Boot Trial 失败时，不再提前停止，会保留失败报告并继续
  Greenhouse、Firmwell；只有某个后端完成 `diagnostics_generated →
  intake_ready → verified auto profile` 才算选中。
- 自动输出根目录必须为空，避免复用目录时覆盖旧 `auto-profile.json` 或把
  失败候选误接到已验证案例。
- `adapter: auto` 的 `repair rehost` 必须显式提供 `--brand`。该值只是后端
  执行提示，不能暗中把所有未知固件假定成 D-Link；最终目标仍由 rootfs
  证据和 Boot Trial 决定。
- 内置 DIR-825 与 GO-RT profile 的旧配置、target 校验和 supervisor 模块
  保持兼容。

### 定向验证

- Windows 本机：
  `python -m pytest tests/test_firmware_auto_profile.py tests/test_firmware_intake.py tests/test_firmware_rehost.py::test_session_supervisor_loads_auto_profile_and_generic_module -q --basetemp=tmp/pytest-auto-chain-4`
  — **25 passed, 1 skipped**。跳过项为 Windows 缺少 Unix socket 的既有
  环境限制。
  `tests/test_firmware_triage_firmwell.py::test_auto_rehost_workflow_continues_when_firmae_intake_boot_trial_fails`
  — **1 passed**。
- 旧案例兼容集合：配置、doctor/capability、rehost 自动 profile 装载和
  rehost CLI 汇总共 **63 passed, 5 skipped, 7 expected setup errors**；
  7 个 error 全部来自 Windows Python 没有 `socket.AF_UNIX` 的既有 fixture
  限制，不能作为代码回归结论。
  另有 `tests/test_firmware_triage_cli.py::test_rehost_cli_requires_explicit_brand_for_auto_adapter`
  — **1 passed**。
- 相关源码与测试 `python -m py_compile` 通过；`git diff --check` 通过。

### 边界

- 本节只证明数据契约、模块衔接和受控接口的逻辑正确性。
- 尚未执行真实 FirmAE/Greenhouse/Firmwell，尚未验证 DAP-1620 或其他新
  固件真实 daemon 启动，尚未调用真实模型，未运行全量回归，未部署 WSL。

## 2026-11-17 目标替换身份契约收口

### 已实现

- 新增 `repair_tool/firmware/deployment.py`，统一校验 candidate、RPC target、
  live target 和 session rootfs 磁盘目标。
- `SessionControl.replace_target` 要求替换 RPC 返回有效 target 和匹配 SHA；
  调用方可传入 `target_rel` 启用 live/disk 复核。
- generic resident daemon 在 replace 后立即做进程、process start id、进程文件、
  patch target 和端口检查；身份失效返回结构化 `target_identity_invalid`。
- patch-site、runtime capacity、runtime sink、source boundary、multi-site
  transaction、正式候选部署和 final redeploy 统一接入身份验证。
- patch probe 增加分阶段 `probe-audit.jsonl`；`mutation_attempted` 触发安全
  rollback，rollback 失败保留 primary error 并写入 warning。
- patch-site probe 的控制器基础设施失败立即升级为 `infrastructure_failed`，
  不再进入 relocalize。
- doctor 和 firmware run report 记录实际 `repair_tool` 加载路径；doctor 在
  模块路径不等于当前工作安装路径时返回 `not_ready`。
- 首次 doctor 检查发现安装根少算一层并已修正；固定路径加载检查修正后
  通过。
- `software_lineage.module_path` 修正为 `repair_tool/__init__.py` 的实际加载
  位置，`install_path` 表示项目安装根。

### 已验证

- Windows 定向集合：
  `tests/test_firmware_deployment_verification.py` +
  `tests/test_firmware_gort_ac750.py::test_hnap_patch_site_probe_replays_standalone_requests`
  — **7 passed**。
- WSL/Linux 受影响子集覆盖 deployment/rehost、patch probe、patch site、runtime
  capacity、source boundary、multi-site transaction、doctor、GO-RT HNAP 和
  multi-step：
  **59 passed, 307 deselected**。
- 相关源码与测试 `python -m py_compile` 通过； scoped `git diff --check`
  通过。

### 真实运行证据

- 第一次修复后 DCS 真实 run
  `20261117-141436-2b593c91` 在 patch-site probe 快速返回
  `infrastructure_failed`，未进入 relocalize 总超时。结构化证据显示
  `process_sha_matches=false`，定位到 generic supervisor 启动 target 后仍绑定
  初始 process SHA 的根因；baseline 已恢复并验证。
- process SHA 修复部署后第二次真实 run
  `20261117-142552-5f3197ed` 通过 prepare/rehost/reproduce/localize 前置，
  随后 GLM-5.3 返回 HTTP 429。系统遵守安全规则，未重放未完成的生成请求；
  最终状态为 `infrastructure_failed`，不能声称修复成功。

### 边界

- 未运行全量回归，未上传 GitHub。
- 已完成目标替换契约相关定向测试、打包、固定路径部署和 doctor 检查。
- 最新 DCS 真实 run 因模型端点 HTTP 429 终止；未重放未完成生成请求，
  因此 DCS 修复闭环仍未验证成功。
