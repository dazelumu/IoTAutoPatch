# 已验证固件清单与演进规划（0.5.0）

本文档汇总通过受控重托管复现、大模型只读定位、候选补丁植入与独立 `repair verify` 全闭环验收的固件与 CVE 组合，并同步记录阴性门禁实测结果、当前能力边界与后续计划。未经完整闭环的静态扫描或单步重托管记录不计入已支持列表。

## 1. 入库验收标准

1. 原始固件、物化 rootfs、目标二进制/配置文件及 PoC SHA256 完整绑定；
2. 基线样本稳定产出可归因致命退出、`marker` 差分或语义违规响应；
3. `repair doctor` 准入通过，`repair run` 达成 `validated_candidate`；
4. 独立 `repair verify --run` 通过基线回滚、重部署及多维正确性与稳定性复验；
5. 各脱敏案例已收录至 `cases/dlink/`（详见 [案例索引](../cases/README.md)）。

## 2. 已验证闭环清单（共 28 例 `validated`）

### 2.1 核心 11 基线案例（0.3.4 强化多维复验通过）

| # | CVE | 设备与固件 | 目标 | 架构 | 载体与修复摘要 | 0.3.4 复验 run ID / 案例卡 |
|---|---|---|---|---|---|---|
| 1 | CVE-2025-6291 | DIR-825 Rev. B 2.03 NA | `sbin/httpd` | `mips32be` | `path_segment:PATH` 长 `.gif` URI 栈溢出（`full`） | `20261211-035645-aa661690` / [案例卡](../cases/dlink/dir825b-2.03/cve-2025-6291/README.md) |
| 2 | CVE-2024-57595 | DIR-825 Rev. B 2.03 NA | `sbin/httpd` | `mips32be` | 多步认证表单 `wps_pin` `_system` 命令注入（`partial`） | `20261210-223209-74323ce5` / [案例卡](../cases/dlink/dir825b-2.03/cve-2024-57595/README.md) |
| 3 | CVE-2025-10666 | DIR-825 Rev. B1 2.09EU | `sbin/httpd` | `mips32be` | 登录后 `countdown_time` NVRAM 状态污染栈溢出（`partial`） | `20261211-023731-32df8362` / [案例卡](../cases/dlink/dir825b1-2.09eu/cve-2025-10666/README.md) |
| 4 | CVE-2024-27683 | GO-RT-AC750 A1 1.01b03 | `htdocs/cgibin` | `mips32be` | HNAP `SOAPAction` 边界归一化修复（`full`） | `20261211-015209-98503bfb` / [案例卡](../cases/dlink/go-rt-ac750-a1-1.01b03/cve-2024-27683/README.md) |
| 5 | CVE-2025-2621 | DAP-1620 A1 1.03b08 | `sbin/lighttpd` | `mips32le` | 查询参数 `uid` 栈溢出（`full`） | `20261211-001914-d78f18f8` / [案例卡](../cases/dlink/dap-1620-a1-1.03b08/cve-2025-2621/README.md) |
| 6 | CVE-2025-2620 | DAP-1620 A1 1.03b08 | `lib/mod_graph_auth.so` | `mips32le` | `ET_DYN` DSO `PATH` 栈溢出（`full`） | `20261211-142457-59175b21` / [案例卡](../cases/dlink/dap-1620-a1-1.03b08/cve-2025-2620/README.md) |
| 7 | CVE-2019-10999 | DCS-5020L A1 1.15b12 | `bin/alphapd` | `mips32le` | Basic Auth `WEPEncryption` 16B 栈槽溢出（`partial`） | `20261211-025135-b9f17ea8` / [案例卡](../cases/dlink/dcs-5020l-a1-1.15b12/cve-2019-10999/README.md) |
| 8 | CVE-2024-44589 | DCS-960L A1 1.09b02 | `hnap_service` | `mips32be` | 未认证 HNAP `<Action>` 栈溢出（`partial`） | `20261211-015209-2fa2422f` / [案例卡](../cases/dlink/dcs-960l-a1-1.09b02/cve-2024-44589/README.md) |
| 9 | CVE-2024-48168 | DCS-960L A1 1.09b02 | `hnap_service` | `mips32be` | `soap:Body` 子元素名 716B 栈槽溢出（`full`） | `20261211-015209-33378917` / [案例卡](../cases/dlink/dcs-960l-a1-1.09b02/cve-2024-48168/README.md) |
| 10 | CVE-2018-6530 | DIR-865L A1 1.00B24 | `htdocs/cgibin` | `mips32le` | 49152 端口 SOAP `?service=` 命令注入（`full`） | `20261211-030420-9457f1ea` / [案例卡](../cases/dlink/dir-865l-a1-1.00b24/cve-2018-6530/README.md) |
| 11 | CVE-2026-13545 | DCS-935L A1 1.10B01 | `setconf.cgi` | `mips32be` | 表单 `UID` `popen` 命令注入（`partial`） | `20261210-230052-4a681d15` / [案例卡](../cases/dlink/dcs-935l-a1-1.10b01/cve-2026-13545/README.md) |

### 2.2 0.3.5 扩展闭环案例（11 例）

| # | CVE | 设备与固件 | 目标 | 架构 / 协议 | 载体与修复摘要 | 案例卡 |
|---|---|---|---|---|---|---|
| 12 | CVE-2026-12174 | DCS-935L A1 1.10B01 | `rhea` | `mips32be` / 多步表单 | 格式串短载荷与防御校验修复 | [案例卡](../cases/dlink/dcs-935l-a1-1.10b01/cve-2026-12174/README.md) |
| 13 | CVE-2022-31414 | DIR-1960 A1 1.11B03 | `bin/prog.cgi` | `mips32le` / HNAP Session | `shrs` 解密 + 未对齐 `qemu-user` + FastCGI 栈溢出 | [案例卡](../cases/dlink/dir-1960-a1-1.11b03/cve-2022-31414/README.md) |
| 14 | CVE-2021-28144 | DIR-3060 A1 1.11B01 | `bin/prog.cgi` | `mips32le` / HNAP Session | `/HNAP1/Login` 会话 + `SetSysEmailSettings` 栈溢出 | [案例卡](../cases/dlink/dir-3060-a1-1.11b01/cve-2021-28144/README.md) |
| 15 | CVE-2026-11497 | DCS-5615 A1 1.00 | `boa.conf` | `text_file` (`text-policy`) | root 运行策略正则修复与独立复验 | [案例卡](../cases/dlink/dcs-5615/cve-2026-11497/README.md) |
| 16 | CVE-2026-2163 | DIR-600 | `sbin/upnpkits` | `mips32le` / UDP 1900 SSDP | `ST` 头命令注入（56B 第 5–6 栈参转发） | [案例卡](../cases/dlink/dir-600/cve-2026-2163/README.md) |
| 17 | CVE-2018-10823 | DWR-512 B 2.02 | 目标 CGI | `mips32be` | `native-proot-mips32be` 路径/命令注入 | [案例卡](../cases/dlink/dwr-512/cve-2018-10823/README.md) |
| 18 | CVE-2014-3872 | DAP-1350 | `my_cgi.cgi` | `mips32be` / HTTP | 反射型 XSS `semantic_response_violation` 拦截 | [案例卡](../cases/dlink/dap-1350/cve-2014-3872/README.md) |
| 19 | CVE-2024-28436 | DAP-3662 | `atp` | `mips32be` / HTTP | HTTP 语义违规修复闭环 | [案例卡](../cases/dlink/dap-3662/cve-2024-28436/README.md) |
| 20 | CVE-2024-28436 | DAP-2360 | `atp` | `mips32be` / HTTP | HTTP 语义违规与 `direct_jal` 修复 | [案例卡](../cases/dlink/dap-2360/cve-2024-28436/README.md) |
| 21 | CVE-2024-28436 | DAP-3520 | `atp` | `mips32be` / HTTP | HTTP 语义违规与 `direct_jal` 修复 | [案例卡](../cases/dlink/dap-3520/cve-2024-28436/README.md) |
| 22 | CVE-2025-10689 | DIR-645 A1 1.0x | `htdocs/cgibin` | `mips32le` / 49152 SOAP | `popen` `NULL` 返回安全退避修复 | [案例卡](../cases/dlink/dir-645/cve-2025-10689/README.md) |

### 2.3 0.4.0 ARM32LE 新增闭环（2 例）与阴性门禁

| # | CVE | 设备与固件 | 目标 | 架构 / 运行时 | 修复与验证详情 | 案例卡 / run ID |
|---|---|---|---|---|---|---|
| 23 | CVE-2024-57376 | DSR-150N A1 3.17B901C | `pfrm2.0/lib/lua/5.1/captivePortalLib.so` | `arm32le` / `native-proot-arm32le` | `externalCpResult` 内嵌 `clientMac` 双位点协同修复（`0x1900` 512B + `0x1960` 50B） | `20261215-055349-5a7aa9ee` / [案例卡](../cases/dlink/dsr-150n-a1-3.17b901c/cve-2024-57376/README.md) |
| 24 | CVE-2024-57376 | DSR-250N A1 3.17B901C | `pfrm2.0/lib/lua/5.1/captivePortalLib.so` | `arm32le` / `native-proot-arm32le` | 同上；`restoreDB.lua` SQLite 初始化 + 双位点协同修复 + 独立 `repair verify` 为 `verified` | `20261215-070135-1436aa99` / [案例卡](../cases/dlink/dsr-250n-a1-3.17b901c/cve-2024-57376/README.md) |

- **阴性门禁（零误修）**：`0.3.5` 确认 8 条 MIPS32 `absent` 目标保持未复现零误修；`0.4.0` 确认 **`24_DCS-7410` / `CVE-2013-1599`** `/var/www/cgi-bin/rtpd.cgi` 为 `absent`（仅存 `/sbin/rtpd` 守护进程及 `/var/www/cgi/`、`/var/www/config/`），且其 `sbin/lighttpd` 为 ARM OABI（`e_flags=0x202`），被准入检查 `registered: false` 拦截，零候选产出。

### 2.4 0.5.0 通用抽象层新增闭环与架构/协议扩展验证

| # | CVE | 设备与固件 | 目标 | 架构 / 协议 | 修复与验证详情 | 案例卡 / run ID |
|---|---|---|---|---|---|---|
| 25 | CVE-2018-18441 | DCS-5020L A1 1.15b12 | `bin/alphapd` | `mips32le` / `http-generic` | `info_disclosure_violation`（`violation_regex` + `safe_statuses`）；`websWriteComplete` `0x00414e04` wrapper 选择性脱敏拦截与独立 `repair verify` 为 `verified` | `20261216-224647-6e81c33d` / [案例卡](../cases/dlink/dcs-5020l-a1-1.15b12/cve-2018-18441/README.md) |
| 26 | CVE-2018-6529 | DIR-865L A1 1.00B24 | `htdocs/webinc/js/bsc_sms_inbox.php` | `mips32le` (`firmware_text`) / `http-ascii-auth-form-multi-step-port80` | `semantic_response_violation`；`$_GET["Treturn"]` 白名单输出限制（仅 `"1"` 原样输出，其余回落 `"0"`）消除 JS 单引号 XSS，独立 `repair verify` 为 `verified`（`mode: runtime`） | `20261217-180639-ec9be31a` / [案例卡](../cases/dlink/dir-865l-a1-1.00b24/cve-2018-6529/README.md) |
| 27 | CVE-2024-27684 | GO-RT-AC750 A1 1.01b03 | `htdocs/cgibin` | `mips32be` / `http-ascii-auth-form-multi-step-port80` | `POST /seama.cgi` `REPORT` `Location` 头反射型 XSS；6 轮收敛至 `0x0040708c` `sobj_add_string` wrapper（`$a1` 元字符检查 + 尾调用 GOT 33476），独立 `repair verify` 与 3 次稳定性测试通过 | `20261217-181444-8c32b5ec` / [案例卡](../cases/dlink/go-rt-ac750-a1-1.01b03/cve-2024-27684/README.md) |
| 28 | CVE-2019-13562 | DIR-655 C1 3.02b03 | `www/cgi/ssi` (`sbin/lighttpd`) | `mips32be` / `http-ascii-auth-form-multi-step-port80` | `sasquatch -p 1` 解包还原 `libm-0.9.30.so`；首轮命中 `0x00406954` SSI `echo` `fputs` wrapper 拦截 `html_response_return_page` XSS，独立 `repair verify` 为 `verified` | `20261217-183358-7d5325ff` / [案例卡](../cases/dlink/dir-655-c1-3.02b03/cve-2019-13562/README.md) |

- **`aarch64le` 编译植入与 QEMU 闭环验证**：基于 `clang --target=aarch64-linux-gnu -nostdlib` + `ld.lld` 生成的真实 ARM64 ELF64 目标在 `qemu-aarch64` 下验证：`MicroIR` 恢复栈缓冲边界、`AArch64LittleEndianBackend.build_candidate` 生成 17 字 AAPCS64 wrapper trampoline 植入后，超长载荷不再崩溃且正常输入保持原功能输出（见 `tests/test_stage4_ir_and_aarch64.py`）。
- **0.5.0 Category A 能力增强与实测边界记录**：
  - **已实现闭环与归档的 3 项 Category A 在线目标（`26`–`28`）**：
    - `05_DIR-865L / CVE-2018-6529`（`htdocs/webinc/js/bsc_sms_inbox.php`，`text_file`）：修复 `text_patcher.py` `_verify_runtime_candidate` 判别逻辑与 `replay_plan` 返回契约后，`repair run`（`20261217-180639-ec9be31a`，69.659s，1 次调用）与独立 `repair verify --run` 均为 `verified`（配置 `equivalence_validation.enabled: false` 与 `poc_request_timeout: 5` 以规避仿真下 `%27`/`//` 导致的 `httpd` 单工挂起）。
    - `04_GO-RT-AC750 / CVE-2024-27684`（`htdocs/cgibin`，`POST /seama.cgi` `REPORT` `Location` 头反射）：`repair run`（`20261217-181444-8c32b5ec`，768.34s，61 次调用，第 6 轮在 `0x0040708c` 通过）与独立 `repair verify --run`（`20261217-182718-64a4c245`）均通过，稳定性测试 3/3 通过（中位延迟 `10197.66 ms`）。
    - `09_DIR-655 / CVE-2019-13562`（`www/cgi/ssi` / `sbin/lighttpd`）：通过 `sasquatch -p 1` + `-c` 重试完整恢复 `libm-0.9.30.so`，`repair run`（`20261217-183358-7d5325ff`，603.378s，7 次调用，第 1 轮在 `0x00406954` 通过）与独立 `repair verify --run`（`20261217-184353-95fefe30`）均通过，稳定性测试 3/3 通过（中位延迟 `15350.59 ms`）。
  - **其余 Category A 实测边界与 `poc-validated` 记录**：
    - `30_DAP-3520 / CVE-2016-1559`（`usr/sbin/snmpd`，`udp-snmp-v2c-get-port161`，`poc-validated`）：新增 `seed_xmldb_default_config` 加载 `defaultvalue.gz` 并修复 `verify.py`/`tests.py` SNMP `run_fixed_checks` 与 `_probe_alive` 探针后，`boot-trial`=`booted`、`repair doctor`=`ready`、`reproduce`=`confirmed` 与 `baseline-fixed-checks` 均已通过；真实模型运行 `20261217-180749-6394068f`（190.871s，23 次调用）在 `var_usersTable` 内拒绝 `xmldbc_get_wb`/`header_simple_table`/`strlen` 候选位点后耗尽重定位预算以 `localization_failed` 结束，保留为 `poc-validated` 定位边界，未归档为 `validated`。
    - `18_DCS-930L / CVE-2019-10999`（数据库原标 `likely`）：`bin/alphapd` 在线实测 `/setform/wireless` 与 `/setform/uploadconfig` 发送 200B `WEPKey1` 返回 `HTTP 200 OK`、0 次进程退出（已存在 `checkwepkey` / `checkenumrange` 校验）。
    - `14_DSR-500N / CVE-2024-57376`：新增 `mips64n32be` 后端（`e_flags & 0x20`）、`MIPS64_N32_ABI`、`daddiu/ld/daddu` 与 `.rela.text` 支持，实测解析 `captivePortalLib.so` `lua_duaLogoutInfoGet@0x2cd8` 184 个间接调用及 `strcpy@0x2d8c` 512B 栈槽；但官方升级包为仅含 `/pfrm2.0` 的增量镜像，缺少 `/lib32/ld.so.1` 与 `libc.so.6`，不支持无基础根文件系统的动态重托管。
    - `17_DCS-2121` / `20_DCS-5230`（`CVE-2013-1602`/`1603`）：`container_fs.py` 已完整提取 CramFS LE（`17_DCS-2121` `606 files`、`459 symlinks`），并启用 ARM32 软浮点 OABI（`e_flags=0x202`）与 `rtspd` 无 `-c` 参数推导；实测 `sbin/rtspd` 因 `/usr/sbin/import` 依赖内核专有字符设备 `/dev/norchar1` `ioctl`（`NorGetBlockSize`）在无内核驱动模拟下触发 `shmget(0x130ccf)` 中止。
    - `19_DCS-6517` / `23_DCS-7517`（`CVE-2025-6931`/`6932`）：`container_fs.py` 已完整提取 `1QS8` tar.gz（`19_DCS-6517` `788 files`、`327 symlinks`），问题位于启动期 `lib/libnvram.so.1.0` 对 `/etc/passwd` 的写入机制而非网络守护进程在线 PoC。
    - 架构范围外条目：`10_DIR-100`（eCos RTOS 裸机单体镜像）、`09_DIR-655 / CVE-2019-13563`（整站缺少 CSRF token 机制）、`27_DAP-3320`/`28_DAP-3662`/`29_DAP-2360 CVE-2022-38873`（无设备端 PKI 根信任的固件格式验签设计问题）。

## 3. D-Link 60 固件数据集进度与后续规划

- **数据集整体结构**：60 个固件 ZIP 均已就绪，共 96 组 `(固件, CVE)` 关系（`01..30` 为 51 组已审计关系，`31..60` 为 45 组待审候选）。
- **已验证覆盖**：28 个 `validated` 归档案例、9 条确认阴性门禁、1 条 `poc-validated` 定位边界（`30_DAP-3520`），以及 0.5.0 四阶段+Category A 通用抽象底座（`http-generic` / `rtsp-ascii-port554` / `udp-snmp-v2c-get-port161`、`CarrierPath`、泛化语义 Oracle + `violation_headers_regex`、`PatchPrimitive`、数据驱动 `boot_plan_rules` + `env_synthesis` + `defaultvalue.gz` 注入、`container_fs.py` CramFS/`1QS8` 提取、`MicroIR` + `mips64n32be` + ARM32 EABI4/OABI + `aarch64le`）。
- **后续优先级与演进重点**：
  1. **`30_DAP-3520 / CVE-2016-1559` 定位能力完善**：增强 `var_usersTable` 返回值写入/响应构造数据流证据恢复（如 `header_simple_table` / `snmp_set_var_typed_value` 语义串联），打通最后 1 个已就绪 Category A 目标的候选生成；
  2. **待审批次（`31..60`）推进**：完成剩余未审计 MIPS32（如 `DWR-116`、`DIR-878`、`DIR-850L`、`DSL-*`）及 ARM32/AArch64（`35_DGS-1500`、`36_DAP-2610`、`40_DIR-890L`、`49_DNS-320`、`53_DNS-726-4`、`58_DNR-326`）的静态分诊与重托管；
  3. **长尾边界评估**：非简单栈溢出（堆/UAF）、裸机 eCos（`10_DIR-100`）及多区完整基线根文件系统组装（`14_DSR-500N`）。

## 4. 使用边界

所有 `validated` 结论均来自隔离 PRoot / QEMU user + 声明式 PoC / 受控回归集，不代表物理硬件真机升级镜像可直接使用；非注册架构、HTTPS、multipart 文件上传与通用堆破坏漏洞目前仍不在支持范围内。
