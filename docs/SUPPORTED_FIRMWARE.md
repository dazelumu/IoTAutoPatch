# 已验证固件清单与当前测试状态（0.6.0）

本文档汇总 **`0.6.0` 当前已执行验证与尚未测试项**，以及 `0.3.4–0.5.1` 历史版本中通过受控重托管复现、大模型修复、候选植入与独立 `repair verify` 全闭环验收的 **31 例**固件/CVE 归档清单和阴性门禁。

## 1. `0.6.0` 当前测试状态

### 1.1 已通过的验证
- **静态审计与打包校验**：`audit_package.py --write --check-docs --check-arch` **0 违规**（`120` 模块 / `57,592` 行，零循环依赖、零跨模块私有导入、零未文档化公开定义）；`package.py --check` 与 WSL `sha256sum -c` 通过。
- **WSL 单元与集成回归**（`$HOME/tools/project-vuln-repair/.venv`）：重构基线全量回归 `1,166 passed, 0 failed, 2 skipped`；遗留问题收口后 10 个核心测试文件定向回归 `177 passed in 44.31s`。
- **WSL 零配额模拟 Agent + 真实 ARM32LE 固件 E2E（`07_dsr-150n / CVE-2024-57376`）**：本地 `127.0.0.1` OpenAI 兼容模拟服务端驱动真实 `repair` CLI（Run `20261223-141202-185c2d27`），`doctor rc=0 (ready)` → `run rc=0 (validated_candidate, 17 轮均携带 16 个工具 Schema)` → `inspect rc=0` → `verify rc=0`；反编译直达入口 `0x1854`（`angr-decompiler`），`-fPIC` GOTOFF 跨函数命中 `clientMac`（`xrefs funcs=3 edges=80`，检出 `9 tainted sinks in 4 functions`），协同植入 4 处补丁（`0x1900`/`0x1960`/`0x19b8`/`0x1b28`），三维报告：`symbolic_diff` = **`UNSAT` (`angr+z3`)**、`klaus_fuzz` = **`SURVIVED` (`esil-awrp-fuzzer`)**、`equivalence` = **`EQUIVALENT` (`4-partition-full`)**。

### 1.2 尚未测试项
- **真实远程大模型 API（GLM / DeepSeek 等）在 `0.6.0` 下的端到端运行**：尚未测试；
- **MIPS32（如 DIR-825 B / C1）在 `0.6.0` 下的端到端运行**：尚未测试；
- **以下 31 例历史 `validated` 案例在 `0.6.0` 统一 Agent 架构下的重测**：尚未测试；
- **`cases/README.md` 中的 8 例 `poc-drafted` 案例**：尚未在重托管环境或真机测试；
- **多固件批量消融测试**：尚未测试。

---

## 2. 历史已验证闭环清单（共 31 例 `validated`，完成于 `0.3.4–0.5.1`）

入库验收标准：（1）原始固件、物化 rootfs、目标二进制/配置文件及 PoC SHA256 完整绑定；（2）基线稳定复现致命退出、`marker` 差分或语义违规响应；（3）`repair doctor` `ready` 且 `repair run` 达成 `validated_candidate`；（4）独立 `repair verify --run` 复验通过；（5）脱敏案例卡已收录至 `cases/dlink/`（详见 [案例索引](../cases/README.md)）。

### 2.1 核心 11 基线案例（`0.3.4` 强化多维复验通过）

| # | CVE | 设备与固件 | 目标 | 架构 | 载体与修复摘要 | `0.3.4` 复验 run ID / 案例卡 |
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

### 2.2 `0.3.5` 扩展闭环案例（11 例）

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

### 2.3 `0.4.0` ARM32LE 新增闭环（2 例）与阴性门禁

| # | CVE | 设备与固件 | 目标 | 架构 / 运行时 | 修复与验证详情 | 案例卡 / run ID |
|---|---|---|---|---|---|---|
| 23 | CVE-2024-57376 | DSR-150N A1 3.17B901C | `pfrm2.0/lib/lua/5.1/captivePortalLib.so` | `arm32le` / `native-proot-arm32le` | `clientMac` 栈溢出协同双位点（`0x1900` 512B + `0x1960` 50B） | `20261215-055349-5a7aa9ee` / [案例卡](../cases/dlink/dsr-150n-a1-3.17b901c/cve-2024-57376/README.md) |
| 24 | CVE-2024-57376 | DSR-250N A1 3.17B901C | `pfrm2.0/lib/lua/5.1/captivePortalLib.so` | `arm32le` / `native-proot-arm32le` | 同上；SQLite 初始化 + 双位点协同修复与独立复验 | `20261215-070135-1436aa99` / [案例卡](../cases/dlink/dsr-250n-a1-3.17b901c/cve-2024-57376/README.md) |

- **阴性门禁（零误修）**：`0.3.5` 确认 8 条 MIPS32 `absent` 目标保持未复现零误修；`0.4.0` 确认 `24_DCS-7410 / CVE-2013-1599` `/var/www/cgi-bin/rtpd.cgi` 为 `absent`。

### 2.4 `0.5.0` 新增闭环（4 例）与 `aarch64le` 编译闭环

| # | CVE | 设备与固件 | 目标 | 架构 / 协议 | 修复与验证详情 | 案例卡 / run ID |
|---|---|---|---|---|---|---|
| 25 | CVE-2018-18441 | DCS-5020L A1 1.15b12 | `bin/alphapd` | `mips32le` / `http-generic` | `info_disclosure_violation`；`0x00414e04` wrapper 选择性脱敏拦截 | `20261216-224647-6e81c33d` / [案例卡](../cases/dlink/dcs-5020l-a1-1.15b12/cve-2018-18441/README.md) |
| 26 | CVE-2018-6529 | DIR-865L A1 1.00B24 | `htdocs/webinc/js/bsc_sms_inbox.php` | `mips32le` (`firmware_text`) | `$_GET["Treturn"]` 白名单输出限制消除 XSS | `20261217-180639-ec9be31a` / [案例卡](../cases/dlink/dir-865l-a1-1.00b24/cve-2018-6529/README.md) |
| 27 | CVE-2024-27684 | GO-RT-AC750 A1 1.01b03 | `htdocs/cgibin` | `mips32be` / 多步表单 | `POST /seama.cgi` `REPORT` XSS；`0x0040708c` wrapper | `20261217-181444-8c32b5ec` / [案例卡](../cases/dlink/go-rt-ac750-a1-1.01b03/cve-2024-27684/README.md) |
| 28 | CVE-2019-13562 | DIR-655 C1 3.02b03 | `www/cgi/ssi` (`sbin/lighttpd`) | `mips32be` / 多步表单 | `sasquatch -p 1` 还原 `libm`；`0x00406954` `fputs` wrapper | `20261217-183358-7d5325ff` / [案例卡](../cases/dlink/dir-655-c1-3.02b03/cve-2019-13562/README.md) |

- **`aarch64le` 合成二进制闭环**：`tests/test_stage4_ir_and_aarch64.py` 在 WSL 内通过 `clang --target=aarch64-linux-gnu -nostdlib` + `ld.lld` + `qemu-aarch64` 验证 MicroIR 边界恢复与 17 字 AAPCS64 wrapper 植入。

### 2.5 `0.5.1` 新增闭环（3 例）

| # | CVE | 设备与固件 | 目标 | 架构 / 协议 | 修复与验证详情 | 案例卡 / run ID |
|---|---|---|---|---|---|---|
| 29 | CVE-2024-28436 | DAP-2230 A1 1.03RC018 | `sbin/atp` (`sbin/httpd`) | `mips32be` / 多步表单 | `0x004016b4` `strcat` XSS 拦截（语义等价 `full`） | `20261217-212117-ec21ade8` / [案例卡](../cases/dlink/dap-2230/cve-2024-28436/README.md) |
| 30 | CVE-2026-7068 | DIR-825 C1 3.00b32 | `sbin/nmbd` | `mips32be` / `udp-netbios-port137` | `0x00401450` 支配点守卫（`a3 > 80`）修复内联尾部越界写（`full`） | `20261220-184624-6a94226c` / [案例卡](../cases/dlink/dir-825c1-fw300b32/cve-2026-7068/README.md) |
| 31 | CVE-2026-86295 | DIR-895L A1 1.02b07 | `usr/sbin/udhcpd` | `arm32le` / `udp-dhcp-port67` | `0x000099b4` `system` 500B 元字符拦截，原地 `PT_GNU_STACK->PT_LOAD`（`full`） | `20261219-170524-b4549728` / [案例卡](../cases/dlink/dir-895la1-fw102b07/cve-2026-86295/README.md) |

### 2.6 已记录的 `0.5.0–0.5.1` 边界实测
- `30_DAP-3520 / CVE-2016-1559`（`usr/sbin/snmpd`，`poc-validated`）：`boot-trial` 与 `reproduce` 通过，`0.5.1` 6 轮运行停在 `localization_failed`；
- `39_DIR-645 1.05B01 / CVE-2025-7192` 与 `54_DHP-1565 1.03b01 / CVE-2019-16920`：在 `0.5.1` 试跑中停在 `reproduction_failed`；
- `14_DSR-500N`（缺基础库增量包）、`17_DCS-2121`（ARM OABI `LD_PRELOAD` 与 `/dev/norchar1` `ioctl`）、`19_DCS-6517`（启动期写 `/etc/passwd`）、`10_DIR-100`（eCos RTOS 非 ELF）均已记录为环境/架构边界。

## 3. 使用边界

所有 `validated` 结论均来自隔离 PRoot / QEMU user + 声明式 PoC / 受控回归集，不代表物理硬件真机升级镜像可直接使用；非注册架构、HTTPS、multipart 文件上传与通用堆破坏漏洞目前不在支持范围内。
