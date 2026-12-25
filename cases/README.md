# 固件案例索引

本目录存放团队公开可分享的案例卡、声明式 PoC 与脱敏摘要，并约定实验归档边界。

## 入库边界与隐私约定

- **允许入库**：`README.md`、声明式 `poc/*.py` / `*.json`、`config/*.example.yaml`、模型生成的修复 `patches/*.c` / `*.json` 摘要，以及脱敏后的 `results/**/*.json` / `*.md` 摘要；
- **严禁入库**：原始固件镜像、解包 rootfs、生成配置（`case.generated.yaml`）、本地构建的 `.patched` / `.o` 二进制、完整 HTML 报告（`*.html`）、未脱敏模型原始响应、`repair-results/` 全量过程树、第三方组件源码副本（`source/`），以及任何包含本机路径或个人凭据的文件；
- 本地复核使用的官方固件 ZIP 可存放在案例自身被 `.gitignore` 忽略的 `archive/inputs/` 目录内，并必须在案例卡内记录官方下载来源与 SHA256。

权威的已验证固件清单与 `0.6.0` 测试状态见 [已验证固件清单与当前测试状态](../docs/SUPPORTED_FIRMWARE.md)。

> **版本测试说明**：下表 **31 例 `validated`** 均在 `0.3.4–0.5.1` 版本上完成真实模型闭环与独立 `repair verify`；**`0.6.0` 架构重构后尚未在真实远程大模型 API 上重测这些历史案例**（当前 `0.6.0` 已在 WSL 用零配额模拟 Agent + 真实 ARM32LE `07_dsr-150n` 完成端到端验证）。

## 分类定义

| 分类 | 含义 | 是否可列入已支持清单 |
|---|---|---|
| `validated` | 已完成受控重托管复现、模型修复、候选验证与独立 `repair verify` | 满足入库标准后可以 |
| `poc-validated` | 已通过受控 PoC 基线复现，修复或独立验证尚未闭环 | 不可以 |
| `poc-drafted` | 已编写 PoC 与案例说明，尚未在重托管环境或真机执行测试 | 不可以 |
| `test-only` | 自动化回归或合成夹具产生的测试样例 | 不可以 |
| `diagnostic-only` | 外部提取/诊断工具输出，未经过控制器闭环验证 | 不可以 |

## 已归档 `validated` 案例卡（31 例，完成于 `0.3.4–0.5.1`）

| 案例卡 | 固件 / CVE | 分类 | 说明 |
|---|---|---|---|
| [dlink/dir825b-2.03/cve-2025-6291/](dlink/dir825b-2.03/cve-2025-6291/README.md) | D-Link DIR-825 B 2.03 / CVE-2025-6291 | `validated` | `sbin/httpd` 长 URI `do_file` 栈溢出闭环（`0.3.4` 完成 `PATH` 全维度复验） |
| [dlink/dir825b-2.03/cve-2024-57595/](dlink/dir825b-2.03/cve-2024-57595/README.md) | D-Link DIR-825 B 2.03 / CVE-2024-57595 | `validated` | `sbin/httpd` 多步认证 `wps_pin` `_system` 命令注入闭环 |
| [dlink/dir825b1-2.09eu/cve-2025-10666/](dlink/dir825b1-2.09eu/cve-2025-10666/README.md) | D-Link DIR-825 B1 2.09EU / CVE-2025-10666 | `validated` | `sbin/httpd` `countdown_time` NVRAM 状态污染栈溢出闭环 |
| [dlink/go-rt-ac750-a1-1.01b03/cve-2024-27683/](dlink/go-rt-ac750-a1-1.01b03/cve-2024-27683/README.md) | D-Link GO-RT-AC750 A1 1.01b03 / CVE-2024-27683 | `validated` | `htdocs/cgibin` HNAP `SOAPAction` 边界归一化修复闭环（`0.3.4` 完成 `full` 复验） |
| [dlink/dap-1620-a1-1.03b08/cve-2025-2621/](dlink/dap-1620-a1-1.03b08/cve-2025-2621/README.md) | D-Link DAP-1620 A1 1.03b08 / CVE-2025-2621 | `validated` | MIPS32LE `sbin/lighttpd` `?uid=` 栈溢出闭环（`0.3.4` 完成 `full` 复验） |
| [dlink/dap-1620-a1-1.03b08/cve-2025-2620/](dlink/dap-1620-a1-1.03b08/cve-2025-2620/README.md) | D-Link DAP-1620 A1 1.03b08 / CVE-2025-2620 | `validated` | `lib/mod_graph_auth.so` `ET_DYN` DSO 栈溢出闭环（`0.3.4` 修复 PIC 延迟槽后重跑完成 `full` 复验） |
| [dlink/dcs-5020l-a1-1.15b12/cve-2019-10999/](dlink/dcs-5020l-a1-1.15b12/cve-2019-10999/README.md) | D-Link DCS-5020L A1 1.15b12 / CVE-2019-10999 | `validated` | `bin/alphapd` Basic Auth `WEPEncryption` 16B 栈槽溢出闭环 |
| [dlink/dcs-960l-a1-1.09b02/cve-2024-44589/](dlink/dcs-960l-a1-1.09b02/cve-2024-44589/README.md) | D-Link DCS-960L A1 1.09b02 / CVE-2024-44589 | `validated` | `hnap_service` 未认证 `<Action>` 栈溢出闭环 |
| [dlink/dcs-960l-a1-1.09b02/cve-2024-48168/](dlink/dcs-960l-a1-1.09b02/cve-2024-48168/README.md) | D-Link DCS-960L A1 1.09b02 / CVE-2024-48168 | `validated` | `hnap_service` `soap:Body` 子元素名 716B 栈槽溢出闭环（`0.3.4` 完成 `xml_tag_name` `full` 复验） |
| [dlink/dir-865l-a1-1.00b24/cve-2018-6530/](dlink/dir-865l-a1-1.00b24/cve-2018-6530/README.md) | D-Link DIR-865L A1 1.00B24 / CVE-2018-6530 | `validated` | 49152 端口 SOAP `htdocs/cgibin` `?service=` 命令注入闭环（`0.3.4` 完成 `full` 复验） |
| [dlink/dcs-935l-a1-1.10b01/cve-2026-13545/](dlink/dcs-935l-a1-1.10b01/cve-2026-13545/README.md) | D-Link DCS-935L A1 1.10B01 / CVE-2026-13545 | `validated` | `setconf.cgi` `UID` `popen` 命令注入闭环 |
| [dlink/dcs-935l-a1-1.10b01/cve-2026-12174/](dlink/dcs-935l-a1-1.10b01/cve-2026-12174/README.md) | D-Link DCS-935L A1 1.10B01 / CVE-2026-12174 | `validated` | `rhea` 认证表单多步协议格式串修复闭环 |
| [dlink/dir-1960-a1-1.11b03/cve-2022-31414/](dlink/dir-1960-a1-1.11b03/cve-2022-31414/README.md) | D-Link DIR-1960 A1 1.11B03 / CVE-2022-31414 | `validated` | `shrs` 提取 + 未对齐 `qemu-user` + lighttpd FastCGI `prog.cgi` 栈溢出闭环 |
| [dlink/dir-3060-a1-1.11b01/cve-2021-28144/](dlink/dir-3060-a1-1.11b01/cve-2021-28144/README.md) | D-Link DIR-3060 A1 1.11B01 / CVE-2021-28144 | `validated` | lighttpd FastCGI `prog.cgi` HNAP Session `/HNAP1/Login` + `SetSysEmailSettings` 栈溢出闭环 |
| [dlink/dcs-5615/cve-2026-11497/](dlink/dcs-5615/cve-2026-11497/README.md) | D-Link DCS-5615 A1 1.00 / CVE-2026-11497 | `validated` | `boa.conf` root 运行策略合规修复闭环（`text_file` / `text-policy`） |
| [dlink/dir-600/cve-2026-2163/](dlink/dir-600/cve-2026-2163/README.md) | D-Link DIR-600 / CVE-2026-2163 | `validated` | `sbin/upnpkits` UDP 1900 SSDP `ST` 头命令注入（56B 第 5–6 栈参数转发）闭环 |
| [dlink/dwr-512/cve-2018-10823/](dlink/dwr-512/cve-2018-10823/README.md) | D-Link DWR-512 B 2.02 / CVE-2018-10823 | `validated` | `native-proot-mips32be` 路径/命令注入闭环 |
| [dlink/dap-1350/cve-2014-3872/](dlink/dap-1350/cve-2014-3872/README.md) | D-Link DAP-1350 / CVE-2014-3872 | `validated` | `my_cgi.cgi` 反射型 XSS `semantic_response_violation` 闭环 |
| [dlink/dap-3662/cve-2024-28436/](dlink/dap-3662/cve-2024-28436/README.md) | D-Link DAP-3662 / CVE-2024-28436 | `validated` | `atp` HTTP 语义违规（`semantic_response_violation`）修复闭环 |
| [dlink/dap-2360/cve-2024-28436/](dlink/dap-2360/cve-2024-28436/README.md) | D-Link DAP-2360 / CVE-2024-28436 | `validated` | `atp` HTTP 语义违规与 `direct_jal` 修复闭环 |
| [dlink/dap-3520/cve-2024-28436/](dlink/dap-3520/cve-2024-28436/README.md) | D-Link DAP-3520 / CVE-2024-28436 | `validated` | `atp` HTTP 语义违规与 `direct_jal` 修复闭环 |
| [dlink/dir-645/cve-2025-10689/](dlink/dir-645/cve-2025-10689/README.md) | D-Link DIR-645 A1 / CVE-2025-10689 | `validated` | `htdocs/cgibin` `popen` NULL 返回安全退避策略修复闭环 |
| [dlink/dsr-150n-a1-3.17b901c/cve-2024-57376/](dlink/dsr-150n-a1-3.17b901c/cve-2024-57376/README.md) | D-Link DSR-150N A1 3.17B901C / CVE-2024-57376 | `validated` | `arm32le` `captivePortalLib.so` `clientMac` 栈溢出协同双位点（`0x1900`/`0x1960`）闭环 |
| [dlink/dsr-250n-a1-3.17b901c/cve-2024-57376/](dlink/dsr-250n-a1-3.17b901c/cve-2024-57376/README.md) | D-Link DSR-250N A1 3.17B901C / CVE-2024-57376 | `validated` | `arm32le` `captivePortalLib.so` `clientMac` 栈溢出协同双位点（`0x1900`/`0x1960`）闭环 |
| [dlink/dcs-5020l-a1-1.15b12/cve-2018-18441/](dlink/dcs-5020l-a1-1.15b12/cve-2018-18441/README.md) | D-Link DCS-5020L A1 1.15b12 / CVE-2018-18441 | `validated` | `bin/alphapd` `http-generic` + `info_disclosure_violation` 未授权配置信息泄露闭环 |
| [dlink/dir-865l-a1-1.00b24/cve-2018-6529/](dlink/dir-865l-a1-1.00b24/cve-2018-6529/README.md) | D-Link DIR-865L A1 1.00B24 / CVE-2018-6529 | `validated` | `firmware_text`（`bsc_sms_inbox.php`）`Treturn` 白名单替换阻断反射型 XSS 闭环 |
| [dlink/go-rt-ac750-a1-1.01b03/cve-2024-27684/](dlink/go-rt-ac750-a1-1.01b03/cve-2024-27684/README.md) | D-Link GO-RT-AC750 A1 1.01b03 / CVE-2024-27684 | `validated` | `mips32be` `htdocs/cgibin` `/seama.cgi` `sobj_add_string` 反射型 XSS 闭环 |
| [dlink/dir-655-c1-3.02b03/cve-2019-13562/](dlink/dir-655-c1-3.02b03/cve-2019-13562/README.md) | D-Link DIR-655 C1 3.02b03 / CVE-2019-13562 | `validated` | `mips32be` `www/cgi/ssi`（`sasquatch -p 1` 解包 + `sbin/lighttpd`）`fputs` 反射型 XSS 闭环 |
| [dlink/dap-2230/cve-2024-28436/](dlink/dap-2230/cve-2024-28436/README.md) | D-Link DAP-2230 A1 1.03RC018 / CVE-2024-28436 | `validated` | `mips32be` `sbin/atp` `0x004016b4` `strcat` 反射型 XSS 闭环（`full`） |
| [dlink/dir-825c1-fw300b32/cve-2026-7068/](dlink/dir-825c1-fw300b32/cve-2026-7068/README.md) | D-Link DIR-825 C1 3.00b32 / CVE-2026-7068 | `validated` | `mips32be` `sbin/nmbd` `udp-netbios-port137` `0x00401450` 支配点守卫栈溢出闭环（`full`） |
| [dlink/dir-895la1-fw102b07/cve-2026-86295/](dlink/dir-895la1-fw102b07/cve-2026-86295/README.md) | D-Link DIR-895L A1 1.02b07 / CVE-2026-86295 | `validated` | `arm32le` `usr/sbin/udhcpd` `udp-dhcp-port67` `0x000099b4` `system` 命令注入闭环（`full`） |

## 尚未测试的 PoC 草案（`poc-drafted`，8 例）

以下案例仅包含说明与声明式 `poc_trigger.py`，**尚未在重托管环境或真机执行测试**：

| 案例卡 | 固件 / CVE | 状态 |
|---|---|---|
| [dlink/dir-605b1-fw202wwb03/cve-2026-86297/](dlink/dir-605b1-fw202wwb03/cve-2026-86297/README.md) | D-Link DIR-605 B1 2.02WWB03 / CVE-2026-86297 | `poc-drafted`（尚未测试） |
| [dlink/dir-822a1-fw101wwb04/cve-2026-7067/](dlink/dir-822a1-fw101wwb04/cve-2026-7067/README.md) | D-Link DIR-822 A1 1.01WWB04 / CVE-2026-7067 | `poc-drafted`（尚未测试） |
| [dlink/dir-822a1-fw101wwb04/cve-2026-86296/](dlink/dir-822a1-fw101wwb04/cve-2026-86296/README.md) | D-Link DIR-822 A1 1.01WWB04 / CVE-2026-86296 | `poc-drafted`（尚未测试） |
| [dlink/dir-822a1-fw101wwb04/cve-2026-86510/](dlink/dir-822a1-fw101wwb04/cve-2026-86510/README.md) | D-Link DIR-822 A1 1.01WWB04 / CVE-2026-86510 | `poc-drafted`（尚未测试） |
| [dlink/dir-825c1-fw300b32/cve-2026-7069/](dlink/dir-825c1-fw300b32/cve-2026-7069/README.md) | D-Link DIR-825 C1 3.00b32 / CVE-2026-7069 | `poc-drafted`（尚未测试） |
| [dlink/dir-825c1-fw300b32/cve-2026-96891/](dlink/dir-825c1-fw300b32/cve-2026-96891/README.md) | D-Link DIR-825 C1 3.00b32 / CVE-2026-96891 | `poc-drafted`（尚未测试） |
| [dlink/dir-895la1-fw102b07/cve-2025-69542/](dlink/dir-895la1-fw102b07/cve-2025-69542/README.md) | D-Link DIR-895L A1 1.02b07 / CVE-2025-69542 | `poc-drafted`（尚未测试） |
| [dlink/dir-895la1-fw102b07/cve-2026-86509/](dlink/dir-895la1-fw102b07/cve-2026-86509/README.md) | D-Link DIR-895L A1 1.02b07 / CVE-2026-86509 | `poc-drafted`（尚未测试） |

## 标准目录结构

```text
<brand>/<model-version>/<cve>/
  README.md                 脱敏案例卡与复现方法
  poc/                      声明式 PoC 脚本或请求计划
  config/                   不含密钥与个人路径的示例配置模板
  patches/                  repair.c、proposal.json、candidate-summary.json
  results/                  脱敏 JSON/Markdown 验证摘要
```
