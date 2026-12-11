# 固件案例索引

本目录存放团队公开可分享的案例卡与脱敏摘要，并约定实验归档边界。案例卡用于记录漏洞触发机制、声明式 PoC 语义、模型证据边界、补丁修复方案、多维验证结论及已知限制。

## 入库边界与隐私约定

- **允许入库**：`README.md`、声明式 `poc/*.py` / `*.json`、`config/*.example.yaml`、模型生成的修复 `patches/*.c` / `*.json` 摘要，以及脱敏后的 `results/**/*.json` / `*.md` 摘要；
- **严禁入库**：原始固件镜像、解包 rootfs、生成配置（`case.generated.yaml`）、本地构建的 `.patched` / `.o` 二进制、完整 HTML 报告（`*.html`）、未脱敏模型原始响应、`repair-results/` 全量过程树，以及任何包含本机路径或个人凭据的文件；
- 本地复核使用的官方固件 ZIP 可存放在案例自身被 `.gitignore` 忽略的 `archive/inputs/` 目录内，并必须在案例卡内记录官方下载来源与 SHA256。

权威的“已支持固件/CVE”矩阵与 0.3.4 强化复验追踪以 [已验证固件清单](../docs/SUPPORTED_FIRMWARE.md) 为准。

## 分类定义

| 分类 | 含义 | 是否可列入已支持清单 |
|---|---|---|
| `validated` | 已完成受控重托管复现、模型修复、候选验证与独立 `repair verify` | 满足入库标准后可以 |
| `poc-validated` | 已通过受控 PoC 基线复现，修复或独立验证尚未闭环 | 不可以 |
| `planned` | 已确认漏洞与目标固件，待补齐协议或运行能力 | 不可以 |
| `test-only` | 自动化回归或合成夹具产生的测试样例 | 不可以 |
| `diagnostic-only` | 外部提取/诊断工具输出，未经过控制器闭环验证 | 不可以 |

## 案例卡清单

| 案例卡 | 固件 / CVE | 分类 | 说明 |
|---|---|---|---|
| [dlink/dir825b-2.03/cve-2025-6291/](dlink/dir825b-2.03/cve-2025-6291/README.md) | D-Link DIR-825 B 2.03 / CVE-2025-6291 | `validated` | `sbin/httpd` 长 URI `do_file` 栈溢出闭环（0.3.4 完成 `PATH` 全维度复验） |
| [dlink/dir825b-2.03/cve-2024-57595/](dlink/dir825b-2.03/cve-2024-57595/README.md) | D-Link DIR-825 B 2.03 / CVE-2024-57595 | `validated` | `sbin/httpd` 多步认证 `wps_pin` `_system` 命令注入闭环 |
| [dlink/dir825b1-2.09eu/cve-2025-10666/](dlink/dir825b1-2.09eu/cve-2025-10666/README.md) | D-Link DIR-825 B1 2.09EU / CVE-2025-10666 | `validated` | `sbin/httpd` `countdown_time` NVRAM 状态污染栈溢出闭环 |
| [dlink/go-rt-ac750-a1-1.01b03/cve-2024-27683/](dlink/go-rt-ac750-a1-1.01b03/cve-2024-27683/README.md) | D-Link GO-RT-AC750 A1 1.01b03 / CVE-2024-27683 | `validated` | `htdocs/cgibin` HNAP `SOAPAction` 边界归一化修复闭环（0.3.4 完成 `full` 复验） |
| [dlink/dap-1620-a1-1.03b08/cve-2025-2621/](dlink/dap-1620-a1-1.03b08/cve-2025-2621/README.md) | D-Link DAP-1620 A1 1.03b08 / CVE-2025-2621 | `validated` | MIPS32LE `sbin/lighttpd` `?uid=` 栈溢出闭环（0.3.4 完成 `full` 复验） |
| [dlink/dap-1620-a1-1.03b08/cve-2025-2620/](dlink/dap-1620-a1-1.03b08/cve-2025-2620/README.md) | D-Link DAP-1620 A1 1.03b08 / CVE-2025-2620 | `validated` | `lib/mod_graph_auth.so` `ET_DYN` DSO 栈溢出闭环（0.3.4 修复 PIC 延迟槽后重跑完成 `full` 复验） |
| [dlink/dcs-5020l-a1-1.15b12/cve-2019-10999/](dlink/dcs-5020l-a1-1.15b12/cve-2019-10999/README.md) | D-Link DCS-5020L A1 1.15b12 / CVE-2019-10999 | `validated` | `bin/alphapd` Basic Auth `WEPEncryption` 16B 栈槽溢出闭环 |
| [dlink/dcs-960l-a1-1.09b02/cve-2024-44589/](dlink/dcs-960l-a1-1.09b02/cve-2024-44589/README.md) | D-Link DCS-960L A1 1.09b02 / CVE-2024-44589 | `validated` | `hnap_service` 未认证 `<Action>` 栈溢出闭环 |
| [dlink/dcs-960l-a1-1.09b02/cve-2024-48168/](dlink/dcs-960l-a1-1.09b02/cve-2024-48168/README.md) | D-Link DCS-960L A1 1.09b02 / CVE-2024-48168 | `validated` | `hnap_service` `soap:Body` 子元素名 716B 栈槽溢出闭环（0.3.4 完成 `xml_tag_name` `full` 复验） |
| [dlink/dir-865l-a1-1.00b24/cve-2018-6530/](dlink/dir-865l-a1-1.00b24/cve-2018-6530/README.md) | D-Link DIR-865L A1 1.00B24 / CVE-2018-6530 | `validated` | 49152 端口 SOAP `htdocs/cgibin` `?service=` 命令注入闭环（0.3.4 完成 `full` 复验） |
| [dlink/dcs-935l-a1-1.10b01/cve-2026-13545/](dlink/dcs-935l-a1-1.10b01/cve-2026-13545/README.md) | D-Link DCS-935L A1 1.10B01 / CVE-2026-13545 | `validated` | `setconf.cgi` `UID` `popen` 命令注入闭环 |
| [dlink/dir-1960-a1-1.11b03/cve-2022-31414/](dlink/dir-1960-a1-1.11b03/cve-2022-31414/README.md) | D-Link DIR-1960 A1 1.11B03 / CVE-2022-31414 | `poc-validated` | `shrs` 提取 + 未对齐 `qemu-user` + FastCGI PoC `fatal_exit` 验证已通过，待标准化归档 |

## 标准目录结构

```text
<brand>/<model-version>/<cve>/
  README.md                 脱敏案例卡与复现方法
  poc/                      声明式 PoC 脚本或请求计划
  config/                   不含密钥与个人路径的示例配置模板
  patches/                  repair.c、proposal.json、patch-record.json、candidate-summary.json
  results/                  脱敏 JSON/Markdown 验证摘要
```
