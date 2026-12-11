# 已验证固件与 CVE 清单

本文档是已完成真实端到端修复与独立 `repair verify` 验证的权威清单。仅静态探测、纯单元测试、BootPlan 候选或仅通过基线 PoC 复现而未完成修复验收的目标不列入下表。

## 入库标准

1. 原始固件、rootfs、目标 ELF、PoC 与候选产物的 SHA256 绑定完整；
2. 基线目标在受控重托管环境下稳定产出可归因崩溃或预声明 marker 副作用；
3. runtime、架构与协议通过 `repair doctor` 准入检查；
4. 真实 `repair run` 达成 `validated_candidate`；
5. 独立 `repair verify` 通过基线回滚、重部署与多维正确性校验；
6. 明确列出已知限制，不夸大覆盖范围。

## 0.3.4 全量复验矩阵（11 / 11）

以下 11 个固件/CVE 组合均在 **0.3.4** 中完成模型修复、多维补丁正确性验证（`equivalence_cases.py`、`equivalence.py` 与 `verify.py`）以及独立 `repair verify`，全部取得 `verified`：

| # | CVE | 设备与固件 | 目标 | 架构 | 协议 | 0.3.4 run ID / verify ID | 候选 SHA256 (前12位) | 等价状态 (`tier` / 载体:`field` / 攻击/覆盖/变异) | 不变量 / 连续稳定性 (`n=3` 中位) |
|---|---|---|---|---|---|---|---|---|---|
| 1 | CVE-2025-6291 | DIR-825 Rev. B 2.03 NA | `sbin/httpd` | `mips32be` | 80 GET/HEAD | `20261211-035645-aa661690` / `20261211-130326-826008bf` | `4e675fa4841c` | `passed` (`full` / `path_segment:PATH` / 11/16/4) | `True` / `True` (`15.16s`) |
| 2 | CVE-2024-57595 | DIR-825 Rev. B 2.03 NA | `sbin/httpd` | `mips32be` | 80 多步表单 | `20261210-223209-74323ce5` / `20261211-130326-f8c14918` | `20d615c0df7f` | `skipped_incomplete` (`partial` / `form_dict:wps_pin` / 23/28/5, 共现 2) | `True` / `True` (`45.69s`) |
| 3 | CVE-2025-10666 | DIR-825 Rev. B1 2.09EU | `sbin/httpd` | `mips32be` | 80 多步表单 | `20261211-023731-32df8362` / `20261211-130326-d51fbc19` | `46ff9404156c` | `skipped_incomplete` (`partial` / `form_dict:countdown_time` / 12/17/1, 共现 2) | `True` / `True` (`45.96s`) |
| 4 | CVE-2024-27683 | GO-RT-AC750 A1 1.01b03 | `htdocs/cgibin` | `mips32be` | HNAP `SOAPAction` | `20261211-015209-98503bfb` / `20261211-130326-d1ca42ac` | `084ed813e8e3` | `passed` (`full` / `soap_action:SOAPAction` / 13/18/1) | `True` / `True` (`36.12s`) |
| 5 | CVE-2025-2621 | DAP-1620 A1 1.03b08 | `sbin/lighttpd` | `mips32le` | 80 GET/HEAD | `20261211-001914-d78f18f8` / `20261211-131509-a3db40ee` | `74e29a79b03c` | `passed` (`full` / `query:uid` / 15/21/3) | `True` / `True` (`10.01s`) |
| 6 | CVE-2025-2620 | DAP-1620 A1 1.03b08 | `lib/mod_graph_auth.so` | `mips32le` | 80 GET/HEAD | `20261211-142457-59175b21` / `20261211-144913-4e4e19ce` | `5d80f0927cd3` | `passed` (`full` / `path_segment:PATH` / 11/16/3) | `True` / `True` (`10.17s`) |
| 7 | CVE-2019-10999 | DCS-5020L A1 1.15b12 | `bin/alphapd` | `mips32le` | 80 Basic Auth GET | `20261211-025135-b9f17ea8` / `20261211-132345-21e2ea48` | `68235e061e5f` | `skipped_incomplete` (`partial` / `query:WEPEncryption` / 14/19/3) | `True` / `True` (`10.10s`) |
| 8 | CVE-2024-44589 | DCS-960L A1 1.09b02 | `hnap_service` | `mips32be` | 80 HNAP XML | `20261211-015209-2fa2422f` / `20261211-132359-2ee4877b` | `70e69e7704ec` | `skipped_incomplete` (`partial` / `xml:Action` / 14/19/3, 共现 2) | `True` / `True` (`35.19s`) |
| 9 | CVE-2024-48168 | DCS-960L A1 1.09b02 | `hnap_service` | `mips32be` | 80 HNAP XML | `20261211-015209-33378917` / `20261211-145636-fef91874` | `4ac2beb4bad4` | `passed` (`full` / `xml_tag_name:A*1600` / 6/10/1) | `True` / `True` (`35.09s`) |
| 10 | CVE-2018-6530 | DIR-865L A1 1.00B24 | `htdocs/cgibin` | `mips32le` | 49152 SOAP | `20261211-030420-9457f1ea` / `20261211-133017-9730a23e` | `48c11c00bd63` | `passed` (`full` / `query:service` / 24/29/10) | `True` / `True` (`35.07s`) |
| 11 | CVE-2026-13545 | DCS-935L A1 1.10B01 | `setconf.cgi` | `mips32be` | 80 表单 POST | `20261210-230052-4a681d15` / `20261211-133017-f9f17b74` | `8864cd24001e` | `skipped_incomplete` (`partial` / `form_dict:UID` / 23/28/10, 共现 2) | `True` / `True` (`10.02s`) |

> 注：以上 5 个 `partial` 状态均表示攻击样本、内容/编码变异及共现字段探测已完整运行通过，仅因静态 `argument_flow_empty` 无法衍生跨字段迁移目标而未进入 `full` 级；**不存在零攻击用例跳过**。`cases/` 归档目录保留各案例首次入库时的历史摘要与 SHA256，本清单同步登记 0.3.4 最新重构与强化复验标识。

## 逐案证据与基线身份

### CVE-2025-6291 (DIR-825 Rev. B 2.03 NA)
- **固件 / 基线 SHA256**：`dir825_revB_fw_203NA.bin` (`379836b8625f32fb3c2642656f056e9bf43f929101e2ff758bb5049c5373ef2d`)；`sbin/httpd` (`a7b4741736dd3f5572da480deb3a785fb17d3b5b60e7bf82f686b9844b5097b7`)。
- **机制与 0.3.4 复验**：长 `.gif` URI 引发无界拷贝崩溃；0.3.4 通过 `PATH` 触发激活，执行 11 条路径攻击（含 URL 编码、`../`、多斜杠与边界长度）、4 条变异与 `strong` 正常差分，候选 SHA256 `4e675fa4841c78ebcf808c4e1b7fa501a2aa9a4c77c23c49a9c47cd30911e487`。历史入库归档见 [cve-2025-6291](../cases/dlink/dir825b-2.03/cve-2025-6291/README.md)。

### CVE-2024-57595 (DIR-825 Rev. B 2.03 NA)
- **固件 / 基线 SHA256**：同上（`a7b47417...`）。
- **机制与 0.3.4 复验**：多步认证后通过 `apc_client_pin.cgi` `wps_pin` 触发 `_system` 命令注入并生成 marker `/Q`。0.3.4 加权提取器正确选中 `wps_pin`（修正此前误选 `html_response_page` 的缺陷），执行 23 条攻击/绕过变体、5 条变异及 2 项共现参数探测，候选 SHA256 `20d615c0df7f2938dd73996046d3b4ce5275463d34f33c554e076cbfb4ad5d5f`。案例卡见 [cve-2024-57595](../cases/dlink/dir825b-2.03/cve-2024-57595/README.md)。

### CVE-2025-10666 (DIR-825 Rev. B1 2.09EU)
- **固件 / 基线 SHA256**：`DIR-825_fw_revb_209EUb09_03_ALL_multi_20130114.zip` (`13dbbd03a317ef3d80f07a4d967a73b3025c7baa574bed7ee109f15673dbfca1`) / `DIR825B1_FW209EUB09_03.bin` (`149c788232fa94b3d3063be251c70c366165a153167a66f94140a3067108ce0c`)；`sbin/httpd` (`460426b52bd08a826e9bb239d05dbe60f60b982510261de5dd90f696b8c08b85`)。
- **机制与 0.3.4 复验**：登录后写入长 `countdown_time` 并渲染 `reboot.asp` 触发 `SIGSEGV`。0.3.4 通过 `effect.max_offset` 回填容量 `41`，补齐 `boundary_length` 用例并执行 12 条攻击与 2 项共现参数探测，候选 SHA256 `46ff9404156c74706d9345416f1df8bca45b86d9f2f97d7b9443be6cfcd20999`。案例卡见 [cve-2025-10666](../cases/dlink/dir825b1-2.09eu/cve-2025-10666/README.md)。

### CVE-2024-27683 (GO-RT-AC750 A1 1.01b03)
- **固件 / 基线 SHA256**：`GO-RT-AC750_fw_reva_101b03_ALL_de_20140922.zip` (`983370c01ae3a8f46d4c8f3ffbd14e55657c5ee3736987c5ecc1ebde7bbb9303`) / `GORTAC750_A1_FW_v101b03.bin` (`7b63b88d86c522aed864625b966333409983f313b9d95a34d454ff52730ed230`)；`htdocs/cgibin` (`afcf73f28f6506228f5c67b6e7f1122dae0a222c8e50185a26c280151c514728`)。
- **机制与 0.3.4 复验**：超长 HNAP `SOAPAction` 崩溃。0.3.4 回填容量 `48`，补全 13 条攻击与正常边界用例，实现 `full` 级全绿通过（`unanswerable` 为基线正常带后缀头自身无应答所致），候选 SHA256 `084ed813e8e3ed8649ffd04fc94ee41ee880b0b2166f9436773ad9b7d530d92e`。案例卡见 [cve-2024-27683](../cases/dlink/go-rt-ac750-a1-1.01b03/cve-2024-27683/README.md)。

### CVE-2025-2621 (DAP-1620 A1 1.03b08)
- **固件 / 基线 SHA256**：`DAP-1620_fw_reva_103b08-03_ALL_multi_20160309.zip` (`d4b0fe4137fae21052bae91efd994a98fb76a1fd50f03a219c57673af4e95644`) / `DAP1620_RevA_Firmware103B08-03.bin` (`bef863be38112fcb323dac58bc18e48c317efdf1ae7479e3ee8b7978ad8be662`)；`sbin/lighttpd` (`071cf4d4a374055e225cfa42cc3f6d467331f9ff54634aa2d854215d390c2f44c`)。
- **机制与 0.3.4 复验**：`GET /storage?uid=<104 A>` 触发栈溢出；0.3.4 `query:uid` 执行 15 条攻击、3 条变异与 `strong` 正常差分，2 个植入位点不变量全过，候选 SHA256 `74e29a79b03c6a073c86822d0f493566badeb7d04f5741ebf62003e7b81e0b43`。案例卡见 [cve-2025-2621](../cases/dlink/dap-1620-a1-1.03b08/cve-2025-2621/README.md)。

### CVE-2025-2620 (DAP-1620 A1 1.03b08)
- **固件 / 基线 SHA256**：同 DAP-1620；目标 DSO `lib/mod_graph_auth.so` (`5756631204cd150c6962316a9df603bdf4530dba374300c77e0fc58ca2af8ffb`)。
- **机制与 0.3.4 复验**：`GET /<1200 A>` 触发 `sprintf` 栈溢出。0.3.4 启用 `PATH` 验证后捕获 `ET_DYN` `split_t9_jalr` 延迟槽重放缺陷；在 [implant.py](../repair_tool/firmware/implant.py) 修复并重跑闭环（`20261211-142457-59175b21`）后，`PATH` 11 攻击、3 变异、`strong` 正常差分、不变量与连续稳定性全部通过，新候选 SHA256 `5d80f0927cd387ad5902aaeb7f499bafc8d7c7dccae24dc81f81347f778ebdc5`。历史记录见 [cve-2025-2620](../cases/dlink/dap-1620-a1-1.03b08/cve-2025-2620/README.md)。

### CVE-2019-10999 (DCS-5020L A1 1.15b12)
- **固件 / 基线 SHA256**：`DCS-5020L_fw_reva_115b12_all_en_20180720.zip` (`8da1559b76b4620a8b80ffc2eaa20f1afdc16c0b72a2e84dc89c6bbc14502b2c`) / `DCS_5020L_A1_Firmware_v1.15.12` (`7f28fc61031bdfd04477cf07fa2a23ee985df5b106316db5e600b1d6a334ca0d`)；`bin/alphapd` (`3c989fb67804e02e72de358d90b7604dad38b5b83f9790494907606cb27ca81e`)。
- **机制与 0.3.4 复验**：Basic Auth 下 `GET /wireless.htm?WEPEncryption=` 栈溢出。0.3.4 `query:WEPEncryption` 14 攻击与 3 变异全过，候选 SHA256 `68235e061e5fc65ec6bb10d2d95d5cc8ff6dc5c31cf9dd258f7af3a379bcd4c2`。案例卡见 [cve-2019-10999](../cases/dlink/dcs-5020l-a1-1.15b12/cve-2019-10999/README.md)。

### CVE-2024-44589 (DCS-960L Rev. A 1.09b02)
- **固件 / 基线 SHA256**：`DCS-960L_fw_reva_109b02_all_multi_20200110.zip` (`35cecfb35369c1b21211ed836b30dffe7388f9599dc3db7910e664aae00d0c37`)；`web/cgi-bin/hnap/hnap_service` (`ae932e738c46846d5faaf010464a6bfe0a7b2f8cf9cf33bb1571f5530baef903`)。
- **机制与 0.3.4 复验**：未认证 `<Action>` 栈溢出。0.3.4 `xml:Action` 执行 14 攻击、3 变异、`strong` 正常差分与 2 项共现参数探测，候选 SHA256 `70e69e7704ec01fd973f76e2d2019a6b6fcf6c34aaaa124c8ebb69847e69cfd6`。案例卡见 [cve-2024-44589](../cases/dlink/dcs-960l-a1-1.09b02/cve-2024-44589/README.md)。

### CVE-2024-48168 (DCS-960L Rev. A 1.09b02)
- **固件 / 基线 SHA256**：同 DCS-960L（`ae932e73...`）。
- **机制与 0.3.4 复验**：`soap:Body` 超长 XML 子元素名栈溢出（跨调用者 716 字节栈槽容量）。0.3.4 修正 `xml_tag_name` 提取优先级并标 `normal:omitted` 为 `inapplicable`，执行 6 攻击、1 变异与 `strong` 正常差分通过，候选 SHA256 `4ac2beb4bad44529ecbf00cb640ff9e6d2daff37c510a549bc36c5179522575c`。案例卡见 [cve-2024-48168](../cases/dlink/dcs-960l-a1-1.09b02/cve-2024-48168/README.md)。

### CVE-2018-6530 (DIR-865L Rev. A 1.00B24)
- **固件 / 基线 SHA256**：`DIR-865L_fw_reva_100b24_ALL_en.zip` (`d75de8837dff3708b7ccac468515ad14e6a9e15087d677cfe80c65b6e115de62`) / `DIR865LA1_FW100b24.bin` (`7aee8ea969868732cf9c7ef13e7f0205cf06fd442b0fe9896eaf0faf7a54f927`)；`htdocs/cgibin` (`374465c68f25a1560f408f8e6cd90565a65c461e31d130e7be602b4c7239ebbc`)。
- **机制与 0.3.4 复验**：49152 端口 `soap.cgi?service=` 命令注入。0.3.4 纳入扩展 shell 绕过与语义正常样本，执行 24 攻击、29 覆盖类与 10 变异全通过，候选 SHA256 `48c11c00bd637724379616b00221f0e061d2dbfddf8c196be74d00372c62724f`。案例卡见 [cve-2018-6530](../cases/dlink/dir-865l-a1-1.00b24/cve-2018-6530/README.md)。

### CVE-2026-13545 (DCS-935L Rev. A 1.10B01)
- **固件 / 基线 SHA256**：`DCS-935L_REVA_FIRMWARE_1.10B01.zip` (`36374446bcef31d028e91f463ebe528d9a12c426292c284e5e624a7d775c2621`) / `DCS-935L_A1_FW_1.10.01_20161128_r4156.bin` (`4e27027de45b7d9715cdcae454c1598c95489f41365fa758685e05ca35bf1b06`)；`setconf.cgi` (`0d28c18ebac72d6a4456219d2464f61b5d389aad95777f1a9bde7440919a6c65`)。
- **机制与 0.3.4 复验**：`setconf.cgi` `UID` `popen` 命令注入。0.3.4 加权选择正确抽取 `UID`（修正此前误选 `account` 的缺陷），执行 23 攻击、28 覆盖类、10 变异与 2 项共现参数探测，候选 SHA256 `8864cd24001eddc50ba56c998f29818a00d608b0ef8bec380bf46af7148091d6`。案例卡见 [cve-2026-13545](../cases/dlink/dcs-935l-a1-1.10b01/cve-2026-13545/README.md)。

## 探索性案例接入记录（未计入 11/11 标准基线）

- **D-Link DIR-1960 Rev. A 1.11B03 (`CVE-2022-31414`)**：内置 `shrs` 解密提取与未对齐访存版 `qemu-user` 已解决早期加密卷与加载期 `SIGBUS` 阻塞，`bin/prog.cgi` FastCGI 重托管与 `fatal_exit` 复现已打通；后续真实闭环与回归复验记录见 [CHANGELOG](CHANGELOG.md) 及案例卡 [cve-2022-31414](../cases/dlink/dir-1960-a1-1.11b03/cve-2022-31414/README.md)。

## 解释限制

- 所有结论均来自隔离 PRoot/QEMU 用户态环境中针对已声明 PoC、固定检查与强化等价类用例的实测，**不代表物理硬件实机、真实固件升级镜像或未知未测试路径已通过验收**；
- `CVE-2024-48168` 与 `CVE-2018-6530` 的独立 holdout 请求与部分回归正常请求载荷一致；
- ARM32、AArch64、HTTPS、multipart 上传与堆/UAF 类漏洞均未包含在本清单已支持范围内。

## 外部参考

- [CVE-2025-6291](https://www.cve.org/CVERecord?id=CVE-2025-6291) | [CVE-2024-57595](https://nvd.nist.gov/vuln/detail/CVE-2024-57595) | [CVE-2025-10666](https://nvd.nist.gov/vuln/detail/CVE-2025-10666)
- [CVE-2024-27683](https://www.cve.org/CVERecord?id=CVE-2024-27683) | [CVE-2025-2621](https://www.cve.org/CVERecord?id=CVE-2025-2621) | [CVE-2025-2620](https://www.cve.org/CVERecord?id=CVE-2025-2620)
- [CVE-2019-10999](https://nvd.nist.gov/vuln/detail/CVE-2019-10999) | [CVE-2024-44589](https://www.cve.org/CVERecord?id=CVE-2024-44589) | [CVE-2024-48168](https://www.cve.org/CVERecord?id=CVE-2024-48168)
- [CVE-2018-6530](https://www.cve.org/CVERecord?id=CVE-2018-6530)
