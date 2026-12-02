# 已验证固件与 CVE 清单

本文是固件真实验证结果的唯一入口。这里只登记已经完成受控重托管复现、模型修复、候选验证和独立验证的固件/CVE 组合；BootPlan 候选、单元测试、合成样本、计划中的 CVE 和历史手工分析都不会进入本清单。可迁移的案例卡见 [../cases/README.md](../cases/README.md)。

## 入库标准

新增一行必须同时具备：

1. 原始固件、rootfs、目标 ELF、PoC 和候选产物的 SHA/身份绑定；
2. 原始固件在重托管中可稳定复现可归因故障；
3. 已注册 runtime、架构和协议能力均通过 `repair doctor`；
4. 真实 `repair run` 返回 `validated_candidate`；
5. 独立 `repair verify` 记录最终验证结论；
6. 清楚列出未验证边界，不把受控实验扩大成硬件或官方 CVE 全场景验证。

## 当前已验证矩阵

当前已验证 **10** 个固件/CVE 组合（9 个固件、10 条 CVE）。

| CVE | 设备与固件 | 目标 | 架构 | 协议 | 漏洞类型 | 修复路线 | 真实 run | run 结果 | 独立验证 |
|---|---|---|---|---|---|---|---|---|---|
| CVE-2025-6291 | D-Link DIR-825 Rev. B 2.03 NA | `sbin/httpd` | MIPS32 big-endian / o32 | 80 端口 ASCII HTTP GET/HEAD | `do_file` 请求路径栈溢出 | FirmAE analysis/intake + `native-proot-mips32be` | `20261021-024629-b18f2722` | `validated_candidate` | `verified_with_cleanup_warnings` |
| CVE-2024-57595 | D-Link DIR-825 Rev. B 2.03 NA | `sbin/httpd` | MIPS32 big-endian / o32 | 80 端口受限 ASCII GET/POST 表单与多步认证 | `apc_client_pin.cgi` `wps_pin` 命令注入 | FirmAE analysis/intake + `native-proot-mips32be` | `20261023-015556-7ca0e8ea` | `validated_candidate` | `verified_with_cleanup_warnings` |
| CVE-2025-10666 | D-Link DIR-825 Rev. B1 2.09EUb09beta03 | `sbin/httpd` | MIPS32 big-endian / o32 | 80 端口受限 ASCII GET/POST 表单与多步认证 | `countdown_time` 长值状态污染与渲染栈溢出 | FirmAE/Greenhouse diagnostic-only intake + `native-proot-mips32be` | `20261030-013716-09ee0fad` | `validated_candidate` | `verified_with_cleanup_warnings` |
| CVE-2024-27683 | D-Link GO-RT-AC750 A1 1.01b03 | `htdocs/cgibin` | MIPS32 big-endian / o32 | 80 端口受限 HTTP/HNAP `SOAPAction` | 长 `SOAPAction` 多阶段传播栈溢出 | Prepared rootfs + `native-proot-mips32be` | `20261110-222246-ef8b1acd` | `validated_candidate` | `verified` |
| CVE-2025-2621 | D-Link DAP-1620 A1 1.03b08 | `sbin/lighttpd` | MIPS32 little-endian / o32 | 80 端口 ASCII HTTP GET/HEAD | `/storage?uid=` 栈溢出 | Greenhouse diagnostic-only intake + auto profile + `native-proot-mips32le` | `20261113-021732-6494d4c1` | `validated_candidate` | `verified` |
| CVE-2025-2620 | D-Link DAP-1620 A1 1.03b08 | `lib/mod_graph_auth.so`（`sbin/lighttpd` 加载） | MIPS32 little-endian / o32 | 80 端口 ASCII HTTP GET/HEAD | 超长重复 URI 路径字符串边界溢出 | FirmAE diagnostic-only intake + auto profile + `native-proot-mips32le` | `20261113-192239-03921eec` | `validated_candidate` | `verified` |
| CVE-2019-10999 | D-Link DCS-5020L A1 1.15b12 | `bin/alphapd` | MIPS32 little-endian / o32 | 80 端口受限 HTTP Basic Auth / 多步 | 认证 GET `WEPEncryption` 查询参数栈溢出 | FirmAE intake + auto profile + `native-proot-mips32le` | `20261118-212916-c82bbbec` | `validated_candidate` | `verified` |
| CVE-2024-44589 | D-Link DCS-960L Rev. A 1.09b02 | `web/cgi-bin/hnap/hnap_service` | MIPS32 big-endian / o32 | 80 端口 HNAP SOAPAction / XML body | 未认证 `Login` 请求 `<Action>` 元素栈溢出 | FirmAE intake + auto profile + `native-proot-mips32be` | `20261125-151724-a6329abc` | `validated_candidate` | `verified` |
| CVE-2024-48168 | D-Link DCS-960L Rev. A 1.09b02 | `web/cgi-bin/hnap/hnap_service` | MIPS32 big-endian / o32 | 80 端口 HNAP SOAPAction / XML body | 未认证 HNAP 请求 `soap:Body` 子元素**元素名**栈溢出 | FirmAE intake + auto profile + `native-proot-mips32be` | `20261125-174230-05fbc870` | `validated_candidate` | `verified` |
| CVE-2018-6530 | D-Link DIR-865L Rev. A 1.00B24 | `htdocs/cgibin` | MIPS32 little-endian / o32 | 49152 端口 SOAP POST（`SOAPAction` + XML body + `?service=` 查询串） | `soap.cgi` `?service=` OS 命令注入 | FirmAE intake + 通用 daemon 启动链 + `native-proot-mips32le` | `20261128-143723-28f8bbce` | `validated_candidate` | `verified` |
| CVE-2026-13545 | D-Link DCS-935L Rev. A 1.10B01 | `web/cgi-bin/localrecording/setconf.cgi` | MIPS32 big-endian / o32 | 80 端口表单 POST | `setconf.cgi` `UID` 参数 OS 命令注入（`popen`） | FirmAE intake + 内置 `runcgi` 前缀映射 + 通用 httpd 启动链 + `native-proot-mips32be` | `20261128-184612-f2a6ebc3` | `validated_candidate` | `verified` |

## CVE-2025-6291 证据摘要

- 原始固件：`dir825_revB_fw_203NA.bin`，SHA256 `379836b8625f32fb3c2642656f056e9bf43f929101e2ff758bb5049c5373ef2d`。
- 目标 `sbin/httpd` SHA256：`a7b4741736dd3f5572da480deb3a785fb17d3b5b60e7bf82f686b9844b5097b7`。
- 崩溃位置对应 `do_file` 路径拼接的无界 `strcat`；修复定位点为十进制 `4236836`（`0x40A624`）。
- 受控 PoC 使用长 URI 加 `.gif` 后缀的 ASCII GET 请求触发栈溢出，并在修复后通过固定检查和生成测试。
- 0.3.0 真实 run：`20261021-024629-b18f2722`，耗时 855.539 秒，基线固定检查 1/1，最终生成测试 3/3。
- 修复候选 `sbin/httpd` SHA256：`464832db54db8c4dec28c3d7ef335a2313d172a3144bf50a52db92ce6f1d8ddd`。
- 独立验证：`verified_with_cleanup_warnings`；警告仅为 root 持有的临时 `host-rootfs` 目录无法由非 root 控制器删除，不否定候选验证。
- 详细部署、全量回归和报告路径见 [../VALIDATION.md](../VALIDATION.md)。

## CVE-2024-57595 证据摘要

- 原始固件与目标 `sbin/httpd` SHA256 与 CVE-2025-6291 案例一致，均来自 DIR-825 Rev. B 2.03 NA 官方 ZIP。
- 受控 PoC 是六步声明式流程：首页字段捕获、登录、认证页确认、合法 PIN `12345670`、8 字节注入 PIN `';>/Q ;#`、触发后再提交合法 PIN。基线证据以 `/Q` marker 差异、请求字节 SHA、目标身份和目标存活绑定。
- 模型定位到 `apc_client_pin.cgi` handler 的 `_system` 调用点 `4272620`（`0x004131ec`）；runtime sink differential probe 显示阻断该调用后 marker 消失并成功回滚 baseline。
- 候选使用 wrapper 语义：命令含 shell 控制元字符时不调用原 `_system`；合法命令返回 0 并由控制器生成 trampoline 重新调用原函数，保留合法 PIN 保存功能。
- 0.3.0 真实 run：`20261023-015556-7ca0e8ea`，耗时 1702.185 秒，基线固定检查 1/1，最终生成测试 4/4。
- 修复候选 `sbin/httpd` SHA256：`9045157760a96ef8b8a046b3f1d90356960e5ec05b86fda62fc445276c5798bf`；模型源码 SHA256：`f95f9a690791818580ac55feed80f2bc2c6f325e57149622045a74cefc2976aa`。
- 独立验证：`verified_with_cleanup_warnings`；警告仅为 root 持有的临时 `host-rootfs` 目录无法由非 root 控制器删除，不否定回滚、重部署和候选验证。
- 团队案例卡、PoC、补丁工件和脱敏报告见 [../cases/dlink/dir825b-2.03/cve-2024-57595/README.md](../cases/dlink/dir825b-2.03/cve-2024-57595/README.md)。

## CVE-2025-10666 证据摘要

- 原始固件：`DIR-825_fw_revb_209EUb09_03_ALL_multi_20130114.zip`，SHA256 `13dbbd03a317ef3d80f07a4d967a73b3025c7baa574bed7ee109f15673dbfca1`；选中镜像 `DIR825B1_FW209EUB09_03.bin`，SHA256 `149c878232fa94b3d3063be251c70c366165a153167a66f94140a3067108ce0c`。
- 目标 `sbin/httpd` SHA256：`460426b52bd08a826e9bb239d05dbe60f60b982510261de5dd90f696b8c08b85`。这是 DIR-825 B1 2.09EU 样本，不能与旧 DIR-825 B 2.03NA 案例的目标哈希混用。
- 受控 PoC：登录后先写入 40 字节合法 `countdown_time` 并渲染成功，再写入 4096 字节值并渲染 `reboot.asp`；基线出现目标身份绑定的非自愿 `SIGSEGV`。
- 定位链：`countdown_time` 字符串 `0x00462844` → GP 引用 `0x004105c0/0x00410614` → stripped 函数 `0x00410518-0x004106d4` → `get_cgi` 输入链 → `0x00410618` 的 `nvram_set` 调用。`call_arguments` 证明 `$a0` 为 `countdown_time`，`$a1` 来自 `get_cgi` 返回值或默认值。
- Runtime call-through marker 证明 `0x00410618` 在触发路径执行；baseline 仍崩溃，因此该结果只是路径证据，不是修复证据。
- 候选使用 wrapper：`$a1` 值长度达到 64 字节即返回非零并阻断原 `nvram_set`；短值返回 0 并由 trampoline 重新调用原函数。候选 SHA256 为 `8cee03261e39d055b28e26e7532013b9c87a95b0b9a6531a416f0885f23a57b8`。
- 0.3.2 真实 run：`20261030-013716-09ee0fad`，耗时 2059.881 秒，基线固定检查 1/1，首轮生成测试 4/4。原始报告保留当时的开发版本号，当前发布将这些改动归入 0.3.2。
- 独立验证：回滚恢复 baseline SHA 并复现原漏洞；同一候选重部署后 fixed check、replay 和 6/6 测试通过，结论为 `verified_with_cleanup_warnings`。警告仍仅为 root 持有的临时 `host-rootfs` 目录删除权限。
- 该 wrapper 阻断已确认的超长字段写入链，不证明后续渲染函数中的所有 `sprintf` 调用点都已完成通用加固。
- 团队案例卡、PoC、补丁工件和脱敏报告见 [../cases/dlink/dir825b1-2.09eu/cve-2025-10666/README.md](../cases/dlink/dir825b1-2.09eu/cve-2025-10666/README.md)。

## CVE-2024-27683 证据摘要

- 固件 ZIP：`GO-RT-AC750_fw_reva_101b03_ALL_de_20140922.zip`，SHA256
  `983370c01ae3a8f46d4c8f3ffbd14e55657c5ee3736987c5ecc1ebde7bbb9303`；
  内部镜像 `GORTAC750_A1_FW_v101b03.bin`，SHA256
  `7b63b88d86c522aed864625b966333409983f313b9d95a34d454ff52730ed230`。
- 目标 `htdocs/cgibin` baseline SHA256：
  `afcf73f28f6506228f5c67b6e7f1122dae0a222c8e50185a26c280151c514728`。
- 受控 PoC：先执行正常 `GetDeviceSettings` HNAP 请求，再提交
  `http://purenetworks.com/HNAP1/GetDeviceSettings/` 加 4000 个 `A` 的
  `SOAPAction`；baseline 出现目标身份绑定的 fatal `SIGSEGV`。
- 第 1 轮下游 wrapper 候选仍触发原崩溃，被 runtime 反证并关闭；
  第 2 轮定位到真实 crash route 中 `hnap_main` 的
  `getenv("HTTP_SOAPACTION")` 返回边界 `4267916`（`0x00411f8c`）。
- 只读 capacity oracle 证明 normal action 的终止位置为 47，safe max
  offset 为 48，超长 trigger 在该边界前无 NUL；静态 HNAP action inventory
  和 runtime 样本共同约束写入范围。
- 候选使用控制器生成的 `return_normalization`：先调用原 `getenv`，仅当
  返回值在授权边界内时保留原结果；超长返回值在 offset 48 处单写 NUL 后
  返回。候选 SHA256：
  `38b02cae99df74873ec56664ca2c075a4a007da48802089b0fedf757df9e1665`。
- 0.3.2 真实 run：`20261110-222246-ef8b1acd`，耗时 889.017 秒，9 次模型
  调用，最终 fixed checks、replay 和 3/3 测试通过，结论
  `validated_candidate`。
- 独立 `repair verify --run`：回滚、baseline 复现、候选重部署和验证全部
  通过，结论 `verified`，无 cleanup warning。
- 2026-11-11 稳定性复测：`20261111-130702-957ac9e8`，耗时 984.024 秒，
  3 个修复轮后再次达到 `validated_candidate`，并收敛到同一 candidate
  SHA256；最终 3/3 测试通过，独立 verify 为 `verified`。
- 团队案例卡、声明式 PoC、补丁身份与脱敏验证摘要见
  [../cases/dlink/go-rt-ac750-a1-1.01b03/cve-2024-27683/README.md](../cases/dlink/go-rt-ac750-a1-1.01b03/cve-2024-27683/README.md)。

## CVE-2025-2621 证据摘要

- 固件 ZIP：`DAP-1620_fw_reva_103b08-03_ALL_multi_20160309.zip`，SHA256
  `d4b0fe4137fae21052bae91efd994a98fb76a1fd50f03a219c57673af4e95644`；内部镜像
  `DAP1620_RevA_Firmware103B08-03.bin`，SHA256
  `bef863be38112fcb323dac58bc18e48c317efdf1ae7479e3ee8b7978ad8be662`。
- 目标 `sbin/lighttpd` baseline SHA256：
  `071cf4d4a374055e225cfa42cc3f6d467331f9ff54634aa2d854215d390c2f44c`。
- Greenhouse diagnostic-only intake 生成私有 rootfs；auto profile 选中
  `sbin/lighttpd` 并验证最小受控配置，doctor 报告 `native-proot-mips32le`、
  `mips32le/little` 和 HTTP GET/HEAD 能力全部支持。
- 受控 PoC 使用 `GET /storage?uid=<104 A>`。baseline 触发目标身份绑定的
  `SIGSEGV`；短 `uid` 控制请求返回完整 HTTP 401 且目标存活。
- 模型定位到 `check_dws_cookie` 中 `0x00412814` 的 canonical indirect
  `strcpy` 调用；静态 argument flow 恢复目的栈容量 88 字节，source 来自
  `strstr(..., "?uid=")` 返回值加一。
- 候选 wrapper 只读扫描 source 最多 88 字节：短输入返回 0 并调用原
  `strcpy`，超长输入返回非 0 并跳过该写入。候选 SHA256：
  `bb0447b1cc2eda4cff2a9f0dc3d517cfb72d6934ea7c3cdb97b68ba342c7a823`。
- 0.3.2 真实 run：`20261113-021732-6494d4c1`，耗时 280.829 秒，12 次模型调用，
  1 轮修复，轮内 2/2 测试通过。
- 独立 `repair verify --run`：回滚、baseline 复现、候选重部署、fixed check、
  replay 和 3/3 测试全部通过，结论 `verified`，无 cleanup warning。
- 团队案例卡、PoC、修复源码、proposal、patch record 和脱敏验证摘要见
  [../cases/dlink/dap-1620-a1-1.03b08/cve-2025-2621/README.md](../cases/dlink/dap-1620-a1-1.03b08/cve-2025-2621/README.md)。

## CVE-2025-2620 证据摘要

- 固件 ZIP、内部 BIN、`sbin/lighttpd` 进程身份与 CVE-2025-2621 使用同一样本；本案例
  的修复目标是 lighttpd 加载的 `lib/mod_graph_auth.so`，baseline SHA256
  `5756631204cd150c6962316a9df603bdf4530dba374300c77e0fc58ca2af8ffb`。
- FirmAE diagnostic-only intake 物化私有 rootfs；auto profile 绑定 `sbin/lighttpd`
  进程目标，doctor 确认 `native-proot-mips32le`、`mips32le/little` 和 HTTP
  GET/HEAD 能力支持。
- 受控 PoC 使用 `GET /<1200 A> HTTP/1.0`。长度差分给出安全运行长度 1057 和崩溃上界
  1128；故障证据绑定请求字节、目标身份和 fatal exit，短控制请求返回完整响应且目标
  存活。
- 模型注册 fresh site `0x00002364`，该点是 `sprintf` 调用；控制器证据把 request-owned
  source 绑定到 `$a2`，授权边界为 1024 字节。patch-site reachability probe 为
  inconclusive，未被当作支配性阳性，也没有作为拒绝位点的基础设施证据。
- 候选使用 PIC `dynamic_first_load_tail` wrapper：只读扫描 source 最多 1024 字节；
  已终止 source 保留原行为，无终止符 source 在 offset 1023 写一个 NUL 后继续调用原
  `sprintf`。候选 SHA256 为
  `8b0718acbe0e2e28a174ff8ca540827dce3cfa79de393714c1fd138152894962`。
- 0.3.2 真实 run：`20261113-192239-03921eec`，耗时 351.355 秒，12 次模型调用，1 轮
  修复，fixed checks 1/1，replay 稳定，轮内 2/2 测试通过。
- 独立 `repair verify --run`：回滚恢复 baseline 并复现原漏洞，候选重部署后 fixed
  check、replay 和 3/3 测试通过，结论 `verified`。
- 团队案例卡、PoC、修复源码、proposal、patch record 和脱敏验证摘要见
  [../cases/dlink/dap-1620-a1-1.03b08/cve-2025-2620/README.md](../cases/dlink/dap-1620-a1-1.03b08/cve-2025-2620/README.md)。

## CVE-2019-10999 证据摘要

- 固件 ZIP：`DCS-5020L_fw_reva_115b12_all_en_20180720.zip`，SHA256
  `8da1559b76b4620a8b80ffc2eaa20f1afdc16c0b72a2e84dc89c6bbc14502b2c`；内部镜像
  身份 `DCS_5020L_A1_Firmware_v1.15.12`，数据集归档关联 SHA256
  `7f28fc61031bdfd04477cf07fa2a23ee985df5b106316db5e600b1d6a334ca0d`。
- 目标 `bin/alphapd` baseline SHA256：
  `3c989fb67804e02e72de358d90b7604dad38b5b83f9790494907606cb27ca81e`。
- FirmAE intake 物化私有 rootfs；auto profile 绑定 `bin/alphapd`，doctor
  确认 `native-proot-mips32le` 和受限 HTTP Basic Auth / 多步能力支持。
- 受控 PoC 先认证 `GET /wireless.htm` 作为控制请求，再认证
  `GET /wireless.htm?WEPEncryption=<64 A>`。baseline 在渲染回调中触发目标身份
  绑定的 `SIGSEGV`。
- 模型经过 9 个定位轮次后注册 fresh site `0x00444538`
  （`strcpy(sp+24, WEPEncryption)`，split-t9-jalr）。静态证据确定 72 字节
  frame 中 destination 容量为 16 字节，下一个保存槽在 `sp+40`；该边界不再把整个
  48 字节可用区域误当作 destination。
- 候选 wrapper 只读扫描 source 前 16 字节：有终止符时返回 0 并保留原 `strcpy`；
  无终止符时返回非 0 并跳过写入，guard 自身零写内存。候选 SHA256 为
  `4be6bf1a4092f87bfc35d502057045f713f7e8f54c911e669f42195349fe1804`。
- 0.3.3 真实 run：`20261118-212916-c82bbbec`，464.133 秒，12 次模型调用，
  9 个定位轮次后 1 轮修复；
  fixed checks 1/1、replay 稳定、轮内测试 2/2 通过。
- 独立 `repair verify --run`：回滚 baseline、复现原漏洞、候选重部署、fixed check、
  replay 和 3/3 测试全部通过，结论 `verified`，无 cleanup warning。
- 团队案例卡、声明式 PoC、guard 身份、容量摘要和脱敏验证记录见
  [../cases/dlink/dcs-5020l-a1-1.15b12/cve-2019-10999/README.md](../cases/dlink/dcs-5020l-a1-1.15b12/cve-2019-10999/README.md)。

## CVE-2024-44589 证据摘要

- 固件 ZIP：`DCS-960L_fw_reva_109b02_all_multi_20200110.zip`，SHA256
  `35cecfb35369c1b21211ed836b30dffe7388f9599dc3db7910e664aae00d0c37`。
- 目标 `web/cgi-bin/hnap/hnap_service` baseline SHA256：
  `ae932e738c46846d5faaf010464a6bfe0a7b2f8cf9cf33bb1571f5530baef903`；per-request
  CGI，崩溃不提供 PC/RA。
- FirmAE intake 物化私有 rootfs；auto profile 绑定 `hnap_service`，doctor
  确认 `native-proot-mips32be` 和 HNAP SOAPAction / XML body 能力支持。
- 受控 PoC 先发送 `GetDeviceSettings` 作为控制请求，再发送 `Login`
  SOAPAction 与 84,600 字节 `<Action>` 元素。baseline 在 Login 处理函数内触发
  目标身份绑定的 `SIGSEGV`。
- 模型用 4 个定位轮次注册 fresh site `0x00404154`
  （`strcpy($sp+116, ixmlGetElementValueByTag(doc, "Action"))`，
  split-t9-jalr）；第 1 轮注册因缺少 request-source lookup 证明被拒，
  补 `argument_flow` 后通过。来源按数据形状识别，不依赖函数名；静态证据确定
  destination 容量为 32,596 字节，下一个保存槽在 `sp+32712`（函数序言两次
  下调栈共 84,568 字节，归档的 `frame_size` 32752 只是第一段）。
  patch-site probe 在该位点 marker 命中，证实它在触发路径上。
  控制器把实测触发长度 84,600 与容量一并交给修复模型。
- 候选 wrapper 只读扫描 source 最多 32,596 字节：有终止符时返回 0 并保留原
  `strcpy`；无终止符时返回 1 并跳过写入，guard 自身零写内存。候选 SHA256 为
  `aa5febfca2cd8fdf36cc020ae4647d652e0f02a7c8f395a6771f0866d11e1d34`。
- 0.3.3 真实 run：`20261125-151724-a6329abc`，1092.597 秒，9 次模型调用，
  4 个定位轮次后 1 轮修复；
  fixed checks 1/1、replay 稳定、轮内测试 2/2、最终验证 3/3 通过。
- 独立 `repair verify --run`：回滚 baseline、复现原漏洞、候选重部署、fixed check、
  replay 和 3/3 测试全部通过，结论 `verified`，无 cleanup warning。
- 团队案例卡、声明式 PoC、guard 身份、容量摘要和脱敏验证记录见
  [../cases/dlink/dcs-960l-a1-1.09b02/cve-2024-44589/README.md](../cases/dlink/dcs-960l-a1-1.09b02/cve-2024-44589/README.md)。

## CVE-2024-48168 证据摘要

- 固件 ZIP、目标 ELF baseline SHA256 与 CVE-2024-44589 相同
  （`ae932e738c46846d5faaf010464a6bfe0a7b2f8cf9cf33bb1571f5530baef903`）；
  per-request CGI，崩溃不提供 PC/RA。漏洞路径独立：异常值是 `soap:Body`
  第一个子元素的元素名，不是 `<Action>` 元素文本。
- FirmAE intake 物化私有 rootfs；auto profile 绑定 `hnap_service`，doctor
  确认 `native-proot-mips32be` 和 HNAP SOAPAction / XML body 能力支持。
- 受控 PoC 先发送 `GetDeviceSettings` 控制请求，再发送 `Login` SOAPAction
  与 800 字符元素名的 `soap:Body` 子元素。baseline 在认证前的分发器
  `strcpy` 处触发目标身份绑定的 `SIGSEGV`。
- 控制器以 `request_source_dataflow("soap:Body")` 和 `ascii_search` /
  `data_references` / `containing_function` 三条种子把模型引到分发器；模型
  3 个定位轮次完成：`argument_flow(0x00402324, "soap:Body")` 确认 `$a1`
  直接来自 `ixmlNode_getLocalName`，`register_patch_site` 通过后给出结论。
- 目的地址是分发器的 caller 参数；控制器沿唯一调用者 `0x00402d04`（`main`）
  回溯一层，在调用者帧确定容量 **716 字节**（目的槽 `sp+131116`，下一个
  保存槽 `sp+131832`）。这是本案例新增的跨调用者容量解析。
- 候选 wrapper 只读扫描 source 最多 716 字节：有终止符时返回 0 并保留原
  `strcpy`；无终止符时返回 1 并跳过写入，guard 自身零写内存。候选 SHA256 为
  `b60ef115836f8ede5c7f6d89c4b3dd5d078685c69087a90e0bc19a9b27a181ad`。
- 0.3.3 真实 run：`20261125-174230-05fbc870`，822.701 秒，7 次模型调用，
  3 个定位轮次后 1 轮修复；fixed checks 1/1、replay 稳定、轮内测试 2/2、
  最终验证 3/3 通过。独立 holdout 请求与回归请求字节相同，是重复观测。
- 独立 `repair verify --run`：回滚 baseline、复现原漏洞、候选重部署、fixed check、
  replay 和 3/3 测试全部通过，结论 `verified`，无 cleanup warning。
- 本案例前三次真实 run 各暴露一个控制器缺陷（Python PoC 权威计划未加载、
  caller_argument 容量无法建立、nomination lock 与 handler coverage 互锁），
  修复记录见 [../cases/dlink/dcs-960l-a1-1.09b02/cve-2024-48168/README.md](../cases/dlink/dcs-960l-a1-1.09b02/cve-2024-48168/README.md)。
- 团队案例卡、声明式 PoC、guard 身份、容量摘要和脱敏验证记录见同一案例卡。

## CVE-2018-6530 证据摘要

- 固件 ZIP `DIR-865L_fw_reva_100b24_ALL_en.zip`，SHA256
  `d75de8837dff3708b7ccac468515ad14e6a9e15087d677cfe80c65b6e115de62`；内部镜像
  `DIR865LA1_FW100b24.bin`，SHA256
  `7aee8ea969868732cf9c7ef13e7f0205cf06fd442b0fe9896eaf0faf7a54f927`。D-Link US
  legacy 归档的 ZIP 外壳不同，内部镜像字节相同。
- 目标 `htdocs/cgibin` baseline SHA256
  `374465c68f25a1560f408f8e6cd90565a65c461e31d130e7be602b4c7239ebbc`，MIPS32LE，
  per-request CGI，由 UPnP 端口 49152 的独立 httpd 实例按请求拉起。
- 受控 PoC 在端口 49152 发三条未认证 SOAP 请求：正常 `service=WANIPConn1`
  证明 marker 不存在，`service=WANIPConn1;>Q;` 在 CGI 工作目录创建 marker
  `/var/htdocs/upnp/LAN-1/Q`，再发一次正常请求证明 CGI 仍应答。三条请求
  baseline 都返回 HTTP 500，状态码在该 CGI 上不是故障信号。
- 漏洞路径：`soapcgi_main` 把 `?service=` 之后的全部内容经
  `sprintf(0x444bb0, "sh %s/%s_%d.sh > /dev/console &", "/var/run", service)`
  拼成命令，再 `system($a0)`（sink `0x00416208`）。
- 模型 4 个定位轮次：`ascii_search("/var/run")` → `symbols(soapcgi)` →
  `function_calls(soapcgi_main, contains=system)` → 控制器 seed 的
  `call_arguments(0x00416208)` → `register_patch_site`。门禁以
  `marker_argument_flow` 接受，`argument_shapes` 为
  `["call_output_buffer", "clobbered_by_call"]`。
- 候选 wrapper 只读扫描 `$a0` 指向的完整命令串，遇 `;` `|` `` ` `` `$` `<`
  换行 `\` `"` 返回 1 跳过 `system`，否则返回 0 保留原调用；不拦 `>` `&`
  因为厂商格式串本身就含它们。候选 SHA256
  `2dcf0aaa77b12301fdc36277e6c06623662645b1ce927b608dc03a95fd20b3e3`。
- 0.3.3 真实 run：`20261128-143723-28f8bbce`，1007.088 秒，6 次模型调用，
  4 个定位轮次后 1 轮修复；fixed checks 1/1、replay 稳定、轮内测试 2/2、
  最终验证 3/3 通过。独立 holdout 与回归请求字节相同，是重复观测。
- 独立 `repair verify --run`：回滚 baseline、复现原漏洞（marker 再次出现）、
  候选重部署、fixed check、replay 和 3/3 测试全部通过，结论 `verified`。
- 本案例暴露五项控制器缺陷（隧道端口路由、命令注入门禁强制 URL 字面量链、
  generate-tests 协议写死、baseline 状态码与格式校验互锁、分析器不失效
  caller-saved 寄存器）。前一次真实 run `20261128-140950-76b385f3` 因最后
  一项用了两轮；修复后归档 run 一轮通过。
  修复记录见 [../cases/dlink/dir-865l-a1-1.00b24/cve-2018-6530/README.md](../cases/dlink/dir-865l-a1-1.00b24/cve-2018-6530/README.md)。
## CVE-2026-13545 证据摘要

- 固件 ZIP `DCS-935L_REVA_FIRMWARE_1.10B01.zip`（D-Link US legacy），SHA256
  `36374446bcef31d028e91f463ebe528d9a12c426292c284e5e624a7d775c2621`；内部镜像
  `DCS-935L_A1_FW_1.10.01_20161128_r4156.bin`，SHA256
  `4e27027de45b7d9715cdcae454c1598c95489f41365fa758685e05ca35bf1b06`。
- 目标 `setconf.cgi` baseline SHA256
  `0d28c18ebac72d6a4456219d2464f61b5d389aad95777f1a9bde7440919a6c65`，MIPS32BE，
  per-request CGI，由常驻 `web/httpd` 按请求拉起；接入靠 httpd 二进制内内置的
  `runcgi` + `/localrecording/` 前缀表完成，没有设备专属 profile。
- 受控 PoC 发两条未认证表单 POST：合法表单 `UID=1` 证明 marker 不存在，
  `UID=1;>Q;#` 在 CGI 工作目录创建 marker `/web/Q`。两条请求 baseline 都返回
  HTTP 200 + `error_code 25000500`（镜像里没有 `/mydlink/localrec`），状态码和
  响应体都不是故障信号。
- 漏洞路径：`main` 把 `UID` 用 `strcpy` 拷进 `$sp+0x360`，作为 `$a2` 传给
  `0x00400e40`；后者 `sprintf($sp-576+288, "/mydlink/localrec -f 25 -n %d -v %s -o %d", ..., UID, ...)`
  再 `popen($a0, "r")`（sink `0x00400f10`）。
- 模型 3 个定位轮次：`ascii_search("/mydlink/localrec")` → `function_calls(0x00400e40, contains=popen)`
  → `register_patch_site` → `call_arguments(0x00400f10)`。门禁以 `marker_argument_flow`
  接受，`$a0` 为 `call_output_buffer`，producer 的 `$a3` 为 `caller_argument`。
- 候选 wrapper 只读扫描 `$a0` 指向的完整命令串，遇 `; & | > < \` $ ( ) \\ " '`
  换行回车返回 1 跳过 `popen` 并返回空指针，否则保留原调用。候选 SHA256
  `abf28f7dae7a0bee87d149ba3529c3929bbd964e589b2caccf42caa57e3eac49`。
- 0.3.3 真实 run：`20261128-184612-f2a6ebc3`，309.11 秒，9 次模型调用，3 个
  定位轮次后 1 轮修复；fixed checks 1/1、replay 稳定、轮内测试 2/2、最终验证
  3/3 通过。独立 holdout 用 `UID=2`，只与回归请求差一位数字，行为变化很弱。
- 独立 `repair verify --run`：回滚 baseline、复现原漏洞（marker 再次出现）、
  候选重部署、fixed check、replay 和 3/3 测试全部通过，结论 `verified`。
- 本案例暴露六项控制器缺陷（内置 `runcgi` 映射未识别、栈缓冲区重载不识别为
  producer 输出、失效寄存器跨调用仍算请求参数、`request_owned` 门禁不认 producer
  参数链、植入区与 `.data` 同 64 KiB 页、拦截路径返回旧 `$v0`）。前三次真实 run
  均失败；修复后归档 run 一轮通过。
  修复记录见 [../cases/dlink/dcs-935l-a1-1.10b01/cve-2026-13545/README.md](../cases/dlink/dcs-935l-a1-1.10b01/cve-2026-13545/README.md)。

## 未能接入的固件

| 固件 | 目标 | 结果 | 原因 |
|---|---|---|---|
| DIR-1960 A1 1.11b03 | CVE-2022-31414 | 三个 rehost 后端全部失败，未进入 doctor | 官方镜像使用加密卷结构；FirmAE 报 `Extracting root filesystem failed`，Greenhouse 内部同样没有产出 rootfs，Firmwell 的 FACT 提取器嵌套容器挂起。固件 SHA256 已与数据集记录核对一致 |

## 边界与解释限制

- 公开 CVE 描述或第三方资料可能提到 HTTP POST；本项目实测和当前注册协议能力针对该 2.03NA 样本中的无鉴权 `.gif` GET 分支完成复现与修复验证。
- 本清单证明的是受控 PRoot/QEMU 环境中的漏洞复现与修复，不证明物理 DIR-825 硬件、官方固件升级流程或完整官方 CVE 利用面已经验证。
- 受限表单 POST 和多步 HTTP 协议仅在 CVE-2024-57595 的已声明认证流程、表单字段和 marker 场景中验证，不能推广为任意 HTTP 或 Web 漏洞支持。
- CVE-2025-10666 的多步表单证据仅覆盖声明流程中的 `dhcp_release.cgi` 状态写入和 `restore_default_wireless.cgi` 渲染链；其他 action CGI、模板和渲染路径未逐一验证。
- CVE-2024-27683 的 HNAP 证据仅覆盖当前声明的 `GetDeviceSettings` 正常请求、
  4048 字节 `SOAPAction` trigger 和一个独立 HTTP 控制请求；不能推广为任意
  HNAP action、HTTPS、非 80 端口或完整官方 CVE 利用面。
- CVE-2025-2621 仅验证 DAP-1620 A1 1.03b08 的 `sbin/lighttpd`、80 端口 GET
  `uid` 输入和 Greenhouse → auto profile → `native-proot-mips32le` 受控链路；
  不代表该固件的 lighttpd 模块、HTTPS、其他地区版本或任意 MIPS32LE 固件已验证。
- CVE-2025-2620 仅验证同一 DAP-1620 A1 1.03b08 样本中 lighttpd 加载的
  `lib/mod_graph_auth.so`、80 端口重复 URI GET 和 FirmAE → auto profile →
  `native-proot-mips32le` 受控链路；patch-site reachability probe 为 inconclusive，
  结论不推广为任意 DSO 漏洞、物理硬件或完整官方 CVE 利用面已验证。
- CVE-2019-10999 仅验证 DCS-5020L A1 1.15b12 的 `bin/alphapd`、80 端口认证
  认证 GET `WEPEncryption` 查询参数输入和 FirmAE → auto profile →
  `native-proot-mips32le` 受控链路；不推广为任意认证表单、任意栈溢出、
  shellcode 利用面、其他 DCS 型号或物理硬件已验证。
- CVE-2024-44589 仅验证 DCS-960L Rev. A 1.09b02 的 `hnap_service`、80 端口
  未认证 HNAP `Login` 请求 `<Action>` 输入和 FirmAE → auto profile →
  `native-proot-mips32be` 受控链路；不推广为任意 HNAP 动作、其他型号或物理硬件已验证。
- CVE-2024-48168 仅验证同一 `hnap_service` 中认证前分发器对 `soap:Body`
  子元素元素名的 `strcpy`；guard 不处理 `ixmlNode_getLocalName` 返回空指针的
  情况（与原代码一致），独立 holdout 与回归请求字节相同，不构成独立行为检查。
- ARM、AArch64、其他品牌、其他目标服务和 Greenhouse 权威修复路线仍未验证。

## 外部参考

- [CVE-2025-6291 CVE 记录](https://www.cve.org/CVERecord?id=CVE-2025-6291)
- [CVE-2024-57595 NVD 记录](https://nvd.nist.gov/vuln/detail/CVE-2024-57595)
- [CVE-2025-10666 NVD 记录](https://nvd.nist.gov/vuln/detail/CVE-2025-10666)
- [CVE-2024-27683 CVE 记录](https://www.cve.org/CVERecord?id=CVE-2024-27683)
- [VulDB 313293](https://vuldb.com/vuln/313293)
- [CVE-2025-2621 CVE 记录](https://www.cve.org/CVERecord?id=CVE-2025-2621)
- [CVE-2025-2620 CVE 记录](https://www.cve.org/CVERecord?id=CVE-2025-2620)
- [CVE-2019-10999 NVD 记录](https://nvd.nist.gov/vuln/detail/CVE-2019-10999)
- [CVE-2024-44589 CVE 记录](https://www.cve.org/CVERecord?id=CVE-2024-44589)
- [CVE-2024-48168 CVE 记录](https://www.cve.org/CVERecord?id=CVE-2024-48168)
