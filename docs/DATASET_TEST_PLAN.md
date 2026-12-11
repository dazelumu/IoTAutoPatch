# 参考固件数据集测试跟踪

本清单用于跟踪外部参考数据集（`ZephyrVictor/IoT_patch_dataset`，提交 `db7058de`，共 60 个 D-Link target 中标记为 `confirmed` 的 CVE）在本控制器下的实际能力覆盖与验证状态，不与非数据集案例混淆。

状态定义：
- `completed`：已完成真实修复达到 `validated_candidate` 并通过 0.3.4 独立 `repair verify`；
- `in_progress`：提取、物化或 PoC 复现阶段已部分打通，尚待完成后续闭环或修复环境兼容阻塞；
- `blocked_by_capability`：数据集确认漏洞真实存在，但当前控制器尚缺对应协议、定位或修复原语；
- `deferred`：漏洞类型、协议或 CPU 架构超出当前研究路线范围。

## 数据集内已完成验证（9 条）

> 说明：DIR-825 Rev. B 2.03 的 `CVE-2025-6291` 与 `CVE-2024-57595` 不属于该 60 固件数据集，连同以下 9 条合计构成本项目当前的 **11/11** 已验证矩阵（详见 [SUPPORTED_FIRMWARE.md](SUPPORTED_FIRMWARE.md)）。

| Target | 固件 | CVE | 漏洞类型 | 状态 | 0.3.4 验证依据 |
|---|---|---|---|---|---|
| `01_DIR-825`（209EU） | DIR-825 Rev. B1 2.09EU | CVE-2025-10666 | 状态污染长参数栈溢出 | `completed` | run `20261211-023731-32df8362`、`verify` 通过（`partial`，共现探测 2） |
| `04_GO-RT-AC750` | GO-RT-AC750 A1 1.01b03 | CVE-2024-27683 | HNAP `SOAPAction` 栈溢出 | `completed` | run `20261211-015209-98503bfb`、`verify` 通过（`full`） |
| `25_DAP-1620` | DAP-1620 A1 1.03b08 | CVE-2025-2621 | HTTP GET `uid` 栈溢出 | `completed` | run `20261211-001914-d78f18f8`、`verify` 通过（`full`） |
| `25_DAP-1620` | DAP-1620 A1 1.03b08 | CVE-2025-2620 | `mod_graph_auth.so` URI 栈溢出 | `completed` | run `20261211-142457-59175b21`、`verify` 通过（`full`，PIC 延迟槽修复后重验） |
| `15_DCS-5020L` | DCS-5020L A1 1.15b12 | CVE-2019-10999 | Basic Auth `WEPEncryption` 栈溢出 | `completed` | run `20261211-025135-b9f17ea8`、`verify` 通过（`partial`） |
| `21_DCS-960L` | DCS-960L A1 1.09b02 | CVE-2024-44589 | HNAP `<Action>` 栈溢出 | `completed` | run `20261211-015209-2fa2422f`、`verify` 通过（`partial`，共现探测 2） |
| `21_DCS-960L` | DCS-960L A1 1.09b02 | CVE-2024-48168 | `soap:Body` 元素名栈溢出 | `completed` | run `20261211-015209-33378917`、`verify` 通过（`full`，`xml_tag_name`） |
| `05_DIR-865L` | DIR-865L A1 1.00B24 | CVE-2018-6530 | SOAP `?service=` 命令注入 | `completed` | run `20261211-030420-9457f1ea`、`verify` 通过（`full`） |
| `22_DCS-935L` | DCS-935L A1 1.10B01 | CVE-2026-13545 | `setconf.cgi` `UID` 命令注入 | `completed` | run `20261210-230052-4a681d15`、`verify` 通过（`partial`，共现探测 2） |

## 进行中与能力受阻项

| Target | 固件 / CVE | 当前状态 | 阻塞或关键发现 |
|---|---|---|---|
| `12_DIR-1960` | DIR-1960 A1 1.11B03 / CVE-2022-31414 | `in_progress` | `shrs` 与未对齐版 `qemu-user` 已打通提取与 FastCGI 复现，详情见 [CHANGELOG](CHANGELOG.md) 与对应案例卡；暂未列入 11/11 标准复验基线 |
| `11_DIR-3060` | DIR-3060 / CVE-2021-28144 | `in_progress` | `shrs` 提取与 `mod_fastcgi` 挂载 `prog.cgi` 已打通；受 `libapson_nbapi.so` GOT 未对齐访问限制，需结合补丁版 `qemu-user` 完成后续 rehost 与 PoC 验证 |
| `06_DWR-512` | DWR-512 / CVE-2018-10823 | `blocked_by_capability` | 参数名仅存在 `.htm` 模板中而不在 ELF 字符串表，缺少前端模板种子提取 |
| `02_DIR-600` | DIR-600 / CVE-2026-2163 | `blocked_by_capability` | 触发经 SSDP UDP 1900 环境变量传入，缺少 UDP 协议驱动 |
| `22_DCS-935L` | DCS-935L / CVE-2026-12174 | `blocked_by_capability` | 缺少格式化字符串修复模板 |
| `15_DCS-5020L` | DCS-5020L / CVE-2018-18441 | `blocked_by_capability` | 信息泄露验收依赖响应内容语义差异，不适用崩溃/marker 路线 |

## 暂缓条目（架构或语义超出当前路线）

| Target 组 | CVE 示例 | 漏洞类别 | 暂缓原因 |
|---|---|---|---|
| `04_GO-RT-AC750` / `05_DIR-865L` / `09_DIR-655` / `28–30_DAP-*` | CVE-2024-27684、CVE-2018-6529 等 | 反射 XSS / CSRF | 需浏览器/DOM 语义验证 |
| `10_DIR-100` | CVE-2013-7054 / 7055 | XSS / 信息泄露 | eCos 单镜像非 Linux 用户态 |
| `17_DCS-2121` / `20_DCS-5230` / `30_DAP-3520` | CVE-2013-1602 等 | RTSP / SNMP 问题 | 非 HTTP 协议 |
| `19_DCS-6517` / `23_DCS-7517` / `26_DAP-1350` / `27–29_DAP-*` | CVE-2025-6931 等 | 弱熵凭据 / SQLi / 刷砖 | 非内存破坏/命令注入路线 |
| `07_DSR-150N` / `08_DSR-250N` / `16_DCS-5615` | CVE-2024-57376 等 | Lua 栈溢出 / 配置问题 | ARM32 架构暂未实现 |
| `14_DSR-500N` | CVE-2024-57376 | Lua 模块栈溢出 | MIPS64r2 N32 架构暂未实现 |

## 下一步优先突破方向

1. 完成 `11_DIR-3060`（`CVE-2021-28144`）与 `12_DIR-1960`（`CVE-2022-31414`）的 0.3.4 规范闭环入库；
2. 补齐 `22_DCS-935L`（`CVE-2026-12174`）格式化字符串模板；
3. 补齐模板静态参数解析（`.htm` → CGI）及受控 UDP 协议驱动。
