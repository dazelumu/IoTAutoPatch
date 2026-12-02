# 60 固件数据集测试清单

数据来源：`ZephyrVictor/IoT_patch_dataset`（固定提交 `db7058de`），60 个 D-Link 固件 target。本清单只收录数据集中二进制级判定为 `confirmed` 的 CVE，并跟踪我们软件的实际测试状态。数据集判定来源见 `dataAnalysis/2-firmware-data/iot-patch-targets/state/targets.sqlite3`。

状态语义：

- `completed`：我们已在对应固件上真实修复该 CVE，达到 `validated_candidate` 且独立 verify 通过。
- `candidate`：数据集 confirmed，且从当前架构与漏洞类型看适合作为下一批目标，尚未跑真实修复。
- `pending_onboarding`：数据集 confirmed，但当前版本尚无对应设备 profile / 受控 supervisor，需先完成接入和 doctor。
- `blocked_by_capability`：数据集 confirmed，但当前架构后端、运行时或漏洞验收类型不支持，暂缓。
- `blocked_by_extraction`：数据集 confirmed，但三个 rehost 后端都无法从官方固件解出 rootfs，需先补齐提取能力。

## 已完成

| Target | 固件 | CVE | 类型 | 状态 | 证据 |
|---|---|---|---|---|---|
| `01_DIR-825`（209EU） | DIR-825 Rev. B1 2.09EU | CVE-2025-10666 | HTTP 长参数栈溢出 | `completed` | run `20261030-013716-09ee0fad`，`validated_candidate`，独立 verify 通过 |
| `04_GO-RT-AC750` | GO-RT-AC750 Rev. A 1.01b03 | CVE-2024-27683 | HNAP `SOAPAction` 栈溢出 | `completed` | run `20261110-222246-ef8b1acd` 与 `20261111-130702-957ac9e8`，两次 `validated_candidate`，独立 verify 通过 |
| `25_DAP-1620` | DAP-1620 Rev. A 1.03b08 | CVE-2025-2621 | HTTP GET `uid` 栈溢出 | `completed` | run `20261113-021732-6494d4c1`，`validated_candidate`，独立 verify 通过 |
| `25_DAP-1620` | DAP-1620 Rev. A 1.03b08 | CVE-2025-2620 | lighttpd DSO 重复 URI 栈溢出 | `completed` | run `20261113-192239-03921eec`，`validated_candidate`，独立 verify 通过 |
| `15_DCS-5020L` | DCS-5020L Rev. A 1.15b12 | CVE-2019-10999 | 认证 GET `WEPEncryption` 查询参数栈溢出 | `completed` | run `20261118-212916-c82bbbec`，`validated_candidate`，独立 verify 通过 |
| `21_DCS-960L` | DCS-960L Rev. A 109b02 | CVE-2024-44589 | HNAP `Login` 请求字段 `strcpy` 栈溢出 | `completed` | run `20261125-151724-a6329abc`，`validated_candidate`，独立 verify 通过 |
| `21_DCS-960L` | DCS-960L Rev. A 109b02 | CVE-2024-48168 | HNAP `soap:Body` 子元素元素名 `strcpy` 栈溢出 | `completed` | run `20261125-174230-05fbc870`，`validated_candidate`，独立 verify 通过 |
| `05_DIR-865L` | DIR-865L Rev. A 100b24 | CVE-2018-6530 | OS 命令注入（`/soap.cgi?service=`） | `completed` | run `20261128-143723-28f8bbce`，`validated_candidate`，独立 verify 通过 |
| `22_DCS-935L` | DCS-935L Rev. A 110b01 | CVE-2026-13545 | OS 命令注入（`POST /localrecording/setconf.cgi` 的 `UID`） | `completed` | run `20261128-184612-f2a6ebc3`，`validated_candidate`，独立 verify 通过 |

## 候选

当前没有候选：数据集里剩余的 confirmed CVE 每条都需要先补一项能力，见文末“下一步”。

命令注入修复路线已实现（marker 验收、`system/popen/exec*` sink 门禁、保留原调用的 wrapper），并已在 DIR-825 B 2.03 的 CVE-2024-57595、DIR-865L 的 CVE-2018-6530 和 DCS-935L 的 CVE-2026-13545 上真实修通。6530 和 13545 还暴露并修复了静态分析器的两个盲区：`call_arguments` 现在会把调用后失效的 caller-saved 寄存器标为 `clobbered_by_call`，并把调用者重载的 producer 输出缓冲区（常量地址或同一 `$sp+offset`）标为 `call_output_buffer`。以下各条的缺口在设备接入或定位证据层：

| Target | CVE | 类型 | 状态 | 说明 |
|---|---|---|---|---|
| `11_DIR-3060` | CVE-2021-28144 | 命令注入（登录后 HNAP `LocalIPAddress`） | `in_progress` | 提取（`shrs`）、intake、boot-plan、lighttpd + mod_fastcgi 拉起 `prog.cgi` 已打通；阻断在 `prog.cgi` 依赖 `libapson_nbapi.so` 的 GOT 溢出（厂商二进制缺陷，qemu-user 不模拟未对齐 `sw`），见 VALIDATION |
| `06_DWR-512` | CVE-2018-10823 | OS 命令注入（`/chkisg.htm?Sip=`，模板 VM → popen） | `blocked_by_capability` | 参数名只在 `.htm` 模板文件中，ELF 内没有可搜索的字符串，定位种子链断开 |
| `02_DIR-600` | CVE-2026-2163 | 命令注入（SSDP UDP 1900 `ST` → 环境变量 `HTTP_ST`） | `blocked_by_capability` | 无 UDP 协议驱动；参数经环境变量传入外部 CGI `upnpdev` |
| `12_DIR-1960` | DIR-1960 Rev. A 111b03 | CVE-2022-31414 | HNAP `SetWanSettings` 无界 `strcat` 栈溢出 | `repair_blocked_by_model_quota` | 2026-12-02 真实 run `20261202-115134-6e9cba10`：200 字节 `ConfigDNS/Primary` 触发 `prog.cgi` `SIGSEGV`，故障上下文回放和固定基线检查通过，流程进入 `localize`；首轮 GLM-5.3 请求因额度返回 `HTTP 429 / code 1310`，额度于 2026-12-04 22:37:34 重置。尚无定位结论或候选补丁 |
| `22_DCS-935L` | CVE-2026-12174 | 格式字符串 | `blocked_by_capability` | 格式字符串修复模板未实现 |
| `15_DCS-5020L` | CVE-2018-18441 | 未授权信息泄露 | `blocked_by_capability` | 验收语义是响应内容差异，不属于崩溃路线 |

DIR-825 Rev. B 2.03 的 CVE-2025-6291 与 CVE-2024-57595 不来自该 60 固件数据集，另行记录在 `docs/SUPPORTED_FIRMWARE.md`。后者是命令注入路线的首个真实闭环案例，可作为上述命令注入目标的参照。

## 暂缓候选

| Target | CVE | 类型 | 原因 |
|---|---|---|---|
| `04_GO-RT-AC750` | CVE-2024-27684 | 反射 XSS | 验收语义是响应内容差异，不属于当前崩溃/marker 修复闭环，暂缓 |
| `05_DIR-865L` | CVE-2018-6529 | 反射 XSS | 同上 |
| `09_DIR-655` | CVE-2019-13562 | 反射 XSS | 同上 |
| `09_DIR-655` | CVE-2019-13563 | CSRF | 验收语义不匹配当前路线 |
| `10_DIR-100` | CVE-2013-7054 / CVE-2013-7055 | XSS / 信息泄露 | eCos 单镜像与验收语义都不匹配当前 MIPS32BE 用户态 CGI 路线 |
| `17_DCS-2121`、`20_DCS-5230` | CVE-2013-1602 / CVE-2013-1603 | RTSP 认证绕过 / 硬编码凭据 | 非 HTTP 协议与验收语义不匹配；部分为 ARM |
| `19_DCS-6517`、`23_DCS-7517` | CVE-2025-6931 / CVE-2025-6932 | 弱熵/硬编码凭据 | 修复与验收对象是凭据生成逻辑，不是当前崩溃路线 |
| `26_DAP-1350` | CVE-2014-3872 | SQL 注入 | 验收语义不匹配当前路线 |
| `27_DAP-3320`、`28_DAP-3662`、`29_DAP-2360` | CVE-2022-38873 | 固件上传头篡改刷砖 | 验收涉及 flash 破坏，不适合当前运行时 |
| `28_DAP-3662`、`29_DAP-2360`、`30_DAP-3520` | CVE-2024-28436 | XSS | 验收语义不匹配 |
| `30_DAP-3520` | CVE-2016-1559 | SNMP 信息泄露 | 非 HTTP 协议与验收语义不匹配 |
| `16_DCS-5615` | CVE-2026-11497 | 配置/权限问题 | ARM 固件，验收语义不匹配 |
| `07_DSR-150N`、`08_DSR-250N` | CVE-2024-57376 | Lua 模块 `strcpy` 栈溢出 | ARM32 固件，当前没有 ARM 架构后端；补齐 ARM32 后可回到候选 |
| `14_DSR-500N` | CVE-2024-57376 | Lua 模块 `strcpy` 栈溢出 | MIPS64r2 N32 大端，当前没有 64 位架构后端 |

## 推荐

数据集 confirmed 共 40 条 CVE、26 个固件。已完成 11 条 CVE、9 个固件，全部达到 `validated_candidate` 且独立 verify 通过。DIR-1960 / CVE-2022-31414 已通过 rehost 与 PoC 验证，等待 `repair run`。剩余 28 条：没有现成候选；5 条等待能力扩展（模板参数定位、UDP 驱动、格式字符串、信息泄露、FastCGI 运行时兼容），其余因验收语义或架构不匹配暂缓。下一步见下文。

## 下一步

剩余 31 条没有一条能在当前版本上直接开跑，每条都要先补一项能力。按投入产出排序：

| 优先 | 目标 | 需要先补的能力 | 补齐后的价值 |
|---|---|---|---|
| 1 | `12_DIR-1960` / CVE-2022-31414 | rehost 与 PoC 验证已完成；授权后 `repair run` | MIPS32LE `strcat` 栈溢出路线在 lighttpd + FastCGI 固件上闭环 |
| 2 | `11_DIR-3060` / CVE-2021-28144 | 进行中：补丁版 qemu-user 已接入 supervisor，1960 已用它通过 PoC 验证；3060 需按同一路径重新 rehost 并验证 PoC | 打开一类常见的 D-Link lighttpd 固件；命令注入路线现成 |
| 3 | `22_DCS-935L` / CVE-2026-12174 | 格式字符串修复模板（同固件已能 rehost，目标 `greece/rhea` 已被接入识别） | 新增一种漏洞类型；同固件第二个 CVE |
| 4 | `06_DWR-512` / CVE-2018-10823 | 模板文件中的参数名定位（参数名只在 `.htm` 里，ELF 内无字符串） | 打开模板 VM 类 CGI |
| 5 | `02_DIR-600` / CVE-2026-2163 | UDP 协议驱动 | SSDP 路径 |
| 6 | `15_DCS-5020L` / CVE-2018-18441 | 响应内容差异验收 | 信息泄露类 |

## 边界

- `candidate` / `pending_onboarding` 只是“值得尝试”，不构成兼容性承诺；必须先通过受控 rehost / intake 与 `repair doctor`。
- 数据集状态使用参考仓库的静态证据；我们的修复结论只以本地 SHA、真实 runtime fault、fresh site 注册、candidate 验收和独立 verify 为准。
