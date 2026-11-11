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

当前已验证 **4** 个固件/CVE 组合。

| CVE | 设备与固件 | 目标 | 架构 | 协议 | 漏洞类型 | 修复路线 | 真实 run | run 结果 | 独立验证 |
|---|---|---|---|---|---|---|---|---|---|
| CVE-2025-6291 | D-Link DIR-825 Rev. B 2.03 NA | `sbin/httpd` | MIPS32 big-endian / o32 | 80 端口 ASCII HTTP GET/HEAD | `do_file` 请求路径栈溢出 | FirmAE analysis/intake + `native-proot-mips32be` | `20261021-024629-b18f2722` | `validated_candidate` | `verified_with_cleanup_warnings` |
| CVE-2024-57595 | D-Link DIR-825 Rev. B 2.03 NA | `sbin/httpd` | MIPS32 big-endian / o32 | 80 端口受限 ASCII GET/POST 表单与多步认证 | `apc_client_pin.cgi` `wps_pin` 命令注入 | FirmAE analysis/intake + `native-proot-mips32be` | `20261023-015556-7ca0e8ea` | `validated_candidate` | `verified_with_cleanup_warnings` |
| CVE-2025-10666 | D-Link DIR-825 Rev. B1 2.09EUb09beta03 | `sbin/httpd` | MIPS32 big-endian / o32 | 80 端口受限 ASCII GET/POST 表单与多步认证 | `countdown_time` 长值状态污染与渲染栈溢出 | FirmAE/Greenhouse diagnostic-only intake + `native-proot-mips32be` | `20261030-013716-09ee0fad` | `validated_candidate` | `verified_with_cleanup_warnings` |
| CVE-2024-27683 | D-Link GO-RT-AC750 A1 1.01b03 | `htdocs/cgibin` | MIPS32 big-endian / o32 | 80 端口受限 HTTP/HNAP `SOAPAction` | 长 `SOAPAction` 多阶段传播栈溢出 | Prepared rootfs + `native-proot-mips32be` | `20261110-222246-ef8b1acd` | `validated_candidate` | `verified` |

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

## 边界与解释限制

- 公开 CVE 描述或第三方资料可能提到 HTTP POST；本项目实测和当前注册协议能力针对该 2.03NA 样本中的无鉴权 `.gif` GET 分支完成复现与修复验证。
- 本清单证明的是受控 PRoot/QEMU 环境中的漏洞复现与修复，不证明物理 DIR-825 硬件、官方固件升级流程或完整官方 CVE 利用面已经验证。
- 受限表单 POST 和多步 HTTP 协议仅在 CVE-2024-57595 的已声明认证流程、表单字段和 marker 场景中验证，不能推广为任意 HTTP 或 Web 漏洞支持。
- CVE-2025-10666 的多步表单证据仅覆盖声明流程中的 `dhcp_release.cgi` 状态写入和 `restore_default_wireless.cgi` 渲染链；其他 action CGI、模板和渲染路径未逐一验证。
- CVE-2024-27683 的 HNAP 证据仅覆盖当前声明的 `GetDeviceSettings` 正常请求、
  4048 字节 `SOAPAction` trigger 和一个独立 HTTP 控制请求；不能推广为任意
  HNAP action、HTTPS、非 80 端口或完整官方 CVE 利用面。
- ARM、AArch64、MIPS32LE、其他品牌、其他目标服务和 Greenhouse 权威路线仍未验证。

## 外部参考

- [CVE-2025-6291 CVE 记录](https://www.cve.org/CVERecord?id=CVE-2025-6291)
- [CVE-2024-57595 NVD 记录](https://nvd.nist.gov/vuln/detail/CVE-2024-57595)
- [CVE-2025-10666 NVD 记录](https://nvd.nist.gov/vuln/detail/CVE-2025-10666)
- [CVE-2024-27683 CVE 记录](https://www.cve.org/CVERecord?id=CVE-2024-27683)
- [VulDB 313293](https://vuldb.com/vuln/313293)
