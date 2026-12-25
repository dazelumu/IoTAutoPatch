# 验证状态账本（0.6.0）

## 1. `0.6.0` 当前验证状态

更新日期：2026-12-25（Asia/Shanghai）

### 1.1 已执行并通过的验证

| 验证项 | 环境与命令 | 结果 |
|---|---|---|
| 静态规模、文档与架构门禁 | Windows `python -B scripts/audit_package.py --write --check-docs --check-arch` | **0 违规**（`120` 模块 / `57,592` 行，零循环依赖、零跨模块私有导入、零未文档化公开定义） |
| 发布包一致性校验 | Windows `scripts/package.py --check` & WSL `sha256sum -c` | `project-vuln-repair-0.6.0.zip` CRC 与校验和 OK（不含 `archive/`、`source/`、`__pycache__/`、已删脚本） |
| WSL 基线全量回归 | `$HOME/tools/project-vuln-repair/.venv/bin/python -m pytest -q`（重构定型后） | **`1,166 passed, 0 failed, 2 skipped`** |
| WSL 遗留修复定向回归 | 10 个核心测试文件 `pytest -q` | **`177 passed in 44.31s`**（0 failed） |
| WSL 零配额模拟 Agent + 真实 ARM32LE E2E（`07_dsr-150n / CVE-2024-57376`） | 本地 `127.0.0.1` OpenAI 兼容服务端驱动真实 `repair doctor` / `run` / `inspect` / `verify`（Run `20261223-141202-185c2d27`） | **`doctor rc=0 (ready)` → `run rc=0 (validated_candidate, 856.06s, sealed=True)` → `inspect rc=0` → `verify rc=0`**；反编译直达入口 `0x1854`（`angr-decompiler`），`-fPIC` GOTOFF 跨函数命中 `clientMac`（`xrefs funcs=3 edges=80`，`9 tainted sinks in 4 functions`），4 处协同植入（`0x1900`/`0x1960`/`0x19b8`/`0x1b28`），三维结论 **`UNSAT` (`angr+z3`) / `SURVIVED` (`esil-awrp-fuzzer`) / `EQUIVALENT` (`4-partition-full`)** |

### 1.2 尚未测试项

- **真实远程大模型 API（GLM / DeepSeek 等）在 `0.6.0` 下的端到端运行**：尚未测试；
- **MIPS32（如 DIR-825 B / C1）在 `0.6.0` 下的端到端运行**：尚未测试；
- **31 例历史归档案例在 `0.6.0` 架构下的重测**：尚未测试；
- **`cases/README.md` 中的 8 例 `poc-drafted` 案例**：尚未在重托管环境或真机执行测试；
- **多固件批量消融测试**：尚未测试。

---

## 2. 历史闭环汇总索引（`0.3.4–0.5.1`，共 31 例 `validated`）

详细设备、SHA256、run ID 与阴性门禁见 [已验证固件清单与当前测试状态](docs/SUPPORTED_FIRMWARE.md) 与 [案例索引](cases/README.md)。

| 版本阶段 | 新增/复验闭环数 | 代表性范围 |
|---|---|---|
| `0.3.4`（2026-12-11） | 核心 **11** 例强化复验（WSL 全量 `1532 passed, 3 skipped`） | `DIR-825`、`GO-RT-AC750`、`DAP-1620`（含 `ET_DYN` DSO）、`DCS-5020L`、`DCS-960L`、`DIR-865L`、`DCS-935L` |
| `0.3.5`（2026-12-14） | 新增 **11** 例（累计 22 例 + 8 条 `absent` 阴性门禁） | `rhea`、`DIR-1960`/`DIR-3060`（`shrs` + FastCGI）、`DCS-5615`（`text_file`）、`DIR-600`（UDP SSDP）、`DWR-512`、`DAP-1350/3662/2360/3520`、`DIR-645` |
| `0.4.0`（2026-12-16） | 新增 **2** 例 ARM32LE（累计 24 例 + 1 条 `absent` 阴性门禁） | `DSR-150N`、`DSR-250N`（`captivePortalLib.so` `ET_DYN` 双位点协同） |
| `0.5.0`（2026-12-16） | 新增 **4** 例（累计 28 例）+ `aarch64le` 编译闭环 | `DCS-5020L / CVE-2018-18441`、`DIR-865L / CVE-2018-6529`、`GO-RT-AC750 / CVE-2024-27684`、`DIR-655 / CVE-2019-13562` |
| `0.5.1`（2026-12-20） | 新增 **3** 例（累计 31 例） | `DAP-2230 / CVE-2024-28436`、`DIR-825 C1 / CVE-2026-7068`（NetBIOS UDP 137）、`DIR-895L A1 / CVE-2026-86295`（DHCP UDP 67） |
