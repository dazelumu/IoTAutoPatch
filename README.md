# Project Vuln Repair

Project Vuln Repair 是面向无源码 IoT 固件的漏洞修复控制器。控制器负责固件接入与物化、隔离重托管、PoC 复现、只读 ELF 调查、补丁交叉编译与植入、多维正确性验证和事务回滚；大模型只在受限只读会话中分析二进制证据并提交结构化修复提案，不直接执行系统命令、修改文件系统或判定修复是否成立。

当前发布版本为 **0.5.0**，已完成 **28 个**受控真实端到端修复与独立验证闭环（涵盖 MIPS32 BE/LE、ARM32 LE 与固件 PHP 文本目标，含最新完成闭环归档的 Category A `DIR-865L CVE-2018-6529`、`GO-RT-AC750 CVE-2024-27684` 与 `DIR-655 CVE-2019-13562`，另有 **9 条**确认 `absent` 阴性门禁保持零误修），完成 `aarch64le` 交叉编译与 `qemu-aarch64` 真实二进制闭环验证，并扩展 Category A 通用底座支持（`mips64n32be` 架构后端、ARM32 软浮点 OABI 兼容、`CramFS`/`1QS8` 容器解包与 `sasquatch -p 1` 自适应解压重试、RGDB/XMLDB `defaultvalue.gz` 出厂配置自动注入、`violation_headers_regex` 与语义 PoC 等价基线崩溃分诊）。已验证范围仅代表这批受控样本，不构成任意固件的通用支持承诺。

## 当前能力与边界

| 维度 | 当前状态 |
|---|---|
| 权威运行时 | `native-proot-mips32be`、`native-proot-mips32le`、`native-proot-mips64n32be`、`native-proot-arm32le`、`native-proot-aarch64le`（独立 Linux namespace + PRoot + QEMU user + UDP/TCP 隔离转发） |
| 架构后端 | `mips32be`、`mips32le`（o32，支持 PIC `split_t9_jalr`、`direct_jal`、56B 第 5–6 栈参转发）；`mips64n32be`（ELF32 MIPS64 N32 BE，RELA `.rela.text` 重定位与 96B `sd`/`ld` trampoline）；`arm32le`（EABI5/EABI4/软浮点 OABI，PLT/PIC、`direct_bl`、AAPCS 6 参 trampoline 及 `ET_DYN` 尾段植入）；`aarch64le`（AAPCS64，ELF64 装载与 17 字 `direct_bl` trampoline）；统一中间表示 `MicroIR`（`ir_dataflow.py`） |
| 协议驱动 | `http-generic`（通用 HTTP 请求原语与递归 `CarrierPath` 抽取/变异）、`rtsp-ascii-port554`、`udp-snmp-v2c-get-port161`，以及原有 6 类 HTTP/HNAP/SOAP/UDP SSDP 协议簇 |
| 已验证目标形态 | 常驻 daemon（`sbin/httpd`、`sbin/lighttpd`、`bin/alphapd`、`usr/sbin/snmpd` 启动验证）、加载 DSO（`lib/mod_graph_auth.so`）、per-request CGI（`cgibin`、`atp`、`hnap_service`、`setconf.cgi`、`my_cgi.cgi`、`upnpkits`、`www/cgi/ssi`）及非 ELF 文本配置/脚本（`text_file` / `text-policy`） |
| 固件接入路线 | 内置 `shrs` 与 `squashfs` 提取（含双 SquashFS D-Section、`usr/mv2ram` 物化、`sasquatch -p 1` 自适应压缩重试与 `container_fs.py` CramFS LE/`1QS8` tar.gz 提取），及 FirmAE → Greenhouse → Firmwell diagnostic-only 级联接入 |
| 设备接入 | 封闭 profile 注册表 + 数据驱动 `boot_plan_rules.py` 与 `boot-plan` 只读推断（含 RGDB `xmldb`/`prestart_args`/多播路由、`csman` shim、`rtspd`/`snmpd`）+ 按需环境合成 `env_synthesis.py`（`DT_NEEDED` 依赖库、`defaultvalue.gz` XMLDB 种子、失败恢复）+ 受控 `boot-trial`（`auto-device-profile-v1`） |
| 候选验证门禁 | 固定检查 → PoC 重放 → 模型生成测试（Public + Holdout）→ ELF64/32 与植入结构不变量 → 等价类/共现参数探测/递归 `CarrierPath` 变异（含 `semantic_response_violation`、`auth_boundary_violation`、`info_disclosure_violation`、`violation_regex`、`violation_headers_regex`、`safe_statuses` 防崩溃门禁、`ssdp_st`）→ 无重启连续稳定性检查 → 基线回滚复现与重部署 |
| 补丁结构原语 | `PatchPrimitive`（`branch_guard` / `argument_clamp` / `value_redact` / `zero_return` / `call_replace`）声明式校验与审计元数据 |
| 模型接口 | OpenAI 兼容 Chat Completions；真实闭环验证使用 GLM-5.3 / GLM-5.4 |

未注册的 runtime、架构、协议、品牌或 profile 会被 `repair doctor` 显式拒绝，不会静默降级。

## 系统要求

- **Ubuntu 24.04** 或兼容 Linux 环境（WSL 2 或独立实验虚拟机）
- Python 3.11+、`python3-venv`、`pip`
- 固件运行时与交叉编译依赖：`proot`、`qemu-user`、`clang`、`llvm`、`cmake`、`build-essential`、`strace`、`unzip`、`util-linux`、`iproute2`

Windows 仅可用于运行不依赖 POSIX 进程隔离与 Unix socket 的纯单元测试；真实固件运行、交叉编译与架构/重托管测试必须在 Linux 中执行。

## Ubuntu 快速开始

### 1. 安装

固定安装目录为 `~/tools/project-vuln-repair/`，升级时沿用该目录，不要在目录名中加入版本号。

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip build-essential cmake clang llvm strace unzip qemu-user proot util-linux iproute2

mkdir -p ~/tools
cd /path/to/release-download
sha256sum -c project-vuln-repair-0.5.0.zip.sha256
unzip project-vuln-repair-0.5.0.zip -d ~/tools

cd ~/tools/project-vuln-repair
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
python -m pip check
python -c "import repair_tool; print(repair_tool.__version__)"
```

版本检查应输出 `0.5.0`。

### 检查就绪状态

```bash
repair doctor --config /path/to/case.yaml
```

仅当 `repair doctor` 返回 `ready` 后，才可执行 `repair run`。

### 2. 配置模型凭据

工具不内置模型端点或 API key。在安装目录创建被 Git 忽略的 `config.yaml`，并通过环境变量提供密钥：

```yaml
model:
  provider: openai_compatible
  base_url: https://model-provider.example/v1
  name: your-model
  api_key_env: REPAIR_API_KEY
```

```bash
read -r -s REPAIR_API_KEY
export REPAIR_API_KEY
```

控制器通过 `repair_tool.credentials.model_secret()` 解析凭据：优先读取非空 `model.api_key`，否则读取 `model.api_key_env` 指定的环境变量名。

### 3. 运行流程

**已有 rootfs 的案例：**

```bash
repair doctor --config /path/to/case.yaml
repair run --config /path/to/case.yaml
repair inspect --run /path/to/repair-results/<run-id>
repair verify --run /path/to/repair-results/<run-id>
```

**从原始固件自动接入：**

```bash
repair rehost \
  --config /path/to/intake.yaml \
  --firmware /path/to/firmware.bin \
  --brand <firmware-brand> \
  --output-root /path/to/new-case

repair doctor --config /path/to/new-case/case.generated.yaml
repair run --config /path/to/new-case/case.generated.yaml
```

**交互式路线 A 向导：**

```bash
python scripts/firmae_route_a_wizard.py \
  --config /path/to/route-a-intake.yaml \
  --firmware /path/to/firmware.bin \
  --brand dlink \
  --output-root /path/to/new-case
```

运行约定：
- 必须先经 `repair doctor` 确认为 `ready`，再启动 `repair run`；
- `repair run` 始终创建新的独立 run 目录，不从旧 run 中断轮次恢复；
- `validated_candidate` 仅表示在受控重托管环境中通过全部验证门禁与回滚复验，不代表物理硬件验收。

## 常用命令

| 命令 / 工具 | 用途 |
|---|---|
| `repair doctor` | 校验模型配置、Linux namespace、runtime、目标 ELF、架构、协议与 profile 就绪状态 |
| `repair triage` | 执行或导入诊断提取（`--backend auto` 按 SHRS → FirmAE → Greenhouse → Firmwell 级联） |
| `repair intake` | 安全物化私有 rootfs 并生成 `case.generated.yaml` |
| `repair rehost` | 串联 `triage` → `intake` → 自动 profile `boot-trial` → `doctor` |
| `repair boot-plan` | 只读扫描 rootfs，输出候选目标、init 线索与 ELF 架构（`candidate-only`，不授权运行） |
| `repair boot-trial` | 对自动 profile 执行受控启动与 HTTP readiness 验证 |
| `repair probe-source` | 不调用模型，复用指定 run 证据执行源边界容量与归属诊断 |
| `repair run` | 启动一次新的漏洞修复任务 |
| `repair inspect` | 只读汇总指定 run 的状态、验证结论与关键工件身份 |
| `repair verify` | 脱离模型离线校验产物、回滚基线复现漏洞并重部署复验 |
| `scripts/audit_package.py` | 全包规模审计、docstring 覆盖校验（`--check-docs`）与架构门禁校验（`--check-arch`） |
| `scripts/package.py` | 构建并校验版本化发布包与 `.zip.sha256`（支持 `--check`） |

## 仓库结构

```text
repair_tool/                 控制器核心包（CLI、基础设施、架构后端、固件闭环）
  arch/                      架构注册与后端（platforms、ir_dataflow、mips32*、arm32*、aarch64*、compiler）
  firmware/                  FirmwareWorkflow 门面、9 个无环阶段 Mixin、协议、CarrierPath、Oracle、植入、文本修复与验证
    profiles/                设备 profile 注册表、通用 daemon 运行时、BootPlan 规则库、环境合成与 auto profile
    runtimes/                native-proot-{mips32be,mips32le,arm32le,aarch64le} ELF32/ELF64 装载器与日志适配
    session/                 进程/listener 身份锁定、目录清理与私有 HTTP/UDP 隔离隧道
    triage_adapters/         SHRS、SquashFS、FirmAE、Greenhouse、Firmwell 受控适配器
scripts/                     打包、静态审计、QEMU 未对齐构建配方、路线 A 向导与受控 wrapper
tests/                       单元、架构门禁、打包契约、文档一致性与 Linux 集成测试
docs/                        文档索引、操作手册、技术架构、模块与开发规范、已验证固件清单及变更记录
cases/                       可公开分享的案例卡、声明式 PoC、示例配置、补丁源码与脱敏摘要
```

## 已验证闭环摘要

现已累计归档 **28 个 `validated`** 真实闭环案例（覆盖 11 个 0.3.4 强化基线、11 个 0.3.5 扩展闭环、2 个 0.4.0 ARM32LE `ET_DYN` DSO 闭环及 4 个 0.5.0 Category A 闭环），以下为代表性闭环概览，完整 28 案例清单、SHA256 与 run ID 见 [已验证固件与演进规划](docs/SUPPORTED_FIRMWARE.md) 与 [案例索引](cases/README.md)：

| 设备与版本 | CVE | 目标二进制 / 配置 | 漏洞类型与修复摘要 |
|---|---|---|---|
| D-Link DIR-825 Rev. B 2.03 NA | CVE-2025-6291 | `sbin/httpd` | 长 URI 路径栈溢出（`path_segment:PATH`） |
| D-Link DIR-825 Rev. B 2.03 NA | CVE-2024-57595 | `sbin/httpd` | 多步认证表单 `wps_pin` 命令注入 |
| D-Link GO-RT-AC750 A1 1.01b03 | CVE-2024-27683 | `htdocs/cgibin` | HNAP `SOAPAction` 边界归一化修复 |
| D-Link DAP-1620 A1 1.03b08 | CVE-2025-2620 | `lib/mod_graph_auth.so` | `mips32le` `ET_DYN` DSO `PATH` 栈溢出 |
| D-Link DIR-1960 A1 1.11B03 | CVE-2022-31414 | `bin/prog.cgi` | `shrs` + 未对齐 `qemu-user` + FastCGI 栈溢出 |
| D-Link DIR-600 | CVE-2026-2163 | `sbin/upnpkits` | UDP 1900 SSDP `ST` 命令注入（56B 栈参转发） |
| D-Link DCS-5615 A1 1.00 | CVE-2026-11497 | `boa.conf` | `text_file`/`text-policy` root 运行策略合规修复 |
| D-Link DSR-150N A1 3.17B901C | CVE-2024-57376 | `captivePortalLib.so` | `arm32le` `ET_DYN` JSON 嵌入 `clientMac` 双位点协同修复 |
| D-Link DSR-250N A1 3.17B901C | CVE-2024-57376 | `captivePortalLib.so` | `arm32le` `ET_DYN` JSON 嵌入 `clientMac` 双位点协同修复 |
| D-Link DCS-5020L A1 1.15b12 | CVE-2018-18441 | `bin/alphapd` | `http-generic` + `info_disclosure_violation` (`violation_regex`) 信息泄露拦截 |

## 文档导航

| 文档 | 内容 |
|---|---|
| [文档索引](docs/README.md) | 文档阅读路径与编写维护规范 |
| [操作手册](docs/OPERATIONS.md) | 依赖安装、配置示例、接入工作流、结果判读、原路径升级、安全边界与排障 |
| [技术架构](docs/ARCHITECTURE.md) | 控制流、身份与安全边界、分层注册表、自动接入、修复规划与多维验证设计 |
| [模块与开发规范](docs/MODULES.md) | 全包分层地图、公共接口、静态架构门禁、开发测试约定与 CLI 退出码表 |
| [已验证固件与演进规划](docs/SUPPORTED_FIRMWARE.md) | 28 个已验证闭环全表、阴性门禁、60 固件数据集进度、限制与后续规划 |
| [案例索引](cases/README.md) | 团队案例卡、PoC 与脱敏结果归档约定（28 例） |
| [变更记录](docs/CHANGELOG.md) | `0.5.0` 至历史版本的变更与验收摘要 |
| [验证记录](VALIDATION.md) | 独立验证账本 |
