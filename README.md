# Project Vuln Repair

Project Vuln Repair 是面向无源码 IoT 固件的漏洞修复控制器。控制器负责固件接入与物化、隔离重托管、PoC 复现、只读 ELF 调查、补丁交叉编译与植入、多维正确性验证和事务回滚；大模型只在受限只读会话中分析二进制证据并提交结构化修复提案，不直接执行系统命令、修改文件系统或判定修复是否成立。

当前发布版本为 **0.3.5**，已完成 **22 个**受控真实端到端修复与独立验证闭环（包含 D-Link 60 固件数据集中的 **20 条**已确认漏洞及 `DIR-825B` 基线 **2 条**；另有 **8 条** `absent` 阴性门禁保持零误修），涵盖栈溢出（含调用者栈槽跨函数回溯、第 5–8 栈传参转发与状态污染）、格式串、OS 命令注入（HTTP/HNAP/SOAP/UDP SSDP 及 `popen` 非空句柄保护）、HTTP 语义违规（反射 XSS/SQL 注入）与非 ELF 配置文件策略修复（`text_file`/`text-policy`）。已验证范围仅代表这批受控样本，不构成任意固件的通用支持承诺。

## 当前能力与边界

| 维度 | 当前状态 |
|---|---|
| 权威运行时 | `native-proot-mips32be`、`native-proot-mips32le`（独立 Linux namespace + PRoot + QEMU user + UDP/TCP 隔离转发） |
| 架构后端 | `mips32be`、`mips32le`（ELF32 MIPS32 / o32；clang `-O0 -ffreestanding` 交叉编译，支持规范间接调用、PIC `split_t9_jalr`、`direct_jal`、56 字节第 5–6 栈传参转发 Trampoline、追加 `PT_LOAD` 及 `ET_DYN` 尾段植入） |
| 协议驱动 | `http-ascii-get-head-port80`、`http-ascii-auth-form-multi-step-port80`、`http-ascii-hnap-soapaction-port80`、`http-ascii-hnap-session-port80`、`http-ascii-soap-multi-port`、`udp-ascii-ssdp-msearch-port1900` |
| 已验证目标形态 | 常驻 httpd（`sbin/httpd`、`sbin/lighttpd`、`bin/alphapd`）、加载 DSO（`lib/mod_graph_auth.so`）、per-request CGI（`cgibin`、`atp`、`hnap_service`、`setconf.cgi`、`my_cgi.cgi`、`upnpkits`）及非 ELF 文本配置/脚本（`text_file` / `text-policy`） |
| 固件接入路线 | 内置 `shrs` 与 `squashfs` 提取（含双 SquashFS D-Section 与 `usr/mv2ram` 物化），及 FirmAE → Greenhouse → Firmwell diagnostic-only 级联接入 |
| 设备接入 | 封闭 profile 注册表 + `boot-plan` 只读推断（含 RGDB `xmldb`/`prestart_args`/多播路由、`csman` shim）+ 受控 `boot-trial` 自动 profile（`auto-device-profile-v1`） |
| 候选验证门禁 | 固定检查 → PoC 重放 → 模型生成测试（Public + Holdout）→ ELF/植入结构不变量 → 等价类/共现参数探测/有界变异（含 `semantic_response_violation`、`ssdp_st`）→ 无重启连续稳定性检查 → 基线回滚复现与重部署 |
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
sha256sum -c project-vuln-repair-0.3.5.zip.sha256
unzip project-vuln-repair-0.3.5.zip -d ~/tools

cd ~/tools/project-vuln-repair
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
python -m pip check
python -c "import repair_tool; print(repair_tool.__version__)"
```

版本检查应输出 `0.3.5`。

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
  arch/                      架构注册表、交叉编译入口、MIPS32 指令编码与数据流分析
  firmware/                  FirmwareWorkflow 门面、9 个无环阶段 Mixin、协议、植入与验证
    profiles/                设备 profile 注册表、通用 daemon 运行时、BootPlan 与 auto profile
    runtimes/                native-proot-mips32be / native-proot-mips32le 装载器与日志适配
    session/                 进程/listener 身份锁定、目录清理与私有 HTTP Unix socket 隧道
    triage_adapters/         SHRS、FirmAE、Greenhouse、Firmwell 受控适配器
scripts/                     打包、静态审计、QEMU 未对齐构建配方、路线 A 向导与受控 wrapper
tests/                       单元、架构门禁、打包契约、文档一致性与 Linux 集成测试
docs/                        架构、设计、模块接口、操作手册、已验证清单、审计与发布记录
cases/                       可公开分享的案例卡、声明式 PoC、示例配置、补丁源码与脱敏摘要
```

## 已验证闭环摘要

以下 11 个固件/CVE 闭环已在 0.3.4 版本下全部通过 `validated_candidate` 与强化版独立 `repair verify`（含结构不变量与连续 3 轮稳定性校验）：

| 设备与版本 | CVE | 目标二进制 | 漏洞类型与载体 |
|---|---|---|---|
| D-Link DIR-825 Rev. B 2.03 NA | CVE-2025-6291 | `sbin/httpd` | 长 URI 路径栈溢出（`path_segment:PATH`） |
| D-Link DIR-825 Rev. B 2.03 NA | CVE-2024-57595 | `sbin/httpd` | 多步认证表单 `wps_pin` 命令注入 |
| D-Link DIR-825 Rev. B1 2.09EU | CVE-2025-10666 | `sbin/httpd` | 状态污染 `countdown_time` 栈溢出 |
| D-Link GO-RT-AC750 A1 1.01b03 | CVE-2024-27683 | `htdocs/cgibin` | HNAP `SOAPAction` 栈溢出 |
| D-Link DAP-1620 A1 1.03b08 | CVE-2025-2621 | `sbin/lighttpd` | `?uid=` 查询参数栈溢出 |
| D-Link DAP-1620 A1 1.03b08 | CVE-2025-2620 | `lib/mod_graph_auth.so` | 重复 URI DSO 栈溢出（`path_segment:PATH`） |
| D-Link DCS-5020L A1 1.15b12 | CVE-2019-10999 | `bin/alphapd` | Basic Auth `WEPEncryption` 栈溢出 |
| D-Link DCS-960L A1 1.09b02 | CVE-2024-44589 | `web/cgi-bin/hnap/hnap_service` | 未认证 HNAP `<Action>` 栈溢出 |
| D-Link DCS-960L A1 1.09b02 | CVE-2024-48168 | `web/cgi-bin/hnap/hnap_service` | `soap:Body` 子元素名栈溢出（`xml_tag_name`） |
| D-Link DIR-865L A1 1.00B24 | CVE-2018-6530 | `htdocs/cgibin` | 49152 端口 SOAP `?service=` 命令注入 |
| D-Link DCS-935L A1 1.10B01 | CVE-2026-13545 | `web/cgi-bin/localrecording/setconf.cgi` | `UID` 表单参数 `popen` 命令注入 |

详细 SHA256、run ID、等价类覆盖情况与边界说明见 [已验证固件清单](docs/SUPPORTED_FIRMWARE.md) 与 [验证账本](VALIDATION.md)。

## 文档导航

| 文档 | 内容 |
|---|---|
| [文档索引](docs/README.md) | 文档阅读路径与各文档职责分工 |
| [操作手册](docs/OPERATIONS.md) | 依赖安装、配置示例、接入工作流、结果判读、原路径升级与排障 |
| [技术设计](docs/DESIGN.md) | 重托管、受控调查、编译植入与多维补丁正确性验证的工程设计 |
| [架构说明](docs/ARCHITECTURE.md) | 控制流、分层边界、能力注册表与安全拓展条件 |
| [模块说明与接口](docs/MODULES.md) | 全包分层地图、公共接口、静态架构门禁与 CLI 退出码表 |
| [自动设备接入](docs/AUTO_PROFILE_ONBOARDING.md) | BootPlan、Boot Trial 与 `auto-device-profile-v1` 契约 |
| [修复规划设计](docs/REPAIR_PLANNING.md) | Source–Copy–Sink–Capacity 证据图、Repair IR 与性质探针 |
| [已验证固件清单](docs/SUPPORTED_FIRMWARE.md) | 11 个真实闭环矩阵、0.3.4 强化验证明细与能力边界 |
| [数据集测试跟踪](docs/DATASET_TEST_PLAN.md) | 60 固件参考数据集筛选状态与能力缺口 |
| [路线图](docs/ROADMAP.md) | 通用化演进阶段与准出标准 |
| [案例规范](cases/README.md) | 团队案例卡、PoC 与脱敏结果目录约定 |
| [重构质量与债务审计](docs/audit/iteration-debt.md) | 0.3.4 架构解耦验收数据、已清理缺陷与剩余结构权衡 |
| [贡献指南](docs/CONTRIBUTING.md) | 开发环境、定向测试策略、静态门禁与提交检查清单 |
| [安全策略](docs/SECURITY.md) | 不可信输入隔离、外发授权边界与关键不变量 |
| [变更记录](docs/CHANGELOG.md) | 各发布版本变更摘要及 [0.3.4 发布说明](docs/releases/0.3.4.md) |
