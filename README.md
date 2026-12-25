# Project Vuln Repair

Project Vuln Repair 是面向无源码 IoT 固件的漏洞修复系统，当前版本为 **`0.6.0`**。系统采用**统一双平面自主 Agent + 确定性工具集**架构：控制器负责固件接入与物化、隔离重托管、PoC 复现、16 个正交原子工具、静态容量权威锁定、受管规则硬门禁、补丁交叉编译与植入、三维可靠性验证以及事务回滚复验；AI Agent（`AutonomousRepairAgent`）在多轮原生 `tool_calls` 对话中自主开展因果归因、影响面排查、补丁生成与反例驱动迭代，不直接操作文件系统、发送原始网络字节或裁定验证通过。

- **`0.6.0` 已执行验证**：静态门禁（`120` 模块 / `57,592` 行，0 违规）、WSL `pytest`（基线 `1,166 passed, 0 failed, 2 skipped`；遗留问题收口后 10 文件定向回归 `177 passed`），以及 WSL 零配额本地模拟 Agent 驱动真实 ARM32LE 固件 `07_dsr-150n` 端到端闭环（`doctor`/`run`/`inspect`/`verify` 全部 `rc=0`，三维报告 `UNSAT` / `SURVIVED` / `EQUIVALENT 4-partition-full`）。
- **`0.6.0` 尚未测试项**：**真实远程大模型 API（如 GLM / DeepSeek 等）端到端对话运行、MIPS32 DIR-825 实测、31 例历史归档案例在 `0.6.0` 下的重测以及多固件批量消融测试均尚未执行。**（`cases/` 中归档的 31 个 `validated` 案例完成于 `0.3.4–0.5.1`。）

## 当前能力与边界

| 维度 | 当前状态 |
|---|---|
| 编排与运行时模型 | `AgenticFirmwareWorkflow` + `AutonomousRepairAgent`（多轮原生 OpenAI `tools`/`tool_calls`、SSE 流式拼装、指数退避重试、滑动窗口记忆压缩）+ `AciToolBus` 16 个原子工具 + `FirmwareWorkflow` 确定性隔离宿主 |
| 受管规则与归因（Design-1） | `cve_attribution.py` 因果归因契约（`repair cve-analyze`）；9 份 `SKILL.md` 单一事实源规则库（`L1_discovery` 1 份 / `L2_remediation` 7 份 / `L3_verification` 1 份），支持外部目录覆盖与 `repair skills` 查询/蒸馏 |
| 影响面与分析工具（Design-2） | `angr-decompiler` 主力反编译（`radare2 pdc/afvj` 回退）、ARM32 `-fPIC` `R_ARM_GOTOFF32` Xref、跨函数多跳 BFS 与 CFG/ESIL 路径分析、公共支配点/多汇点割集（`confirmed > derived` 优先排序）、静态容量权威钳位与有证据剔除未确认误报 |
| 三维可靠性验证（Design-3） | **安全性**：`symbolic_diff.py`（`angr+Z3` 机器码符号执行、`redirect_vaddr` 字节差分、空间溢出与 `CWE-78/22/79/134` 非空间证明）；**无副作用与彻底性**：`klaus_fuzz.py`（基线 `post_call_vaddr` 下游 ESIL AWRP 配对、4 类靶向种子、能量优先队列与响应指纹演化）；**功能完整**：四分区等价类矩阵（`4-partition-full`）与回滚复崩/重部署独立复验；输出 `explainability-report.md/.json` |
| 权威运行时 | `native-proot-mips32be`、`native-proot-mips32le`、`native-proot-mips64n32be`、`native-proot-arm32le`、`native-proot-aarch64le`（独立 Linux namespace + PRoot + QEMU user + UDP/TCP 隔离转发） |
| 架构后端 | `mips32be`、`mips32le`（o32，PIC `split_t9_jalr`、`direct_jal`、56B 第 5–6 栈参转发）；`mips64n32be`（ELF32 MIPS64 N32 BE，`.rela.text` 重定位与 96B `sd`/`ld` trampoline）；`arm32le`（EABI5/EABI4/软浮点 OABI，PLT/PIC、`-fPIC` GOTOFF、`direct_bl`、AAPCS 6 参 trampoline 及 `ET_DYN` 尾段植入）；`aarch64le`（AAPCS64，ELF64 与 17 字 `direct_bl` trampoline）；统一中间表示 `MicroIR` |
| 协议驱动 | `http-generic`、`rtsp-ascii-port554`、`udp-snmp-v2c-get-port161`、`udp-netbios-port137`、`udp-dhcp-port67`、`udp-l2tp-port1701`、`udp-ascii-ssdp-msearch-port1900`，以及 5 类 HTTP/HNAP/SOAP 驱动（共 12 类） |
| 已覆盖目标形态 | 常驻 daemon（`sbin/httpd`、`sbin/lighttpd`、`bin/alphapd`、`sbin/nmbd`、`usr/sbin/udhcpd`、`usr/sbin/snmpd` 启动验证）、加载 DSO（`lib/mod_graph_auth.so`、`captivePortalLib.so`）、per-request CGI（`cgibin`、`atp`、`hnap_service`、`setconf.cgi`、`my_cgi.cgi`、`upnpkits`、`www/cgi/ssi`）及非 ELF 文本配置/脚本（`text_file` / `text-policy`） |
| 固件接入路线 | 内置 `shrs` 与 `squashfs` 提取（含双 SquashFS D-Section、`usr/mv2ram` 物化、`sasquatch -p 1` 自适应压缩重试与 `container_fs.py` CramFS LE/`1QS8` tar.gz 提取），及 FirmAE → Greenhouse → Firmwell diagnostic-only 级联接入 |
| 设备接入 | 封闭 profile 注册表 + 数据驱动 `boot_plan_rules.py` 与 `boot-plan` 只读推断 + 按需环境合成 `env_synthesis.py` + `nor_shim.py` / `firmware.base_rootfs` + 受控 `boot-trial`（`auto-device-profile-v1`） |
| 补丁结构原语 | `PatchPrimitive`（`bounds_guard`、`bounded_copy`、`bounded_append`、`formatted_bounds_guard`、`allowlist_charset_guard`、`charset_guard`、`path_traversal_guard`、`auth_gate`、`const_return`）及自定义 freestanding C；单提案支持 `MAX_EDITS = 8` 且按真实跳转窗口判重 |
| 模型接口 | OpenAI 兼容 Chat Completions（支持原生 `tools` / `tool_calls` 与流式 SSE 分片拼装）；真实历史闭环使用 GLM-5.3 / GLM-5.4，`0.6.0` 真实模型 API 尚未测试 |

未注册的 runtime、架构、协议、品牌或 profile 会被 `repair doctor` 显式拒绝，不会静默降级。

## 系统要求

- **Ubuntu 24.04** 或兼容 Linux 环境（WSL 2 或独立实验虚拟机）
- Python 3.11+、`python3-venv`、`pip`
- 固件运行时与交叉编译依赖：`proot`、`qemu-user`、`clang`、`llvm`、`cmake`、`build-essential`、`strace`、`unzip`、`util-linux`、`iproute2`；推荐安装 `radare2`（用于 `angr-decompiler` 的栈变量补充、反编译回退与 ESIL/CFG 提取）

Windows 仅可用于运行不依赖 POSIX 进程隔离与 Unix socket 的纯单元测试；真实固件运行、交叉编译与架构/重托管测试必须在 Linux 中执行。

## Ubuntu 快速开始

### 1. 安装

固定安装目录为 `~/tools/project-vuln-repair/`，升级时沿用该目录，不要在目录名中加入版本号。

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip build-essential cmake clang llvm strace unzip qemu-user proot util-linux iproute2 radare2

mkdir -p ~/tools
cd /path/to/release-download
sha256sum -c project-vuln-repair-0.6.0.zip.sha256
unzip project-vuln-repair-0.6.0.zip -d ~/tools

cd ~/tools/project-vuln-repair
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev,symbolic]'
python -m pip check
python -c "import repair_tool; print(repair_tool.__version__)"
```

版本检查应输出 `0.6.0`（`symbolic` 可选组安装 `angr`；核心依赖已包含 `z3-solver`）。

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
| `repair boot-trial` | 对自动 profile 执行受控启动与 readiness 验证 |
| `repair probe-site` | 不调用模型，探测指定调用位点是否被触发执行 |
| `repair run` | 启动一次新的自主 Agent 漏洞修复任务 |
| `repair inspect` | 只读汇总指定 run 的状态、验证结论与关键工件身份 |
| `repair verify` | 脱离模型离线校验产物、回滚基线复现漏洞并重部署复验 |
| `repair skills` | 列出、筛选或蒸馏 CWE / Checked-C 专家 `SKILL.md` 规则卡 |
| `repair cve-analyze` | 聚合 CVE 广度分布与 Checked-C 根因深度指标 |
| `repair export-signature` | 导出跨版本漏洞签名 |
| `repair impact` | 基于漏洞签名评估跨固件版本影响面 |
| `scripts/audit_package.py` | 全包规模审计、docstring 覆盖校验（`--check-docs`）与架构门禁校验（`--check-arch`） |
| `scripts/package.py` | 构建并校验版本化发布包与 `.zip.sha256`（支持 `--check`） |

## 仓库结构

```text
repair_tool/                 控制器核心包（120 个模块，57,592 行）
  arch/                      架构注册与后端（platforms、ir_dataflow、mips32*、mips64n32、arm32*、aarch64*、compiler）
  firmware/                  统一自主修复引擎与确定性宿主
    agent_workflow.py        AgenticFirmwareWorkflow 自主编排入口
    agent_runtime.py         AutonomousRepairAgent 与滑窗记忆 WorkingMemory
    aci_tools.py             16 个正交原子工具箱 AciToolBus（含 OpenAI tools JSON Schema）
    managed_skills.py        受管规则加载与契约门禁（单一事实源 skills/**/SKILL.md）
    skills/                  9 份内置专家规则卡（L1 / L2 / L3）
    cve_attribution.py       CVE 因果归因与数据集分析
    binary_decompiler.py     angr-decompiler 主力反编译（radare2 回退）与 ESIL/CFG 提取
    impact_scope.py          Endpoint 影响面分析、Xref/调用图、支配点与多汇点割集
    dynamic_debugger.py      通用沙盒探针与运行时命中位点追踪
    symbolic_diff.py         angr+Z3 二进制切片符号验证与 redirect_vaddr 字节差分
    klaus_fuzz.py            二进制 ESIL 下游 AWRP 提取与能量优先队列演化 Fuzz
    site_probe.py            SiteProbeMixin（跨架构 PATCH_SITE_HIT 探针）
    loop.py                  精简后的 FirmwareWorkflow 确定性会话宿主
    profiles/                设备 profile 注册表、通用 daemon、BootPlan 规则、环境合成与 nor_shim
    runtimes/                native-proot-{mips32be,mips32le,mips64n32be,arm32le,aarch64le} 装载器
    session/                 进程/listener 身份锁定、目录清理与私有 HTTP/UDP 隔离隧道
    triage_adapters/         SHRS、SquashFS、CramFS/1QS8、FirmAE、Greenhouse、Firmwell 适配器
scripts/                     打包、静态审计、QEMU 未对齐构建配方、路线 A 向导、批量分诊与受控 wrapper
tests/                       单元、架构门禁、打包契约、文档一致性与 Linux 集成测试
docs/                        文档索引、操作手册、技术架构、模块与开发规范、测试状态与变更记录
cases/                       31 例历史 validated 案例卡与 8 例尚未测试的 poc-drafted 案例说明
```

## 文档导航

| 文档 | 内容 |
|---|---|
| [文档索引](docs/README.md) | 文档阅读路径与维护约定 |
| [操作手册](docs/OPERATIONS.md) | 依赖安装、配置示例、接入工作流、结果判读、原路径升级、安全边界与排障 |
| [技术架构](docs/ARCHITECTURE.md) | `0.6.0` 双平面控制流、身份与安全边界、分层注册表、原语与三维验证设计 |
| [模块与开发规范](docs/MODULES.md) | 全包分层地图、公共接口、静态架构门禁、开发测试约定与 CLI 退出码表 |
| [已验证固件清单与当前测试状态](docs/SUPPORTED_FIRMWARE.md) | `0.6.0` 已测/未测边界、`0.3.4–0.5.1` 共 31 例历史闭环与阴性门禁 |
| [案例索引](cases/README.md) | 31 例历史 `validated` 归档与 8 例未测 `poc-drafted` 清单 |
| [变更记录](docs/CHANGELOG.md) | `0.6.0` 及历史版本的变更与验收摘要 |
| [验证记录](VALIDATION.md) | `0.6.0` 验证状态账本与历史闭环索引 |
