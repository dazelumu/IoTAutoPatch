# Project Vuln Repair

Project Vuln Repair 是一个面向 IoT 固件的大模型自动漏洞修复系统。控制器负责固件输入、隔离重托管、证据采集、请求编码、候选部署、回归验收和回滚；大模型只负责调查和提出受约束的修复提案。任何候选都必须先通过控制器的运行时证据，再进入最终报告。

项目长期目标是让“固件包 + 可复现 PoC + 验收条件”逐步成为常规输入，自动完成提取、启动、复现、定位、修复和独立验证。当前版本 **0.3.3** 已完成十一个受控真实闭环：D-Link DIR-825 Rev. B 2.03 的 CVE-2025-6291 栈溢出与 CVE-2024-57595 命令注入、DIR-825 Rev. B1 2.09EU 的 CVE-2025-10666 长值状态污染/渲染栈溢出、GO-RT-AC750 A1 1.01b03 的 CVE-2024-27683 长 `SOAPAction` 栈溢出、DAP-1620 A1 1.03b08 的 CVE-2025-2621 `/storage?uid=` 栈溢出与 CVE-2025-2620 重复 URI 路径 DSO 边界溢出、DCS-5020L A1 1.15b12 的 CVE-2019-10999 认证 GET `WEPEncryption` 查询参数栈溢出、DCS-960L A1 1.09b02 的 CVE-2024-44589 未认证 HNAP `Login` 请求 `<Action>` 栈溢出与同一固件的 CVE-2024-48168 未认证 HNAP `soap:Body` 子元素元素名栈溢出，DIR-865L A1 1.00B24 的 CVE-2018-6530 `soap.cgi` `?service=` OS 命令注入，以及 DCS-935L A1 1.10B01 的 CVE-2026-13545 `setconf.cgi` `UID` 参数 OS 命令注入。当前结论限于这些受控样本。

## 当前能力

| 能力 | 当前状态 |
|---|---|
| 权威固件运行时 | `native-proot-mips32be`、`native-proot-mips32le`：隔离 namespace + PRoot/QEMU |
| 架构后端 | `mips32be`、`mips32le`：ELF32 big/little-endian MIPS32 / o32 |
| 协议驱动 | 受限 ASCII GET/HEAD、表单 POST、Cookie/字段捕获、多步 HTTP、HNAP `SOAPAction`、HNAP challenge-response session 与显式声明的多端口 SOAP |
| 已验证设备 | D-Link DIR-825 Rev. B 2.03、DIR-825 Rev. B1 2.09EU `/sbin/httpd`；D-Link GO-RT-AC750 A1 1.01b03 `/htdocs/cgibin`；D-Link DAP-1620 A1 1.03b08 `/sbin/lighttpd` 及其加载的 `lib/mod_graph_auth.so`；D-Link DCS-5020L A1 1.15b12 `bin/alphapd`；D-Link DCS-960L A1 1.09b02 `web/cgi-bin/hnap/hnap_service`；D-Link DIR-865L A1 1.00B24 `htdocs/cgibin`；D-Link DCS-935L A1 1.10B01 `web/cgi-bin/localrecording/setconf.cgi` |
| 漏洞类型 | 栈溢出致命退出、命令注入空文件 marker 差异、长表单值状态污染与渲染崩溃 |
| 固件输入路线 | FirmAE → Greenhouse → Firmwell diagnostic-only rehost 级联；成功后端统一物化权威 case |
| 设备接入 | 通用 session/runtime 层 + 封闭 profile 注册表 + 只读 BootPlan 推断 |
| 模型接口 | OpenAI 兼容 Chat Completions；真实证据使用智谱 GLM-5.3 |

未注册的 runtime、架构、协议、品牌或 profile 会被 doctor 显式拒绝，不会静默降级到近似方案。MIPS32LE 已在 DAP-1620 A1 1.03b08 和 DCS-5020L A1 1.15b12 上完成自动接入、doctor、真实 GLM-5.3 修复和独立 verify；CVE-2025-2621 覆盖 `sbin/lighttpd` 的声明 GET 输入，CVE-2025-2620 覆盖 lighttpd 加载的 `lib/mod_graph_auth.so` 和重复 URI GET 输入，CVE-2019-10999 覆盖 `bin/alphapd` 的认证 GET `WEPEncryption` 查询参数输入。这些结论不代表任意 MIPS32LE 固件、任意 DSO、任意 web daemon 或任意输入兼容。Greenhouse/Firmwell 已在 DIR-825 B 2.03 样本上完成 diagnostic-only rehost 冒烟，也不代表任意固件兼容。

## 系统要求

- Ubuntu 24.04 或兼容 Linux 发行版；
- Python 3.11+、`python3-venv`、`pip`；
- 固件路线需要 PRoot、QEMU user、clang/LLVM MIPS 交叉目标、`iproute2`、`util-linux`；
- FirmAE 路线 A 由受控 wrapper 调用，不要求把 FirmAE 作为权威修复运行时。

Windows 可以运行部分纯单元测试。POSIX 锁、Unix socket、PRoot/QEMU、交叉编译和固件集成测试必须在 Linux 环境执行。

## Ubuntu 快速开始

### 安装

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip build-essential cmake clang llvm strace unzip qemu-user proot util-linux iproute2

mkdir -p ~/tools
cd /path/to/release-download
sha256sum -c project-vuln-repair-0.3.3.zip.sha256
unzip project-vuln-repair-0.3.3.zip -d ~/tools

cd ~/tools/project-vuln-repair
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
python -m pip check
python -c 'import repair_tool; print(repair_tool.__version__)'
```

版本命令必须输出 `0.3.3`。发布包固定只有一个顶层 `project-vuln-repair/` 目录，不要把版本号写进安装路径。

### 检查就绪状态

```bash
repair doctor --config /path/to/case.yaml
```

只有 doctor 输出 `ready` 后才执行 `repair run`。doctor 会同时检查模型配置、runtime、namespace、目标 ELF、架构、协议、profile 和 fixed checks 能力。

## 模型配置

推荐把密钥放在环境变量中，并在安装目录使用被 Git 忽略的 `config.yaml`：

```yaml
model:
  provider: openai_compatible
  base_url: https://model-provider.example/v1
  name: your-model
  api_key_env: REPAIR_API_KEY
```

```bash
read -s REPAIR_API_KEY
export REPAIR_API_KEY
```

控制器不内置模型密钥或端点。真实 `repair run` 会向配置的模型服务商外发目标证据、PoC、诊断和分析数据；路线 A 向导在第 5 步要求输入大写 `YES`，且该确认只对当次任务有效。

## 最小工作流

### 路线 A：从原始固件进入修复

如果已有路线 A intake 模板，可使用交互式向导：

```bash
cd ~/tools/project-vuln-repair
source .venv/bin/activate
python scripts/firmae_route_a_wizard.py \
  --config /path/to/route-a-intake.yaml \
  --firmware /path/to/firmware.bin \
  --brand dlink \
  --output-root /path/to/new-case
```

向导会依次执行输入检查、FirmAE analysis、intake/rootfs 物化、doctor、真实修复、报告查看和可选独立验证。每一步都有状态、产物路径和失败诊断；真实模型步骤必须显式确认。

也可以按 [操作手册](docs/OPERATIONS.md) 使用 `repair triage`、`repair intake`、`repair doctor` 和 `repair run` 的显式命令。

### 已有 rootfs 的固件案例

```bash
repair doctor --config /path/to/case.yaml
repair run --config /path/to/case.yaml
repair inspect --run /path/to/repair-results/run-id
repair verify --run /path/to/repair-results/run-id
```

`repair run` 总是创建新任务，不会从旧任务的中断模型轮次恢复。`validated_candidate` 表示控制器在已支持运行时上观察到固定检查、稳定 PoC 重放身份、生成测试、回滚和候选重部署证据；它不表示物理硬件验收。

### 自动 rehost 准备链

```bash
repair rehost \
  --config /path/to/intake.yaml \
  --firmware /path/to/firmware.bin \
  --brand <firmware-brand> \
  --output-root /path/to/new-case

repair run --config /path/to/new-case/case.generated.yaml
```

`repair rehost` 依次尝试 FirmAE、Greenhouse 和 Firmwell；只有后端明确确认 rehost 成功才停止。选中的导出会被复制成私有 rootfs。若 intake 模板声明 `firmware.adapter: auto`，工具会推断常驻 HTTP daemon 候选、最多尝试 3 个受控 boot trial，成功后生成案例本地的 verified auto profile；内置 DIR-825/GO-RT profile 模板继续使用原配置。随后 doctor 通过才输出 `ready_for_repair_run`。后端执行配置默认来自软件级 `config.yaml` 的 `triage` 段；案例可以按字段覆盖，未写的字段继续继承全局配置。模型修复始终需要显式 `repair run`。

## 命令参考

| 命令 | 用途 |
|---|---|
| `repair doctor` | 校验模型配置、runtime、namespace、目标、架构、协议、profile 和能力 |
| `repair triage` | 导入或执行 diagnostic-only FirmAE/Greenhouse/Firmwell 诊断；`--backend auto` 按固定顺序选择 |
| `repair intake` | 校验成功的 rehost triage run，物化 rootfs 并生成案例 |
| `repair rehost` | 自动执行固定级联、选中后端 intake、生成案例并运行 doctor；模型修复仍需显式 `repair run` |
| `repair boot-plan` | 只读扫描 rootfs，输出候选目标、init 线索和架构，不授权运行 |
| `repair boot-trial` | 对一个自动 profile draft/verified artifact 执行受控启动和 HTTP readiness 复验 |
| `repair probe-source` | 不调用模型，复用同 run 历史证据和已确认 PoC 计划执行 source boundary 容量/归属诊断 |
| `repair run` | 创建新的源码或固件修复任务 |
| `repair inspect` | 只读查看已完成 run 并汇总证据 |
| `repair verify` | 不调用模型，独立验证已接受 run |
| `scripts/firmae_route_a_wizard.py` | 交互式路线 A 向导 |
| `scripts/package.py` | 构建并校验版本化发布包 |

## 文档

| 文档 | 内容 |
|---|---|
| [操作手册](docs/OPERATIONS.md) | 安装、配置、路线 A、更新、结果解释和故障处理 |
| [架构说明](docs/ARCHITECTURE.md) | 控制流、信任边界、session/runtime/profile 分层和扩展点 |
| [修复规划设计](docs/REPAIR_PLANNING.md) | Source–Copy–Sink–Capacity 图、Repair IR、性质探测和策略搜索 |
| [已验证固件清单](docs/SUPPORTED_FIRMWARE.md) | 真实闭环证据的唯一入口 |
| [路线图](docs/ROADMAP.md) | 通用化阶段、完成标准和成功指标 |
| [案例规范](cases/README.md) | PoC、补丁和脱敏结果的团队归档契约 |
| [贡献指南](docs/CONTRIBUTING.md) | 开发环境、测试策略、PR 检查单和案例贡献 |
| [安全策略](docs/SECURITY.md) | 信任边界、模型数据外发、隔离和漏洞报告 |
| [变更记录](docs/CHANGELOG.md) | 面向使用者的版本变化 |
| [验证账本](VALIDATION.md) | 历史测试、真实 run 和独立 verify 记录 |

完整文档索引见 [docs/README.md](docs/README.md)。

## 仓库布局

```text
repair_tool/                控制器、源码/固件工作流、模型契约和 CLI
  firmware/session/         通用进程身份、清理和会话私有 HTTP 隧道
  firmware/runtimes/        权威 runtime 的装载与运行事实
  firmware/profiles/        封闭设备 profile、DIR-825 profile 和 BootPlan
  firmware/protocol.py      封闭协议注册表
  arch/                     架构后端注册表与 MIPS32BE/MIPS32LE 后端
scripts/                    打包、路线 A 向导、受控 FirmAE wrapper
tests/                      单元、契约、夹具和 Linux 集成测试
docs/                       操作、架构、支持矩阵、路线图和发布记录
cases/                      可分享案例卡、PoC、配置模板和脱敏证据
dist/                       本地生成的发布包；不进入 Git
config.yaml                 本地被忽略的模型与 rehost 级联配置；不进入 Git
tmp/、local-archive/        本地工作目录和历史资料；不进入 Git
```

## 验证状态

- 0.3.0 已在 Ubuntu 24.04 WSL 固定安装路径完成一次部署后全量回归：`728 passed, 1 skipped`。
- CVE-2025-6291 真实 run `20261021-024629-b18f2722`：`validated_candidate`；独立 verify：`verified_with_cleanup_warnings`。
- CVE-2024-57595 真实 run `20261023-015556-7ca0e8ea`：`validated_candidate`；最终测试 4/4；独立 verify：`verified_with_cleanup_warnings`。
- 0.3.2 开发过程中最近一次全量回归为 `825 passed, 1 skipped`；一次真实 DIR-825 rehost readiness 抖动单独复跑通过。最终定位门禁修改后执行了定向测试，并完成真实修复闭环。
- CVE-2025-10666 真实 run `20261030-013716-09ee0fad`：定位 `0x00410618` 的 `nvram_set` wrapper 候选，首轮测试 4/4，独立重部署测试 6/6；独立 verify：`verified_with_cleanup_warnings`。原始报告保留当时的开发版本号，当前发布将这些改动归入 0.3.2。
- CVE-2024-27683 真实 run `20261110-222246-ef8b1acd`：第 1 轮下游候选被 runtime 反证，第 2 轮在 `0x00411f8c` 的 `getenv("HTTP_SOAPACTION")` 返回边界生成 `return_normalization`；最终 3/3 测试通过，独立 verify：`verified`。
- CVE-2025-2621 真实 run `20261113-021732-6494d4c1`：自动接入 MIPS32LE `sbin/lighttpd`，修复 `0x00412814` 的 `strcpy`；3/3 独立测试通过，独立 verify：`verified`。
- CVE-2025-2620 真实 run `20261113-192239-03921eec`：FirmAE 自动接入后修复 lighttpd 加载的 `lib/mod_graph_auth.so` 中 `0x00002364` 的重复 URI source 边界；3/3 独立测试通过，独立 verify：`verified`。
- CVE-2019-10999 真实 run `20261118-212916-c82bbbec`：FirmAE 自动接入后修复 `bin/alphapd` 中 `0x00444538` 的 `WEPEncryption` 栈复制；容量收敛到 16 字节栈槽，3/3 独立测试通过，独立 verify：`verified`。
- CVE-2024-44589 真实 run `20261125-151724-a6329abc`：FirmAE 自动接入后修复 `hnap_service` 中 `0x00404154` 的 HNAP `<Action>` 栈复制；请求字段来源按数据形状识别，容量 32,596 字节，触发长度 84,600 字节，3/3 独立测试通过，独立 verify：`verified`。
- CVE-2024-48168 真实 run `20261125-174230-05fbc870`：同一 `hnap_service` 中修复认证前分发器 `0x00402324` 对 `soap:Body` 子元素元素名的栈复制；目的地址是调用者栈槽，沿唯一调用者解析出 716 字节容量，触发长度 800 字节，3/3 独立测试通过，独立 verify：`verified`。
- CVE-2018-6530 真实 run `20261128-143723-28f8bbce`：FirmAE 自动接入 DIR-865L 的 `htdocs/cgibin`，修复 `soapcgi_main` 中 `0x00416208` 的 `system` 调用；wrapper 检查 `sprintf` 拼好的完整命令串，阻断 `?service=` 注入；3/3 独立测试通过，独立 verify：`verified`。
- CVE-2026-13545 真实 run `20261128-184612-f2a6ebc3`：FirmAE 接入 DCS-935L 的 per-request CGI `setconf.cgi`（靠 httpd 内置的 `runcgi` 前缀表，无设备专属 profile），修复 `0x00400f10` 的 `popen` 调用；wrapper 检查 `sprintf` 拼好的完整命令串，阻断 `UID` 注入；3/3 独立测试通过，独立 verify：`verified`。
- CVE-2026-13545 真实 run `20261128-184612-f2a6ebc3`：FirmAE 接入 DCS-935L 的 per-request CGI `setconf.cgi`（靠 httpd 内置的 `runcgi` 前缀表，无设备专属 profile），修复 `0x00400f10` 的 `popen` 调用；wrapper 检查 `sprintf` 拼好的完整命令串，阻断 `UID` 注入；3/3 独立测试通过，独立 verify：`verified`。

证据边界和逐项记录见 [VALIDATION.md](VALIDATION.md) 与 [docs/SUPPORTED_FIRMWARE.md](docs/SUPPORTED_FIRMWARE.md)。

## 参与贡献

代码、测试、文档和案例贡献都欢迎。贡献必须说明验证环境、定向测试结果和未验证边界；不要提交密钥、原始固件、rootfs、完整模型响应或私有路径。开始前请阅读 [贡献指南](docs/CONTRIBUTING.md) 与 [安全策略](docs/SECURITY.md)。
