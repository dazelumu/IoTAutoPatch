# Project Vuln Repair 操作手册（0.6.0）

本手册面向 Ubuntu / WSL2 Linux 操作者，覆盖依赖安装、配置、固件接入、运行、验证判读、原路径升级、安全边界及常见问题排查。文档示例一律使用占位路径，严禁将本机路径、用户名或密钥提交到版本库。

> **测试状态说明**：`0.6.0` 已在 WSL 完成静态门禁、回归测试与零配额模拟 Agent 驱动的真实 ARM32LE 固件 `07_dsr-150n` 端到端闭环（`doctor`/`run`/`inspect`/`verify` 全部 `rc=0`）；**真实远程大模型 API（含 DIR-825 MIPS32 及 31 例历史案例）在 `0.6.0` 下尚未测试。**

## 1. 环境准备与安装

### 1.1 系统依赖

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip build-essential cmake clang llvm strace unzip qemu-user proot util-linux iproute2 radare2
```

工具链需要 `clang` 支持 `--target=mips-linux-gnu`、`mipsel-linux-gnu`、`armv5te-linux-gnueabi` 与 `aarch64-linux-gnu`（配合系统 `qemu-mips`、`qemu-mipsel`、`qemu-arm`、`qemu-aarch64`）。`radare2` 用于反编译回退、`afvj` 栈变量补充以及 ESIL/CFG 提取。部分依赖内核模拟 MIPS 未对齐访存的固件可按第 1.3 节编译专用 `qemu-user-unaligned`。

### 1.2 安装发布包（0.6.0）

默认固定安装目录为 `~/tools/project-vuln-repair/`，不要在安装目录名中附带版本号。

```bash
cd /path/to/release-download
sha256sum -c project-vuln-repair-0.6.0.zip.sha256

mkdir -p ~/tools
unzip project-vuln-repair-0.6.0.zip -d ~/tools
cd ~/tools/project-vuln-repair

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev,symbolic]'
python -m pip check
python -c "import repair_tool; print(repair_tool.__version__, repair_tool.__file__)"
```

版本检查应输出 `0.6.0` 且模块路径指向当前安装目录。其中 `symbolic` 可选依赖安装 `angr`（用于 `angr-decompiler` 与 `angr+Z3` 机器码符号验证）；`z3-solver` 已列为核心依赖。

### 1.3 可选：编译未对齐访存版 `qemu-user`

遇到类似 `DIR-1960` / `DIR-3060` 触发 `BUS_ADRALN` (`SIGBUS`) 的 MIPS 二进制时，可使用源码配方编译私有模拟器（产物位于 `~/tools/qemu-user-unaligned`，不进源码树）：

```bash
cd ~/tools/project-vuln-repair
bash scripts/qemu-user-unaligned/build.sh
```

编译后 supervisor 会自动探测；也可通过全局 `repair.firmware_qemu_user_dir` 或环境变量 `REPAIR_QEMU_USER_DIR` 显式指定。

## 2. 配置文件与密钥管理

### 2.1 配置层级

| 文件 | 是否入库 | 说明 |
|---|---|---|
| 安装目录 `config.yaml` | 否 | 全局默认模型端点、`triage` 后端路径与全局控制上限 |
| 案例目录 `case.yaml` | 可（去密钥） | 单个案例的 rootfs、目标、PoC、checks 与结果目录 |
| 接入模板 `intake.yaml` | 可 | 原始固件接入模板，需将 `firmware.rootfs` 置为 `null` |
| 环境变量 | 否 | 存放 `model.api_key_env` 命名的 API 密钥 |

所有 YAML 内的相对路径均以**该配置文件所在目录**为基准。旧版 `case.yaml` 中的 25 个已废弃 `repair.*` 键会在加载时静默兼容忽略。

### 2.2 全局模型与接入配置示例

在安装目录下保存 `config.yaml`（Git 默认忽略）：

```yaml
model:
  provider: openai_compatible
  base_url: https://model-provider.example/v1
  name: your-model
  api_key_env: REPAIR_API_KEY
  stream: true
  request_timeout_seconds: 120
  total_timeout_seconds: 1200
  max_output_tokens: 32768
  retries: 2
triage:
  output_root: null
  shrs:
    enabled: true
  firmae:
    enabled: true
    executable: /absolute/path/to/firmae-wrapper
    work_root: /absolute/path/to/firmae-work
    timeout_seconds: 3600
  greenhouse:
    enabled: true
    executable: /absolute/path/to/greenhouse-wrapper
    work_root: /absolute/path/to/greenhouse-work
    timeout_seconds: 3600
  firmwell:
    enabled: true
    executable: /absolute/path/to/firmwell-wrapper
    work_root: /absolute/path/to/firmwell-work
    timeout_seconds: 7200
```

导入密钥时，控制器通过 `repair_tool.credentials.model_secret()` 优先读取非空 `model.api_key`，否则读取 `model.api_key_env` 指定的环境变量名：

```bash
read -rsp "API Key: " REPAIR_API_KEY; echo
export REPAIR_API_KEY
```

### 2.3 已解包案例配置示例

```yaml
firmware:
  mode: true
  adapter: dir825   # 新设备建议设为 auto 或 auto:./auto-profile.json
  rootfs: /absolute/path/to/rootfs
  target: sbin/httpd
  poc_request_timeout: 10
  checks:
    - request: {method: GET, path: /}
      statuses: [200]
      contains: "WIRELESS ROUTER | LOGIN"
  diagnostics:
    expose_to_model: true
    imports: []
poc:
  path: /absolute/path/to/poc.py
output:
  directory: /absolute/path/to/repair-results
```

对非 ELF 文本配置文件或脚本策略类缺陷（如 `boa.conf` root 运行策略），可配置 `target_kind: text_file` 与 `adapter: text-policy`。增量镜像缺少基础库时可按需配置可选 `firmware.base_rootfs`。

### 2.4 `0.6.0` Agent 与验证控制参数（按需覆盖）

```yaml
repair:
  firmware_agent_max_steps: 32
  firmware_agent_window_turns: 8
  firmware_managed_skills_enabled: true
  firmware_impact_scope_enabled: true
  firmware_symbolic_diff_enabled: true
  firmware_klaus_fuzz_enabled: true
  firmware_klaus_fuzz_max_requests: 36
  firmware_custom_skills_dir: null
```

`equivalence_validation` 默认启用，通常无需手填；需要调整变异预算时可在 `firmware` 下覆盖：

```yaml
equivalence_validation:
  enabled: true
  length_tolerance: 0.10
  baseline_repeats: 3
  mutation_budget_seconds: 300
  mutation_max_requests: 200
  mutation_batch_size: 20
```

### 2.5 多步表单与命令注入配置示例

```yaml
firmware:
  protocol: http-ascii-auth-form-multi-step-port80
  checks:
    - protocol: http-ascii-auth-form-multi-step-port80
      steps:
        - id: home
          method: GET
          path: /
          statuses: [200]
          capture_cookies: true
          capture_fields: [html_response_page, graph_id, alert_id]
        - id: login
          method: POST
          path: /login.cgi
          form:
            login_name: YWRtaW4=
            html_response_page: {capture: html_response_page}
          statuses: [200]
      statuses: [200]
```

命令注入类 triggers 必须声明预定义 guest 绝对路径空文件 `marker` 与 `expect: marker_created`；非崩溃 HTTP 语义违规（如反射 XSS/SQLi、越权或信息泄露）可声明 `outcome: semantic_response_violation`、`auth_boundary_violation` 或 `info_disclosure_violation`（配合 `violation_regex` 与 `safe_statuses`）；其他通用与网络协议包括 `http-generic`、`rtsp-ascii-port554`、`udp-snmp-v2c-get-port161`、`udp-netbios-port137`、`udp-dhcp-port67`、`udp-l2tp-port1701` 与 `udp-ascii-ssdp-msearch-port1900`。

## 3. 固件接入与修复流程

### 3.1 从原始固件自动接入（`repair rehost`）

控制器按 `shrs` → `firmae` → `greenhouse` → `firmwell` 顺序提取，完成安全物化、BootPlan 推断、Boot Trial 验证和 `doctor` 检查：

```bash
repair rehost \
  --config /path/to/intake.yaml \
  --firmware /path/to/firmware.bin \
  --brand <firmware-brand> \
  --output-root /path/to/new-case
```

当 `<output-root>/auto-rehost-workflow.json` 状态为 `ready_for_repair_run` 时，继续执行：

```bash
repair doctor --config /path/to/new-case/case.generated.yaml
repair run --config /path/to/new-case/case.generated.yaml
```

注：`repair doctor` 返回 `ready` 后才可执行 `repair run`；每次 `repair run` 均创建独立目录，不从旧 run 中断轮次恢复。

### 3.2 规则管理、CVE 分析与分步接入

- 列出/筛选内置专家规则：`repair skills [--cwe CWE-787] [--layer L2_remediation]`
- 蒸馏新规则卡草稿：`repair skills --distill-out /path/to/skills --skill-id <id> --title <title> --cwe <CWE> --primitive <prim> --lesson <text>`
- 聚合 CVE 广度与 Checked-C 深度指标：`repair cve-analyze --source /path/to/runs-or-cases [--output /path/to/report.md]`
- 只读扫描可启动服务与架构：`repair boot-plan --rootfs /path/to/rootfs [--target sbin/httpd]`
- 手动提取与物化：`repair triage ...` 后接 `repair intake ...`
- 交互式路线 A 向导：`python scripts/firmae_route_a_wizard.py --config /path/to/intake.yaml --firmware /path/to/firmware.bin --brand dlink --output-root /path/to/new-case`（外发模型调用前需输入大写 `YES` 确认）

### 3.3 离线查看与独立复验

```bash
repair inspect --run /path/to/repair-results/<run-id>
repair verify --run /path/to/repair-results/<run-id>
```

两项命令均不调用大模型；`repair verify` 会强制回滚基线确认故障重现后，再重新部署候选并运行全套验证门禁。

## 4. 受控外部 Wrapper

FirmAE、Greenhouse、Firmwell 容器/root wrapper 均通过显式 argv 与双向 SHA256 校验运行：
- FirmAE：`sudo bash scripts/install_firmae_root_wrapper.sh`
- Firmwell：`sudo bash scripts/install_firmwell_wrapper.sh`
- Greenhouse：`sudo bash scripts/install_greenhouse_wrapper.sh`

使用 `sudo` 安装前请先审阅脚本并确认本机工作路径配置。

## 5. 结果判读与验证工件

| 状态 | 含义 | 后续动作 |
|---|---|---|
| `validated_candidate` | 通过三维可靠性验证（`symbolic_diff` / `klaus_fuzz` / `equivalence`）、不变量、回滚与重部署复验 | 运行 `repair inspect` / `repair verify` 归档 |
| `verified_with_cleanup_warnings` | 独立重部署验证全部通过，仅清理会话目录时有权限告警 | 检查 `cleanup.json` 按需清理 |
| `reproduction_failed` | 基线未能在受控环境下复现声明故障或 `marker` | 核对 PoC 计划、协议、SQLite/NVRAM 初始化或状态前置 |
| `localization_failed` | 未在有效查询预算内完成新鲜 `register_patch_site` | 检查查询预算、数据流事实或探针日志 |
| `rounds_exhausted` | Agent 步数耗尽仍未签封通过三维验证的候选 | 查看 `explainability-report.md`、`agent-turns/` 与反例详情 |
| `infrastructure_failed` | 容器、PRoot、隧道、传输或超时故障 | 查看 `session-report.json` 与传输故障现场 |
| `rollback_failed` | 目标未能安全恢复至基线字节 | 立即停止操作并核查磁盘校验和 |

重点验证文件：
- `explainability-report.md` / `explainability-report.json`：记录归因结论、受管规则 ID、影响面汇点数与割集策略、三维验证结论（`UNSAT` / `SURVIVED` / `EQUIVALENT` 及对应引擎名）与完整工具调用轨迹。
- `agent-turns/` 与 `model-calls.json`：多轮 Agent 交互记录及失败调用账本。
- `rounds/*/verify/equivalence/equivalence-report.json`：含 `status`、`coverage_tier`（`full` / `partial` / `skipped`）、`normal_oracle_quality` 与 `co_occurring_probes` 旁路探测结果。
- `final/manifest.json` 与 `final/vuln-signature.json`：最终工件校验和与导出漏洞签名。

## 6. 原路径升级与打包

更新已部署环境时保留 `.venv/`、`config.yaml` 与外部案例目录，禁止整体删除安装目录或直接搬移 `.venv`：

1. 确认没有正在运行的 `repair` 进程；
2. 在下载目录核对压缩包：`sha256sum -c project-vuln-repair-<ver>.zip.sha256`，并临时解压至 `/tmp`；
3. 将安装目录下旧的受管目录（`repair_tool/`、`tests/`、`scripts/`、`docs/`、`cases/`）备份移出后，完整替换为新版目录与顶层项目文件，避免已删除源码残留；
4. 在原安装目录激活 `.venv` 后执行：
   ```bash
   python -m pip install -e '.[dev,symbolic]'
   python -m pip check
   python -c "import repair_tool; print(repair_tool.__version__, repair_tool.__file__)"
   python scripts/audit_package.py --check-docs --check-arch
   python -m pytest -q
   ```
   每个版本部署后执行一次全量 `pytest -q`；同版本内小修仅运行受影响模块测试。

本地构建与校验发布包：

```bash
python -B scripts/package.py
python -B scripts/package.py --check
```

## 7. 安全与共享边界

- **本地路径与凭据隔离**：`config.yaml`、密钥、Cookie、原始固件、解包 rootfs、第三方源码副本（`cases/**/source/`）、`.patched`/`.o` 产物、`*.html` 报告与 `repair-results/` 禁止入库、打包或外传；仅脱敏摘要与示例配置可分享。
- **不可信输入边界**：固件提取与 `intake` 不直接运行目标内核或挂载镜像；外部 `firmae`/`greenhouse`/`firmwell` 诊断仅作只读定位线索，不得直接授予候选验证结论；AI Agent 仅通过 16 个受控确定性工具交互，无权直接写宿主机文件或执行任意命令。

## 8. 常见问题排查

- **`repair doctor` 拒入**：工具对未注册的 runtime、架构、协议或 profile 拒绝静默降级。确认 `target` ELF 架构（如 ARM 支持 EABI5/EABI4/软浮点 OABI 小端与 AArch64 小端；hard-float 会被标记为 `registered: false`）与配置协议字段一致。
- **FastCGI / `pfrm2.0` 服务无法响应**：确认 `boot-plan` / `auto-profile.json` 已携带 `fastcgi.server` 或 `pfrm_lighttpd_launch_evidence` 及正确的 `library_path`（`/pfrm2.0/lib`）与 `runtime_dirs`，且 TeamF1 SQLite 默认库已正确初始化。
- **流式传输中断报 `infrastructure_failed`**：`ModelClient.ask_chat` 会对瞬时 HTTP 状态（`408/409/425/429/500/502/503/504`，排除 `code=1113`）、网络/超时/JSON 异常与缺失 `finish_reason` 执行有界指数退避重试，失败记录写入 `model-calls.json`。
