# Project Vuln Repair 操作手册 (0.3.4)

本手册面向 Ubuntu Linux 操作者，按生命周期覆盖依赖安装、配置、固件接入、运行、多维验证结果判读、原路径升级、打包及排障。文档示例均使用 `/path/to/...`、`<case.yaml>` 占位符，严禁将本机真实路径、用户名或凭据写入版本库。

## 1. 安装

### 1.1 系统依赖

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip build-essential cmake clang llvm strace unzip qemu-user proot util-linux iproute2
```

固件链路依赖 `clang` 支持 `--target=mips-linux-gnu` / `mipsel-linux-gnu` 以及系统 `qemu-mips` / `qemu-mipsel`。对于需要内核未对齐访存模拟的固件，可按 §1.3 构建专用 `qemu-user-unaligned`。

### 1.2 安装发布包

固定安装路径为 `~/tools/project-vuln-repair/`，禁止将版本号写入安装目录名。

```bash
cd /path/to/release-download
sha256sum -c project-vuln-repair-0.3.4.zip.sha256

mkdir -p ~/tools
unzip project-vuln-repair-0.3.4.zip -d ~/tools
cd ~/tools/project-vuln-repair

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
python -m pip check
python -c 'import repair_tool; print(repair_tool.__version__)'
```

版本检查输出必须为 `0.3.4`。

### 1.3 可选：构建未对齐访存版 `qemu-user`

部分固件二进制依赖 Linux 内核模拟未对齐 MIPS load/store。可使用源码配方构建私有静态用户态模拟器（产物装于 `~/tools/qemu-user-unaligned`，不入库）：

```bash
cd ~/tools/project-vuln-repair
bash scripts/qemu-user-unaligned/build.sh
```

构建后默认由 supervisor 自动探测，也可在全局 `config.yaml` 中配置 `repair.firmware_qemu_user_dir` 或设置环境变量 `REPAIR_QEMU_USER_DIR`。

## 2. 配置

### 2.1 配置层级与路径约定

| 来源 | 是否入库 | 用途 |
|---|---|---|
| 安装目录 `config.yaml` | 否 | 全局默认模型端点、`triage` 后端与固件控制上限 |
| 案例目录 `case.yaml` | 视情况（不含密钥） | 单个固件案例的 rootfs、target、PoC、checks 与输出目录 |
| 接入模板 `intake.yaml` | 模板可入库 | 原始固件接入配置，将 `firmware.rootfs` 置为 `null` |
| 环境变量 | 否 | 提供 `model.api_key_env` 所命名变量的密钥取值 |

相对路径一律以**声明该字段的 YAML 所在目录**为基准。密钥不得写入任何会被提交或打包的文件。

### 2.2 全局模型与 `triage` 配置示例

在安装目录下创建 `config.yaml`：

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
  # 内置本地解密提取器，按需配置 enabled 与 required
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

导入模型密钥（控制器通过 `repair_tool.credentials.model_secret()` 优先读取非空 `model.api_key`，否则按 `model.api_key_env` 指定的变量名读取环境变量）：

```bash
read -r -s REPAIR_API_KEY
export REPAIR_API_KEY
```

### 2.3 已物化 rootfs 案例配置

```yaml
firmware:
  mode: true
  adapter: dir825   # 兼容别名；新固件可设为 auto 由 rehost 生成 verified profile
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

### 2.4 接入模板与正确性验证微调

制作原始固件接入模板时，将 `firmware.rootfs` 置为 `null` 并交由 `repair rehost` 生成 `case.generated.yaml`。`equivalence_validation` 默认全部启用，一般无需手填；如需调整变异预算或容差，可在 `firmware` 下声明：

```yaml
equivalence_validation:
  enabled: true
  length_tolerance: 0.10
  baseline_repeats: 3
  mutation_budget_seconds: 300
  mutation_max_requests: 200
  mutation_batch_size: 20
```

### 2.5 受限多步表单 / 命令注入配置示例

多步登录、字段捕获与命令注入案例需声明支持多步执行的协议及预定义 `marker` 路径：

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

协议驱动确定性生成表单编码与 `Content-Length`；命令注入触发步骤必须声明预定义的 guest 绝对路径空文件 `marker` 与 `expect: marker_created`。

## 3. 固件接入与运行

### 3.1 一键自动接入（`repair rehost`）

控制器按 `shrs` → `firmae` → `greenhouse` → `firmwell` 固定顺序尝试接入，自动完成安全物化、BootPlan 推断、Boot Trial 验证以及 `doctor` 检查（全程不触发模型修复）：

```bash
repair rehost \
  --config /path/to/intake.yaml \
  --firmware /path/to/firmware.bin \
  --brand <firmware-brand> \
  --output-root /path/to/new-generated-case
```

总控报告写入 `<output-root>/auto-rehost-workflow.json`。确认输出 `ready_for_repair_run` 后执行：

```bash
repair doctor --config /path/to/new-generated-case/case.generated.yaml
repair run --config /path/to/new-generated-case/case.generated.yaml
```

### 3.2 分步显式接入

```bash
repair boot-plan --rootfs /absolute/path/to/rootfs --target sbin/httpd
repair triage --config /path/to/intake.yaml --backend auto --firmware /path/to/firmware.bin --brand dlink --service sbin/httpd
repair intake \
  --config /path/to/intake.yaml \
  --triage-run /absolute/path/to/triage-results/<run-id> \
  --output-root /absolute/path/to/new-generated-case
```

### 3.3 交互式路线 A 向导

```bash
cd ~/tools/project-vuln-repair
source .venv/bin/activate
python scripts/firmae_route_a_wizard.py \
  --config /path/to/intake.yaml \
  --firmware /path/to/firmware.bin \
  --brand dlink \
  --output-root /path/to/new-generated-case
```

常用快捷键：`1`–`7` 单步执行、`d` 诊断 run、`s` 查看状态、`n`/回车执行下一步、`q` 退出。第 5 步涉及真实模型调用，需手动输入大写 `YES` 授权。

## 4. 受控外部 Wrapper 安装

外部后端均通过显式 argv 参数与双向 SHA256 校验执行，工作区严格隔离：

- **FirmAE**（root wrapper，禁用 `run/-r`）：`sudo bash scripts/install_firmae_root_wrapper.sh`
- **Firmwell**（固定 `firmwell:local` 镜像）：`sudo bash scripts/install_firmwell_wrapper.sh`
- **Greenhouse**（固定 `greenhouse:usenix-eval-jul2023` 镜像）：`sudo bash scripts/install_greenhouse_wrapper.sh`

执行 `sudo` 安装脚本前须先审阅脚本内容，核实本地路径配置一致。

## 5. 结果判读与多维验证工件

| 终态 / 状态 | 含义 | 处理建议 |
|---|---|---|
| `validated_candidate` | 在隔离环境中通过固定检查、PoC 重放、生成测试、不变量、等价类、连续稳定性、回滚与重部署复验 | 使用 `repair inspect` 与 `repair verify` 归档复验 |
| `verified_with_cleanup_warnings` | 独立重部署验证全通过，但会话清理时残留权限警告 | 检查 `cleanup.json`，按需清理 `host-rootfs` 残余 |
| `infrastructure_failed` | runtime、容器、HTTP 隧道、超时或基础环境失败 | 排查 `session-report.json` 与传输日志 |
| `reproduction_failed` | 基线未能稳定复现声明的致命信号或 `marker` 差分 | 核对 PoC 计划、协议、目标进程与状态前置步骤 |
| `localization_failed` | 当前会话未完成有效新鲜 `register_patch_site` | 检查查询预算、数据流事实或探针报告 |
| `contract_information_required` | 模型定位或测试 JSON 未满足输出契约 | 查看契约拒收原因并检查输入模板 |
| `rounds_exhausted` | 修复轮次耗尽仍无候选通过多维验证 | 查阅每轮 `equivalence-report.json` 与回归/失败详情 |
| `rollback_failed` | 无法将目标二进制安全恢复为基线字节 | 立即停止后续操作并核对目标与磁盘校验和 |

### 多维验证工件字段速查

- **`verification/<id>/redeploy/equivalence/equivalence-report.json`**：
  - `status`：`passed`（全部可用维通过）、`skipped_incomplete_evidence`（部分静态证据缺失但已运行其余维度）、`validation_failed_equivalence`（命中补丁过窄）、`validation_failed_regression`（引入功能回归或新崩溃）。
  - `coverage_tier`：`full`（全维度执行并通过）、`partial`（已执行攻击与变异，仅缺如 `argument_flow_empty` 等静态跨字段迁移线索）、`skipped`（缺少核心提取条件未运行）。
  - `normal_oracle_quality`：`strong`（非空状态/内容差异可比对）、`weak_empty_body`（基线正常响应体为空）、`unanswerable`（基线在正常控制变体上自身异常或无应答）。
  - `co_occurring_probes`：对同一请求其余未补全参数的旁路探测结果，与候选独有回归明确区分。
- **`verification/<id>/redeploy/candidate-verification.json`**：
  - `invariants`：包含 `passed`、`elf_checked`、`baseline_sha256`、`candidate_sha256` 与 `implant_count`。
  - `stability`：包含 `passed`、`executed`（默认 `3` 轮无重启）、`latencies_ms` 与 `median_ms`。

离线查看与复验（不消耗模型 token）：

```bash
repair inspect --run /path/to/repair-results/<run-id>
repair verify --run /path/to/repair-results/<run-id>
```

## 6. 原路径升级与打包

### 升级 `~/tools/project-vuln-repair/`

更新已部署环境时保留 `.venv/`、`config.yaml` 与外部案例目录，禁止直接整体删除安装目录或搬移虚拟环境：

1. 确认无运行中的 `repair` 或向导任务；
2. 校验发布包：`sha256sum -c project-vuln-repair-<ver>.zip.sha256`，并解压至 `/tmp` 临时目录；
3. 将原有受管目录（`repair_tool/`、`tests/`、`scripts/`、`docs/`、`cases/`）移至外部临时备份后，以新版本完整替换上述目录及顶层项目文件，消除历史删改遗留；
4. 在 `~/tools/project-vuln-repair/` 激活 `.venv` 后执行：
   ```bash
   python -m pip install -e '.[dev]'
   python -m pip check
   python -c 'import repair_tool; print(repair_tool.__version__, repair_tool.__file__)'
   python scripts/audit_package.py --check-docs --check-arch
   python -m pytest -q
   ```
   每个版本在部署后执行一次全量回归即可；日常小修仅运行受影响模块的定向测试。

### 构建与校验发布包

```bash
python scripts/package.py
python scripts/package.py --check
```

## 7. 隐私与共享检查

- 确认分享或提交内容中不含本地 `config.yaml`、API key、Cookie 或完整模型原文响应；
- 禁止入库原始固件、rootfs、`.patched` 二进制、`.o` 目标文件、`*.html` 报告或 `repair-results/`；
- 文档及归档 JSON 中禁止出现个人电脑路径与用户名。

## 8. 常见问题排查

- **`repair doctor` 拒绝启动**：未注册 runtime、架构、协议或 profile 不可绕过，需检查配置字段或扩展对应后端与测试。
- **FastCGI 目标修复看似无效**：确认 `firmware` 配置或 `boot-plan` 已正确识别 `fastcgi.server` + `bin-path`，触发 `cgi_fastcgi_resident` 在替换/回滚时自动重建 daemon。
- **流式 SSE 传输报 `infrastructure_failed`**：控制器仅在 chunk JSON 损坏且落盘 `transport-failure-*/` 现场后允许同参数重试一次；未完成生成请求不会盲目重放。
- **`verified_with_cleanup_warnings`**：多为 PRoot 内部 `host-rootfs` 文件权限导致普通用户清理提示，验证结论本身不受影响。
