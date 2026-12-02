# 自动设备接入（Auto Profile Onboarding）设计

## 目标

输入固件包和漏洞验收材料后，工具自动完成：

1. FirmAE → Greenhouse → Firmwell rehost；
2. rootfs 物化；
3. 启动计划推断；
4. 数据化设备 profile 草案生成，并按静态置信度保留最多 3 个候选；
5. 依次执行受控启动试验，失败即回滚并保留报告，成功即把该草案升级为 verified；
6. `repair doctor`；
7. 显式执行 `repair run`。

用户不需要为新固件手写 profile，也不需要在工具外手工配置设备启动方式。

## 设计原则

内置 profile registry 保留“已验证设备兼容路径”，不再作为所有新固件的入口门禁。`firmware.adapter: auto` 会从 BootPlan 生成候选、执行 Boot Trial，并把成功候选持久化为案例本地 verified profile。静态候选、模型建议和用户提示都不能跳过运行时验证。

当前自动路径支持已注册 MIPS32 BE/LE、80 端口 HTTP 和常驻 daemon；未注册架构或协议仍会在能力门禁处显式拒绝。

## 分层状态机

```text
firmware
  → rehost-selected
  → rootfs-materialized
  → boot-plan-inferred
  → boot-trial-verified
  → auto-profile-verified
  → doctor-ready
  → repair-run-authorized
```

每一步输出独立报告。任何一步失败，后续步骤不得继续；报告必须给出具体失败类别和证据。

## 1. BootPlan 静态推断

`infer_boot_plan()` 扫描物化后的 rootfs，生成候选目标和启动线索。现有实现已经是只读、有界、候选性质的，但需要增强：

- 支持 `sbin/lighttpd`、`usr/sbin/lighttpd`、`etc/lighttpd/lighttpd.conf`；
- 解析 lighttpd/nginx/uhttpd/httpd 配置中的端口、document root、module 目录；
- 扫描 init 脚本中的服务启动命令和参数；
- 记录目标 ELF 身份和 SHA256；
- 输出 `direct-daemon`、`daemon-with-config`、`init-then-daemon`、`per-request-cgi` 四类 launch mode；
- 保持 candidate-only，不允许静态推断直接授权运行。

当前实现已覆盖 `sbin/httpd`、`usr/sbin/httpd`、`sbin/lighttpd`、`usr/sbin/lighttpd`、`usr/sbin/nginx` 和 `usr/sbin/uhttpd` 的候选扫描；lighttpd 支持从常见配置路径提取端口并生成 foreground daemon argv。

## 2. Auto Profile Draft

新增自动 profile 草案层，输出纯数据，不生成 Python 代码：

```json
{
  "schema": "auto-device-profile-draft-v1",
  "runtime": "native-proot-mips32le",
  "architecture": "mips32le",
  "target": "sbin/lighttpd",
  "target_sha256": "...",
  "lifecycle": "resident-daemon",
  "supervisor_template": "generic-http-daemon",
  "launch": {
    "argv": ["/sbin/lighttpd", "-f", "/etc/lighttpd/lighttpd.conf", "-D"],
    "port": 80,
    "readiness_path": "/"
  },
  "evidence": []
}
```

规则引擎优先使用本地证据。只有多个候选相近或配置解释不清时，才请求模型复核。

当前实现输出 `auto-device-profile-v1` 纯数据 artifact，不生成或修改 Python 代码。
控制器按置信度排序，只允许最多 3 个已注册 MIPS32 BE/LE、HTTP 80 端口、常驻 daemon 形态的候选进入启动试验。候选必须来自 BootPlan，模型或用户提示不能凭空添加目标。lighttpd 候选使用 supervisor 生成的最小 `/tmp/lighttpd.conf`，显式 `select` event handler，不执行厂商 init 脚本，也不信任厂商配置。

## 3. 模型复核，不授权

模型只接收 BootPlan、配置摘要、init 摘要和字符串线索，输出结构化候选选择：

- 选择目标；
- 选择 launch mode；
- 解释参数来源；
- 标注风险；
- 建议 readiness path。

模型不得输出任意 shell、绝对宿主路径、Docker 参数或未在候选集中的目标。控制器验证模型输出，任何字段不能通过 schema 或证据绑定就拒绝。

## 4. 受控 Boot Trial

控制器在隔离 session 中按候选计划启动服务，验证：

- 目标存在且为 ELF；
- 架构在已注册 runtime 能力内；
- 启动参数来自 rootfs 内证据；
- 端口监听出现；
- HTTP readiness 可观测；
- 目标身份稳定；
- 崩溃/退出有归因；
- 试验后回滚。

每个候选独立输出 `work/boot-trial/candidate-XX/boot-trial.json`，失败后完全停止该 session，再尝试下一项；某个候选得到 HTTP readiness 后立即停止并把该候选的 draft 原子升级为 verified。顶层 `work/boot-trial.json` 使用 `boot-trial-selection-v1`，记录每个候选的路径、状态、失败原因和报告位置。全部失败时返回 `adaptation_required`，不会生成可运行 case。

失败分类至少包括：

- `target_missing`
- `architecture_unsupported`
- `config_missing`
- `dependency_missing`
- `nvram_missing`
- `port_bind_failed`
- `http_no_response`
- `target_crashed_before_ready`

## 5. 通用 Supervisor 模板

设备专属 Python supervisor 只作为已验证设备的兼容实现。新设备优先使用数据化模板：

- `generic-resident-http-daemon`：常驻 HTTP 服务；
- `generic-per-request-cgi`：每请求 CGI；
- `generic-init-then-daemon`：受限 init 后启动服务。

模板读取 profile 中的 argv、config、port、readiness 和生命周期参数。当前实现的第一阶段是 `generic-resident-http-daemon`，覆盖 lighttpd/httpd/nginx/uhttpd 这类常驻 HTTP 服务；GO-RT 的 per-request CGI 继续使用既有已验证 profile。只有遇到私有 NVRAM backend、私有 IPC 或厂商特殊启动语义时，才允许新增代码型 profile。

## 6. Auto Profile 持久化

验证成功后写入案例本地 profile artifact：

```text
<case-root>/auto-profile.json
```

artifact 必须绑定：

- firmware SHA256；
- rootfs/target SHA256；
- rehost run；
- boot trial；
- readiness 证据；
- runtime/architecture/protocol；
- profile artifact 自身 SHA256。

第一版 artifact 绑定 firmware SHA、target SHA 和 rehost run，并把成功的 boot trial 存入 `verification`。后续版本可增加 artifact 自身哈希字段，但旧 artifact 读取路径保持兼容。

未完成 boot trial 的 draft 不能被 doctor 或 repair 使用。`repair rehost` 在同一隔离流程中执行 Boot Trial，成功后原子地把 draft 升级为 `verified`，再生成 case；失败则保留 draft 和试验报告，报告具体失败类别。不能全局永久信任未经运行时验证的 profile。

## 7. Registry 演进

`resolve_profile()` 变为三层解析：

1. 内置已验证 profile；
2. 案例本地 `auto-profile.json`；
3. 可选的本地 verified profile cache。

所有来源都返回同一 `DeviceProfile` 契约。内置 profile 保持兼容；自动 profile 必须带来源和验证状态。

## 8. 接入 `repair rehost`

`repair rehost` 在 `adapter: auto` 下把“后端诊断成功 + 自动 intake/boot trial 成功”作为同一级联尝试。某个后端诊断成功但自动 profile 或 Boot Trial 失败时，保留该次 intake 报告并继续尝试下一后端；只有某后端同时完成：

```text
diagnostics_generated
  → intake_ready
  → verified auto profile
```

才停止级联。三者都不能完成时，输出目录根部的 `auto-rehost-workflow.json` 汇总每个后端的 triage/intake 状态和失败原因。无论选中的后端是 FirmAE、Greenhouse 还是 Firmwell，成功路径都自动继续：

```text
infer boot plan
  → generate draft
  → optional model review
  → boot trial
  → persist auto profile
  → generate case
  → repair doctor
```

成功状态为 `ready_for_repair_run`。自动 profile、boot plan、boot trial 和生成的 case 位于同一输出目录，并以 target SHA、firmware SHA 和 rehost run ID 绑定。不会自动调用模型修复；`repair run` 仍由用户显式执行。

失败也必须落盘最终报告：后端 launcher 抛出受控错误或普通异常时记录为该后端 attempt 并继续级联；intake/Boot Trial 异常同样保留证据；doctor 异常会把已生成的 workflow 报告更新为 `doctor_not_ready`。CLI 未输出 JSON 前的未知准备错误至少会写出 `infrastructure_failed` 版本，不留下只有子目录没有最终报告的输出。

FirmAE 路径同样支持 `firmware.adapter: auto`：先物化 transformed image，再推断 BootPlan，不要求模板预先写 target。旧的 DIR-825 和 GO-RT 内置 profile 输入不变，继续按原 target/profile 校验。

`repair boot-trial --profile <auto-profile.json> --rootfs <rootfs> --output <new-dir>` 用于重试一个 draft 或复验一个 verified profile。它只执行受控启动和 HTTP readiness，不读取模型凭据，也不生成 case。

## 9. 安全边界

- 自动化不降低验证强度；
- 静态候选不能启动权威修复；
- 模型不能授权运行；
- 原始固件和 rootfs 不可变；
- 每次试验使用副本；
- 失败原因必须机器可分类；
- `validated_candidate` 仍只能来自已注册权威 runtime；
- rehost 后端仍是 diagnostic-only。

## 10. DCS-5020L 独立 daemon 验收目标

DCS-5020L A1 1.15b12 把 auto profile 从 lighttpd 进程 + DSO 场景扩展到
独立轻量 web daemon：

| 项 | 结果 |
|---|---|
| 目标 | FirmAE 物化 rootfs 中的 `bin/alphapd` |
| 架构 / runtime | `mips32le` / `native-proot-mips32le` |
| Boot Trial | verified auto profile 绑定 daemon、80 端口 readiness 和身份检查 |
| CVE / 输入 | CVE-2019-10999，认证 GET `WEPEncryption` 查询参数渲染 |
| run | `20261118-212916-c82bbbec` |
| run / verify | `validated_candidate` / `verified` |

该样本证明数据化 auto profile 可以接入独立 daemon，不证明任意 daemon 或服务类型
已经支持。新目标仍必须完整通过 Boot Trial、doctor、PoC、fresh site、候选验证和
独立 verify。

## 11. DAP-1620 首个验收目标

DAP-1620 作为自动接入的第一个真实样本：

1. 三后端 rehost 任一成功；
2. 自动识别 `sbin/lighttpd` 或配置指向的服务；
3. 自动生成 generic daemon profile；
4. Boot Trial 得到 HTTP readiness；
5. doctor `ready`；
6. PoC baseline 复现；
7. 用户批准后执行 `repair run`。

2026-11-12 当前进展：Greenhouse 导出已自动物化为 MIPS32LE rootfs，自动识别 `sbin/lighttpd`，受控 Boot Trial 观察到 HTTP 404 readiness，auto profile 升级为 `verified`，生成的 case 通过 doctor `ready`。手动 PoC boundary 已确认长度 80 Bus error、长度 104 SIGSEGV；一次用户批准的真实 GLM run 已执行但失败，失败分析确认的 PHDR 追加、`?uid=` 源头别名和无效定位终态缺陷已在源码修复，待部署后复测。

若 lighttpd 实际依赖私有 NVRAM/backend，系统应报告缺失依赖和候选修复方式，而不是要求用户手写整份 profile。
