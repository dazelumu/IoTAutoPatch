# 自动设备接入（Auto Profile Onboarding）设计

## 目标与定位

针对未提前内置适配代码的常规固件，用户无需手写 Python supervisor。通过将配置 `firmware.adapter` 设为 `auto` 并运行 `repair rehost`，控制器按统一状态机完成提取、物化、静态启动规划、数据化 profile 生成、受控启动试验与就绪检查：

```text
firmware
  -> rehost-selected (shrs -> firmae -> greenhouse -> firmwell)
  -> rootfs-materialized
  -> boot-plan-inferred (candidate-only)
  -> auto-profile-draft
  -> boot-trial-verified (<= 3 candidates)
  -> auto-profile-verified (auto-profile.json)
  -> case.generated.yaml -> doctor-ready
```

自动路径始终遵循**静态线索不直接授权运行**的铁律：任何模型选择、路径启发或配置推断都必须在隔离会话内通过实际启动与 HTTP readiness 验证，并绑定固件与目标 ELF SHA256 后，才能持久化为 `verified` 状态并放行给 `repair doctor`。

## 1. BootPlan 静态推断（`firmware/profiles/boot_plan.py`）

`infer_boot_plan()` 在不执行镜像脚本的前提下对物化后的 rootfs 执行有界扫描，生成严格标记为 `candidate-only` 的启动候选：

- **常驻 HTTP 服务扫描**：识别 `sbin/httpd`、`usr/sbin/httpd`、`sbin/lighttpd`、`usr/sbin/lighttpd`、`bin/lighttpd`、`sbin/nginx`、`usr/sbin/uhttpd` 与独立轻量 daemon（如 `bin/alphapd`）。
- **lighttpd 与 FastCGI / CGI 映射**：解析厂商 `lighttpd.conf` 中的端口、docroot、模块目录、`fastcgi.server`（`bin-path`）与 `cgi.assign`；存在 `mod_fastcgi`/`mod_cgi`/`mod_scgi` 时构建受控运行时配置（剥离 TLS、关闭 IPv6 双栈、消除重复 socket 块并重定向运行时目录到私有 `/tmp`），避免退回仅静态服务的最小配置；同时收集指向目标 CGI 的 in-rootfs 符号链接别名（`cgi_aliases`）。
- **httpd 内置 `runcgi` 映射**：扫描二进制与 `cgi-bin/<prefix>/` 目录结构，自动绑定每请求 CGI 子进程路径。
- **init 启动与目录依赖**：扫描常见 `etc/init.d/*` 提取 `-m` 模块参数与跨行 `mkdir -p` 运行时目录（如 `/var/log`、`/var/lock`、`/var/tmp`、`/run`）。

输出覆盖四类启动模式：`direct-daemon`、`daemon-with-config`、`init-then-daemon` 与 `per-request-cgi`。

## 2. 纯数据 Auto Profile 模型（`auto_profile_schema.py`）

自动 profile 完全以数据载体（`schema: "auto-device-profile-v1"`）描述，绝不在运行期动态生成或修改 Python 源码：

- 绑定 `firmware_sha256`、`rootfs` / `target` / `process_target` SHA256 与所属 `rehost` run ID；
- 记录 `runtime`（`native-proot-mips32be` / `mips32le`）、`architecture`、`lifecycle`、`supervisor_template`、`launch.argv`、`port`、`readiness_path` 与 `supervisor_config`；
- 当多个高分候选接近时可调用受限模型复核（仅允许在 BootPlan 既定候选集中挑选并检验 schema），模型无权自行构造目标路径或 shell 参数。

## 3. 受控 Boot Trial 与通用 Supervisor

### Boot Trial 门禁（`firmware/profiles/auto_profile.py`）

控制器按置信度最多筛选 3 个符合已注册架构与 HTTP 协议能力的候选依次隔离试验：
- 校验 ELF 可执行性与架构合法性；
- 经 `GenericDaemonSupervisor` 启动守护进程（或 FastCGI 服务栈），观测端口监听、HTTP readiness（含对不被 `fastcgi.map-extensions` 拦截的静态路径自适应探测）与进程存活身份；
- 对失败案例记录机器可分类诊断原因（`target_missing`、`architecture_unsupported`、`config_missing`、`dependency_missing`、`nvram_missing`、`port_bind_failed`、`http_no_response`、`target_crashed_before_ready`）并彻底清理后尝试下一项；
- 任一候选通过验证后，原子更新 `auto-profile.json` 为 `verified` 并写入 `verification` 证据，不再执行其余候选。也可通过 `repair boot-trial` 单独重试 draft 或复验已有 profile。

### 通用 Supervisor 运行时（`generic_daemon.py` / `daemon_runtime.py`）

内置专属 Python supervisor（如 `profiles/dlink/`）仅作为历史兼容保留；新接入固件优先通过 `GenericDaemonSupervisor` 承载三类统一生命周期：
- `resident-daemon`：常驻主程序及加载的 DSO（替换与重启时重新拉起 daemon）；
- `per-request-cgi`：常驻前端按请求 `execve` CGI 子进程（通过内置日志配置机制捕获 CGI 退出信号与 QEMU 寄存器上下文，并自动补齐 FHS 运行时目录）；
- `cgi_fastcgi_resident`：在检测到 lighttpd `fastcgi.server` + `bin-path` 时，确保替换二进制或回滚基线后自动重建 FastCGI 常驻 worker。

## 4. `repair rehost` 级联与独立验证范围

在 `adapter: auto` 模式下，`repair rehost` 将 `triage`、`intake`、`BootPlan` 与 `Boot Trial` 串联为一个有界级联单元：某一后端仅完成导出但未能通过 `intake` 或 `Boot Trial` 时，保留当前诊断记录并自动流转至下一后端，直至任一后端产出 `ready_for_repair_run`；总控状态汇总于 `<output-root>/auto-rehost-workflow.json`。

该自动接入链已在 DAP-1620（`sbin/lighttpd` 与加载 DSO `lib/mod_graph_auth.so`）、DCS-5020L（独立 daemon `bin/alphapd`）、DCS-960L（`hnap_service`）、DIR-865L（`htdocs/cgibin`）及 DCS-935L（内置 `runcgi` 映射 `setconf.cgi`）上完成从零适配到真实闭环修复及独立验证的全过程。尚未支持私有 NVRAM IPC 强依赖、非 MIPS32 架构及非 HTTP 协议的自动装配。
