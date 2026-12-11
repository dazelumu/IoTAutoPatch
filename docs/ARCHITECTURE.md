# Project Vuln Repair 架构说明 (0.3.4)

## 定位与原则

本系统是确定性漏洞修复控制器，而非模型外壳脚本。控制器掌控固件接入、隔离重托管、证据采集、请求编码、补丁交叉编译与植入、功能/漏洞验证及事务回滚；大模型只在受限只读查询会话中分析 ELF 并输出结构化提案，无权直接修改文件系统、构造任意网络报文或裁定候选是否通过。

## 顶层工作流

1. **接入与物化（`triage` / `intake` / `rehost`）**：按 SHRS → FirmAE → Greenhouse → Firmwell 固定顺序尝试提取，绑定原始固件 SHA256，校验导出报告并安全物化有界私有 rootfs。
2. **环境准入（`doctor`）**：校验模型配置、Linux namespace 能力、已注册 runtime、架构后端、协议驱动、设备 profile 与 `checks` 定义。任一项未注册即拒绝启动。
3. **基线复现（`reproduce`）**：启动隔离会话并运行固定功能检查与声明式 PoC，确认基线在正常请求下存活、在触发请求下稳定产出可归因致命退出或预声明 marker 文件。
4. **受控定位（`localize`）**：模型通过只读 ELF 查询原语调查静态数据流与调用点，必要时结合控制器动态覆盖与 runtime sink 差分探针收敛候选，最后必须在当前会话内调用 `register_patch_site` 注册目标位点。
5. **测试生成（`generate-tests`）**：模型生成经控制器校验的 public 与 holdout 测试集，并在未打补丁基线上验证预期 Oracle。
6. **修复轮次与多维验证（`repair_rounds` / `verify`）**：控制器将提案编译为 freestanding C 植入体并写入目标私有副本，部署后依次执行固定检查、PoC 重放、生成测试、补丁结构不变量校验、等价类与共现参数探测及无重启连续稳定性校验。
7. **回滚与独立复验（`finalize` / `repair verify`）**：强制回滚基线确认原故障可稳定复现，再重新部署候选做全量二次确认，并支持脱离模型离线执行 `repair verify`。

## 证据与身份模型

控制器将每一次运行的关键状态绑定到可审计工件：
- **静态身份**：原始固件 SHA256、物化后目标 ELF（或加载的 DSO）SHA256、PoC 与固定检查字节摘要。
- **进程身份**：活动目标进程 PID、启动时间戳、`cmdline`、`exe`/映射路径与 ELF SHA256，防止 PID 复用或子进程退出误归因。
- **故障语义**：崩溃类漏洞仅认可绑定到当前目标身份的非自愿致命信号（`SIGSEGV`、`SIGABRT`、`SIGBUS`、`SIGILL`、`SIGFPE`），排除 `SIGTERM`/`SIGKILL`；命令注入类漏洞仅认可预声明 guest 绝对路径空文件 `marker` 的差分生成，不以 HTTP 状态码作为判断依据；per-request CGI 崩溃由会话级 QEMU wrapper 从退出记录与 `cgi-<pid>.qemu.log` 恢复。
- **变更身份**：baseline / candidate / rollback 三阶段的二进制 SHA256 转换链与部署审计日志。

## 物化与安全边界

`repair_tool.firmware.intake` 从不直接挂载镜像或执行固件内脚本，而是以有界复制和静态审计构建私有工作区：
- 限制文件条目数、总字节数、符号链接深度及重托管注入清单上限；
- 拒绝设备节点、UNIX socket、setuid/setgid 文件及逃逸出 rootfs 的符号链接；
- 规范化指向 guest 绝对路径的符号链接（基于 `link.parent` 计算相对路径）；
- 输出独立的 `case.generated.yaml`，仅记录案例对全局 `triage` 配置的显式覆盖项。

## 设备接入分层

设备特定启动细节下沉至 `firmware/profiles/`，核心会话控制与运行时保持通用：

| 分层 | 路径 | 职责 |
|---|---|---|
| 会话与隔离 | `firmware/session/` | Linux namespace、进程与 listener 身份校验、安全目录清理、私有 HTTP Unix socket 隧道 |
| 运行时装载 | `firmware/runtimes/` | `native-proot-mips32be` 与 `native-proot-mips32le` 对应的 ELF LOAD 解析与 QEMU 日志适配 |
| 设备 Profile | `firmware/profiles/` | 封闭内置兼容 profile、通用 `GenericDaemonSupervisor`（常驻 daemon / `per-request-cgi` / FastCGI）及本地 verified auto profile |
| 启动推断 | `firmware/profiles/boot_plan.py` | 只读扫描 rootfs 服务程序、init 脚本、`runcgi` 前缀表、lighttpd 配置与 CGI 符号链接别名 |

当 `firmware.adapter: auto` 时，`repair rehost` 基于 `BootPlan` 生成 `auto-device-profile-v1` 草案并执行最多 3 个候选的受控 Boot Trial；仅当启动与 HTTP readiness 验证通过且绑定目标身份后，才持久化为案例本地 `auto-profile.json`。

## 能力注册表与编排拆分

### 封闭能力注册表
1. **权威运行时**：`native-proot-mips32be`、`native-proot-mips32le`，在独立 user/net/pid/mount namespace 中运行 PRoot + QEMU user（支持自动探测并使用构建好的未对齐访存 `qemu-user`）。
2. **接入与诊断后端**：`shrs`（内置加密固件本地提取）、`firmae`、`greenhouse`、`firmwell`。外部分析仅作 diagnostic-only 输入，不直接授权 `validated_candidate`。
3. **架构后端（`arch/`）**：`mips32be` 与 `mips32le`（o32 ABI），支持规范 `lw $t9, off($gp); nop; jalr $t9` 与 GCC PIC split `move $t9, $rX; jalr $t9` 调用重定向、空洞植入、追加 `PT_LOAD` 段（含 64 KiB 页隔离）及 `ET_DYN` DSO 首 RX 段尾植入。
4. **封闭协议驱动（`firmware/protocol.py`）**：
   - `http-ascii-get-head-port80`：有界 ASCII GET/HEAD（含长 URI `PATH`）
   - `http-ascii-auth-form-multi-step-port80`：受限表单 POST、Cookie/HTML 字段捕获与多步流程
   - `http-ascii-hnap-soapaction-port80`：80 端口 `POST /HNAP1`（`/HNAP1/`）+ 有界 XML body + `SOAPAction`
   - `http-ascii-hnap-session-port80`：支持 `/HNAP1/Login` challenge-response 与 HMAC-MD5 `HNAP_AUTH`
   - `http-ascii-soap-multi-port`：显式端口的 SOAP POST 与查询参数组合

所有线级编码（URL 编码、`Content-Length`、Cookie 注入、`SOAPAction` 引号选项）均由协议驱动确定性构造，模型与操作者均不可注入原始 HTTP 报文字节流。

### 编排架构与静态门禁

`firmware/loop.py`（`FirmwareWorkflow`）作为顶层工作流门面，通过组合 9 个无环单向 Mixin 驱动各阶段状态机：`capacity_planner`、`site_probes`、`coverage`、`coverage_gates`、`source_boundary`、`localize_seed`、`localize_stage`、`repair_proposals`、`repair_stage`。

仓库通过 [tests/test_architecture_guards.py](../tests/test_architecture_guards.py) 与 `scripts/audit_package.py --check-arch` 强制执行四项静态门禁：
1. 全包零运行时循环依赖（Tarjan SCC 检测，覆盖函数内延迟导入）；
2. 零跨模块私有符号导入（`from ... import _xxx`）；
3. 严格单向分层依赖（`workflow.py` 与 `firmware/loop.py` 互斥，所有下层/Mixin 模块禁止反向导入 `firmware/loop.py`）；
4. 单文件规模不超过 2,000 行，`firmware/loop.py` 受 `LOOP_MAX_LINES = 1850` 棘轮阈值约束。

## 模型循环与多维候选验收

- **只读查询与差分探针**：所有定位查询受字节预算和阶段超时约束；流式 SSE 仅在 chunk JSON 损坏并落盘现场证据后允许同参数重试一次。多候选取向的命令注入场景通过 runtime sink differential probe 确认实际阻断效果，通信/认证失败记为 `inconclusive`。
- **补丁正确性验证门禁**：通过基础固定检查、PoC 重放和生成测试的候选，仍需接受：
  1. **结构不变量校验（`verify_patch_invariants`）**：验证基线/候选字节变更、ELF32 MIPS 头结构与植入边界；
  2. **等价类与变异验证（`equivalence_cases.py` + `equivalence.py`）**：自动推导攻击类（含边界长度、内容变换、编码变换、`PATH`、超长 XML 标签、扩展命令注入绕过）、反过杀语义正常样本与同请求共现参数探测；崩溃输入经前缀二分 + ddmin 两遍最小化并在重启基线后精确归因；
  3. **连续稳定性校验（`run_stability_check`）**：无重启连续执行 `3` 轮健康检查并校验目标 SHA256。

## 扩展边界与不支持范围

新增固件类别必须具备完整的多维证据链与真实 `validated_candidate` 闭环验证，严禁仅因架构或文件相似而放行。当前明确不支持：ARM32 / AArch64 / x86 架构、HTTPS、multipart 文件上传、任意自定义 header/body、原始非 HTTP TCP/UDP 服务、堆溢出/UAF/整数溢出漏洞闭环，以及物理硬件实机验收。
