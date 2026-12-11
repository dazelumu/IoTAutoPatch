# 安全策略

Project Vuln Repair 会在受控环境中加载执行第三方固件、调用本地容器/提取工具并按配置请求外部模型 API。使用或扩展本工具前，请核查以下安全边界与不变量。

## 支持范围与漏洞报告

安全修复仅针对当前发布版本（见 [README](../README.md) 与 [CHANGELOG](CHANGELOG.md)）。如发现沙箱隔离绕过、原始输入被修改、凭据泄漏或错误验证放行等问题，请私下反馈维护者，避免在公开 issue、PR 或案例文档中暴露未脱敏利用细节。提交报告时请附带：软件版本、操作系统、脱敏后的配置结构、复现步骤及是否涉及外部模型数据发送。

## 信任边界与隔离控制

### 1. 不可信输入处理
原始固件镜像、外部诊断报告（FirmAE / Greenhouse / Firmwell）、第三方 PoC 脚本与大模型响应均视为不可信输入。控制器仅只读读取原始输入计算 SHA256，并在独立私有副本或受控临时会话目录中运行，绝不原地修改用户原始固件或目标工程。

### 2. 运行时进程与网络隔离
当前权威运行时 `native-proot-mips32be` 与 `native-proot-mips32le` 通过独立 Linux user/net/pid/mount namespace、PRoot、QEMU user、会话私有 HTTP Unix socket 隧道与文件锁隔离被测服务。该机制用于工程可控重托管，不等同于硬件虚拟化隔离；分析来源不明的恶意固件时仍应置于独立快照虚拟机并限制外网权限。

### 3. 受控外部提取后端与物化审计
- **显式参数**：外部后端通过固定 wrapper 与显式 argv 列表调用，不使用 shell 字符串拼接。
- **副本隔离与完整性**：外部工具仅接触专用 work 副本并执行调用前后双向 SHA256 校验，发现副本篡改即拒绝导入。
- **容器边界**：FirmAE wrapper 禁止 `run/-r` 模式；Greenhouse 与 Firmwell 容器只挂载专用输入副本，严禁挂载源码目录、模型配置或历史结果，捕获输出统一限幅为 16 MiB。
- **有界静态物化**：`firmware/intake.py` 在不挂载、不执行映像内脚本的前提下复制文件，拒绝设备节点、UNIX socket、setuid/setgid 权限位及越界符号链接。

### 4. 模型外发与凭据保护
执行 `repair run` 会将 ELF 片段、反汇编上下文、PoC 摘要和探针结果发送至配置的 OpenAI 兼容服务端。操作者运行前须确认具备合法外发授权；交互式路线 A 向导在首次调用模型前强制要求手动输入大写 `YES` 确认。API key 通过未被 Git 追踪的本地 `config.yaml` 或 `model.api_key_env` 指定的环境变量经 `repair_tool.credentials.model_secret()` 读取，所有落盘报告、异常链与控制台摘要均经 `redact` / `redact_data` 脱敏。

## 核心安全不变量

- 未注册 runtime、架构、协议或设备 profile 时，`repair doctor` 必须显式拒绝；
- 定位阶段必须在本会话内新鲜完成 `register_patch_site` 注册并通过字节与证据校验；
- 候选补丁启动前崩溃禁止借用基线重试掩盖，必须按实失败归档；
- 回滚基线失败或回滚后无法重新触发原漏洞时，立即中止并报 `rollback_failed` 或 `infrastructure_failed`；
- 未完成模型生成 POST 不自动重放；命令注入仅认可声明式 guest 空文件 `marker` 差分，禁止将 HTTP 状态码当作注入凭证；
- 清理告警必须写入 `cleanup.json`，仅当确认不影响验证结论时才可标为 `verified_with_cleanup_warnings`。

## 高安全敏感模块

改动以下路径时必须附带针对边界校验、失败分诊、回滚或脱敏的定向单元测试：
- `repair_tool/firmware/session/`
- `repair_tool/firmware/runtime.py`、`repair_tool/firmware/protocol.py`、`repair_tool/firmware/capabilities.py`
- `repair_tool/firmware/intake.py`、`repair_tool/firmware/triage*.py`
- `repair_tool/arch/`、`repair_tool/firmware/implant.py`
- `repair_tool/firmware/equivalence*.py`、`repair_tool/firmware/verify.py`
- `repair_tool/credentials.py`、`repair_tool/model.py`、`repair_tool/paths.py`
