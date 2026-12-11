# 贡献指南

欢迎为 Project Vuln Repair 提交源码改进、测试、文档或案例卡片。所有变更均须遵守仓库架构边界，并在提交说明中写明实际执行过的验证范围、平台环境与未验证限制。

## 开发环境

推荐且完整支持的验证环境为 **Ubuntu 24.04**（WSL 2 或独立 Linux 虚拟机）：

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip build-essential cmake clang llvm strace unzip qemu-user proot util-linux iproute2
git clone <repository-url>
cd project-vuln-repair
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
```

Windows 环境仅能运行纯 Python 单元测试；涉及 POSIX 文件锁、Unix socket、PRoot/QEMU、交叉编译和实时固件仿真的测试必须在 Linux 中运行。

## 代码组织与规范

- **公共基础层**置于 `repair_tool/` 顶层模块（`config.py`、`credentials.py`、`errors.py`、`paths.py`、`storage.py`、`model.py`、`contracts.py`）。
- **关注点分层**：设备启动与服务管理归于 `firmware/profiles/`；架构解析、指令编码与编译归于 `arch/`；线级请求校验与编码归于 `firmware/protocol.py`；验证维度与案例生成分离于 `equivalence_cases.py`、`equivalence.py` 与 `verify.py`。
- **禁止反向耦合**：编排阶段按职责分布于 `firmware/loop.py` 及其 9 个无环 Mixin 中，禁止向 `loop.py` 回流具体实现，禁止任何下层模块反向导入 `loop.py`，禁止跨模块 `_xxx` 私有导入或引入新的运行时循环依赖。
- **文档与函数规模**：所有公开类、函数与方法必须配备类型注解及 docstring；严禁新增超过 2,000 行的 Python 模块，`firmware/loop.py` 受 `<= 1850` 行棘轮约束。
- **避免重复逻辑**：修改前先核对既有辅助接口，遵循单一事实源，避免在多处复制配置示例或分支特判。

## 测试与审计

日常开发按影响面执行定向测试与静态门禁检查，不必在每次小改后触发全量回归或高成本真实模型调用：

```bash
python scripts/audit_package.py --check-docs --check-arch
python -m pytest tests/test_architecture_guards.py tests/test_docs.py -q
python -m pytest tests/test_firmware_equivalence.py tests/test_firmware_implant.py -q
```

涉及发布清单、配置文档或模块索引变动时，额外执行：

```bash
python -m pytest tests/test_packaging.py tests/test_package_contents.py tests/test_config_validation.py -q
```

仅在版本打包并原路径部署至固定安装目录后，于 `.venv` 中执行一次全量回归 `python -m pytest -q`。

## 提交前检查清单

- [ ] 修改文件通过 `python -m py_compile` 且 `git diff --check` 无空白或冲突标记；
- [ ] `python scripts/audit_package.py --write --check-docs --check-arch`（修改代码结构后同步刷新 `package-audit.json`）与 `tests/test_architecture_guards.py` 全绿；
- [ ] `tests/test_docs.py`、`tests/test_packaging.py`、`tests/test_package_contents.py` 与受影响模块定向测试全部通过；
- [ ] 未提交本机绝对路径、用户名、`config.yaml`、API key、原始固件、rootfs、`.patched`/`.o` 构建产物或完整模型原始响应；
- [ ] 所有能力描述与案例数据严格匹配 [已验证固件清单](SUPPORTED_FIRMWARE.md)，不擅自修改 [验证账本](../VALIDATION.md) 已有历史条目。

## 案例卡与 PR 规范

新增已验证案例应按 [案例规范](../cases/README.md) 归档于 `cases/<brand>/<model-version>/<cve>/`，仅保留可分享声明式 PoC、`config/*.example.yaml`、修复 C 源码及脱敏 JSON 摘要。PR 说明应明确列出：修改动机、关键实现、实测命令与环境、跳过原因以及已知未验证边界。
