# 文档说明

本目录集中维护 Project Vuln Repair 的使用、设计与能力文档。系统实际支持范围以当前版本的封闭注册表和 [已验证固件清单](SUPPORTED_FIRMWARE.md) 为准。

## 文档清单

| 文档 | 用途 |
|---|---|
| [操作手册](OPERATIONS.md) | 环境安装、配置示例、固件接入、结果判读、原路径升级、安全边界与排障 |
| [技术架构](ARCHITECTURE.md) | 端到端控制流、架构与运行时分层、自动接入、修复规划、验证机制及安全不变量 |
| [模块与开发规范](MODULES.md) | 包结构地图、公共接口、静态门禁、开发测试流程与 CLI 退出码表 |
| [已验证固件与演进规划](SUPPORTED_FIRMWARE.md) | 24 个已验证闭环清单、阴性门禁、能力边界及后续拓展路线 |
| [变更记录](CHANGELOG.md) | 各版本功能演进与实测收口摘要 |

相关外部入口：
- 项目总览与快速开始见 [项目 README](../README.md)
- 案例归档目录与脱敏规范见 [案例索引](../cases/README.md)
- 历史复验账本见 [验证记录](../VALIDATION.md)
- 静态规模与公共文档审计产物保存在 `docs/audit/`（由 `scripts/audit_package.py --write` 自动生成）

## 维护约定

1. 命令与配置示例统一使用 `/path/to/...`、`<case.yaml>` 等占位符，不写入本机绝对路径、用户名、API key 或 Cookie；
2. 明确区分单元测试、集成测试、真实模型闭环与独立 `repair verify`；
3. 新增闭环记录须绑定可执行目标、候选 SHA256 与 run ID，不以泛化结论替代实测依据。
