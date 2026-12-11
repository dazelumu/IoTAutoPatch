# 文档索引

阅读文档时，系统能力请以当前版本实际注册的后端及 [已验证固件清单](SUPPORTED_FIRMWARE.md) 为准，不将历史单样本结果推广为通用设备支持。

## 推荐阅读顺序

1. [项目 README](../README.md)：项目定位、Ubuntu 快速开始、能力边界与常用命令
2. [操作手册](OPERATIONS.md)：环境依赖、配置模板、固件接入、结果判读、原路径升级与排障
3. [技术设计](DESIGN.md)：端到端机制、只读调查与数据流、编译植入与多维补丁正确性验证设计
4. [架构说明](ARCHITECTURE.md)：控制器分层模型、能力注册表、安全边界与扩展门禁
5. [模块说明与接口](MODULES.md)：包内分层地图、公共接口、静态架构门禁与 CLI 退出码表
6. [自动设备接入设计](AUTO_PROFILE_ONBOARDING.md)：BootPlan、Boot Trial 与 `auto-device-profile-v1` 状态机
7. [修复规划设计](REPAIR_PLANNING.md)：Source–Copy–Sink–Capacity 图、Repair IR、性质探针与事务授权
8. [已验证固件清单](SUPPORTED_FIRMWARE.md)：真实闭环组合、0.3.4 强化验证矩阵与未验证边界
9. [案例规范](../cases/README.md)：案例卡、PoC 与脱敏摘要归档规范

## 文档职责划分

| 文档 | 面向读者 | 维护约定 |
|---|---|---|
| `../README.md` | 新用户与操作者 | 保留项目入口、快速安装、真实能力摘要与导航 |
| `OPERATIONS.md` | 操作者 | 维护可复制命令、已校验 YAML 示例、升级流程与故障排查 |
| `DESIGN.md` | 核心开发者 | 阐述重托管、数据流恢复、二进制植入与等价类验证设计机制 |
| `ARCHITECTURE.md` | 核心开发者 | 维护控制流阶段、分层边界、证据身份与新能力准入规范 |
| `MODULES.md` | 维护者 | 维护模块职责索引、架构门禁规则与受测 CLI 退出码表 |
| `AUTO_PROFILE_ONBOARDING.md` | 运行时/profile 开发者 | 定义 BootPlan 推断、Boot Trial 与纯数据 auto profile 契约 |
| `REPAIR_PLANNING.md` | 修复规划开发者 | 定义 Repair Graph、Repair IR、性质探针与源边界/多点事务规划 |
| `SUPPORTED_FIRMWARE.md` | 所有读者 | 仅记录通过完整闭环与独立 `repair verify` 的固件/CVE 组合 |
| `DATASET_TEST_PLAN.md` | 研究与评测人员 | 跟踪 60 固件参考数据集测试进度与阻塞分类 |
| `ROADMAP.md` | 维护者与合作方 | 严格区分已验证能力、已实现基础与远期规划目标 |
| `../cases/README.md` | 实验归档者 | 规范可分享案例卡目录结构与二进制/隐私排除边界 |
| `audit/iteration-debt.md` | 架构审查者 | 基于 `audit_package.py` 记录重构验收指标与剩余架构权衡 |
| `CONTRIBUTING.md` | 贡献者 | 明确 Linux 开发环境、定向测试与提交前门禁检查 |
| `SECURITY.md` | 用户与安全审计 | 说明沙箱边界、模型外发风险控制与安全不变量 |
| `CHANGELOG.md` / `releases/*.md` | 发布复核者 | 记录版本变更与发布验收结论；历史发布文件保持只读 |
| `../VALIDATION.md` | 审计者 | 实测验收账本；新结论只前置或追加，不篡改历史记录 |

## 编写规则

- 不写入本机绝对路径、用户名、API key、Cookie 或未脱敏模型原始响应；命令示例统一使用 `/path/to/...`、`<case.yaml>` 占位符。
- 严格区分"单元测试"、"定向集成测试"、"真实模型闭环"与"独立 `repair verify`"。
- 所有成功声明必须绑定固件/目标/候选 SHA256 与 run ID，避免使用模糊的完成断言替代具体证据。
