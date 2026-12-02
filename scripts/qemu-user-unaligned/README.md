# qemu-user 未对齐访存模拟补丁

Linux 内核会模拟 MIPS 用户态的未对齐 load/store，并在下一条指令继续执行。
qemu-user 默认不模拟，而是抛 `AdEL`/`AdES`，客户进程看到的是 `SIGBUS`
（`BUS_ADRALN`）。一些厂商固件的二进制依赖内核的这种模拟，在 qemu-user
下会在动态加载阶段就崩溃，在真机上却正常。

这里是对 qemu 8.2.2 `linux-user` 的一处改动：让 MIPS R2 的普通 load/store
使用 qemu 已经为 MIPS R6 / Loongson3A 实现的 `MO_UNALN` 慢路径。系统模式
不受影响。

## 构建

```bash
bash scripts/qemu-user-unaligned/build.sh            # 装到 ~/tools/qemu-user-unaligned
bash scripts/qemu-user-unaligned/build.sh /other/dir # 或指定目录
```

脚本只编译 `mipsel-linux-user` 和 `mips-linux-user` 两个目标，静态链接，
不往系统里安装任何东西。源码、构建树、meson/ninja 的私有 venv 和产物都
在目标目录下。需要 `curl`、`gcc`、`python3`、`patch`、`setuptools`。

## 启用

supervisor 默认在 `~/tools/qemu-user-unaligned` 找补丁版 qemu，找到就用，
找不到回退到系统 qemu。也可以显式指定，三者优先级从高到低：

```yaml
repair:
  firmware_qemu_user_dir: /path/to/qemu-user-unaligned
```

```bash
export REPAIR_QEMU_USER_DIR=/path/to/qemu-user-unaligned
```

## 验证

supervisor 每次启动会话时运行一个几条指令的汇编探针（一次故意未对齐的
字写入和读回），把结果写进会话报告的 `runtime_compatibility`：

```json
{"unaligned_access": {"status": "emulated", "returncode": 0}}
```

`emulated` 表示模拟生效；`sigbus` 表示当前 qemu 不模拟。报告里同时记录
实际使用的 qemu 路径、来源（`configured_dir` / `system`）和 SHA-256。

二进制不进 Git；这个目录里只有补丁和构建脚本。
