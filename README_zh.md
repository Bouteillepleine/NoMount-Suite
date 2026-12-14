# 🫥 NoMount Suite

**对应用隐藏 root 模块：`/proc/mounts` 中不留任何痕迹。** 支持原厂 GKI 内核（5.10 至 6.18），也可编译进内核。

[![Release](https://img.shields.io/github/v/release/Bouteillepleine/NoMount-Suite?style=flat-square)](https://github.com/Bouteillepleine/NoMount-Suite/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/Bouteillepleine/NoMount-Suite/total?style=flat-square)](https://github.com/Bouteillepleine/NoMount-Suite/releases)
[![Stars](https://img.shields.io/github/stars/Bouteillepleine/NoMount-Suite?style=flat-square)](https://github.com/Bouteillepleine/NoMount-Suite/stargazers)

**[English](README.md)** | 简体中文

> 本页仅为简要说明。命令、规则作用范围与自行构建等完整内容，以 [英文 README](README.md) 为准。

无需任何挂载即可加载 root 模块（包括 RRO 覆盖层）。不使用 `overlayfs`，也不使用 `tmpfs`：由内核引擎 **Prism** 重定向 VFS 查找，`/proc/mounts` 中不会出现任何挂载。本模块是一个元模块（metamodule）。

> [!NOTE]
> **测试版。** 欢迎反馈其他机型、管理器与特殊模块的使用情况。`nomount export` 可生成诊断包，隐藏列表会被脱敏。

## 安装

1. 删除其他元模块（Magic Mount、Hybrid Mount、meta-overlayfs、maxsteeel 的 NoMount）并重启：同一时间只能启用一个，安装程序遇到其他元模块会中止。
2. 从[最新 Release](https://github.com/Bouteillepleine/NoMount-Suite/releases/latest) 中选择**一个** ZIP：

| 你的内核 | ZIP |
| :--- | :--- |
| 一加 [`BakaSu`](https://github.com/Bouteillepleine/OnePlus-BakaSu_NMS/releases)、[`KsuNext`](https://github.com/Bouteillepleine/OnePlus-KsuNext_NMS/releases)、[`SukiSu`](https://github.com/Bouteillepleine/OnePlus-SukiSu_NMS/releases) _NMS 内核，或使用 [`hookless/`](hookless/) 自行编译且 `CONFIG_NOMOUNT=y` 的内核 | `00_NoMount-Module` |
| 其他内核，或不确定 | `01_NoMount-Module-LKM`：开机时以内核模块加载引擎（android12-5.10 至 android17-6.18）；内核自带引擎时直接使用内核的 |

   `01_` ZIP 需要 kprobes 和 kallsyms。原厂 GKI 内核两者都有，部分第三方内核会去掉。
3. 在管理器中刷入，查看安装日志的最后几行，然后重启。重启后在 root shell 中检查：

```sh
alias nomount=/data/adb/modules/meta-nomount/bin/arm64-v8a/nomount
nomount check      # 期望：verdict: clean, 0 failed, 0 unmeasured
```

需要 arm64，以及 KernelSU（或其分支）或 Magisk。无需 SUSFS。更新方式相同，设置会保留。Magisk 没有 WebUI：模块的操作按钮可查看状态，并在自动停用后重新启用。

### 支持的内核

`01_` ZIP 为每个 GKI KMI 各附一个引擎模块。KMI 由 `uname -r` 中的 `androidNN` 和前两位版本号组成：`5.15.180-android13-8-…` 即 android13-5.15。

| KMI | `uname -r` 形如 | CI 加载测试 |
| :--- | :--- | :--- |
| android12-5.10 | `5.10.x-android12-…` | Google 官方 GKI 构建 |
| android13-5.10 | `5.10.x-android13-…` | Google 官方 GKI 构建 |
| android13-5.15 | `5.15.x-android13-…` | Google 官方 GKI 构建 |
| android14-5.15 | `5.15.x-android14-…` | Google 官方 GKI 构建 |
| android14-6.1 | `6.1.x-android14-…` | Google 官方 GKI 构建 |
| android15-6.6 | `6.6.x-android15-…` | Google 官方 GKI 构建 |
| android16-6.12 | `6.12.x-android16-…` | Google 官方 GKI 构建 |
| android17-6.18 | `6.18.x-android17-…` | 源码构建（尚无 GKI 发布） |

`00_` ZIP 不含模块。将引擎编译进内核的 [`hookless/`](hookless/) 补丁覆盖 4.9 至 6.18。

## 对应用隐藏

模块文件以注入方式提供，不是挂载（一加 `my_*` 分区除外）。隐藏列表中的应用还会看到原厂文件。`my_*` 是真实挂载，隐藏列表不覆盖；在 KernelSU 上，由其 DenyList 按应用卸载。

- WebUI → **Hiding**：添加包名、通配符（`*.duckdetector`），或用 **Add detector globs** 添加 5 个检测器通配符。`nomount uid preset detectors` 会再加上 43 个已知检测应用。一条记录覆盖该应用在所有用户和工作资料中的实例。
- 从 Magic Mount 或 overlay 类元模块迁移？KernelSU 应用配置中的“卸载模块”在这里不起作用，需选择 **Hiding → KernelSU DenyList → Follow**（`nomount uid ksu on`）。
- Suite 只隐藏它自己提供的内容。root 管理器、Zygisk/LSPosed、属性和 SUSFS 层面的痕迹需要其他工具处理。

## 卡开机时

1. 再让它启动两次。连续两次启动未完成时，第三次启动会自动停用 NoMount，不注入任何内容。同一次启动内 system_server 崩溃循环（启动完成前启动四次）也会立即停用。使用 `01_` ZIP 时，加载引擎模块也计入这次启动，加载时内核崩溃同样会触发停用。
2. 如果 adb 可用且有 root，手动停用：

   ```sh
   adb shell su -c 'mkdir -p /data/adb/nomount; touch /data/adb/nomount/disabled'
   ```

3. 在能读取 /data 的 Recovery（TWRP、OrangeFox）终端中执行同样的 `mkdir` 和 `touch`。一加原厂 Recovery 无法读取 /data。

### 自动停用之后

重新启用前不会注入任何内容。`nomount guard status` 显示停用原因，完整记录在 `/data/adb/nomount/incident.log`（WebUI：**Checks → Copy incident**），请先复制保存。然后在 **Checks → Bootloop guard** 重新启用，或使用操作按钮（Magisk：点一次查看原因，15 秒内再点一次重新启用），或在 root shell 中执行以下命令，然后重启：

```sh
nomount guard rearm
```

## 常用命令

WebUI 可完成全部操作。Shell 中：`nomount check`、`reload`、`uid block <包名>`、`whiteout add <路径>`、`export`，其余见 `nomount --help`。反馈问题时，请粘贴 **Checks → Copy report** 复制的内容。

## 许可与致谢

GPL-3.0，见 [LICENSE](LICENSE)。基于 **[maxsteeel/nomount](https://github.com/maxsteeel/nomount)** 重写。感谢 [HymoFS](https://github.com/Anatdx/HymoFS)、[A7mdwassa](https://github.com/A7mdwassa)、[ZQZCC](https://github.com/ZQZCC)、[backslashxx](https://github.com/backslashxx)、[KernelSU](https://github.com/tiann/KernelSU)、SukiSU-Ultra、[SUSFS](https://gitlab.com/simonpunk/susfs4ksu) 以及每一位测试者。

> [!WARNING]
> 修改内核可能导致设备变砖或数据丢失，风险自负。
