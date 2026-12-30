# 🫥 NoMount Suite

**对应用隐藏 root 模块：`/proc/mounts` 中不留任何痕迹。** 支持原厂 GKI 内核（5.10 至 6.18），也可编译进内核。

[![Release](https://img.shields.io/github/v/release/Bouteillepleine/NoMount-Suite?style=flat-square)](https://github.com/Bouteillepleine/NoMount-Suite/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/Bouteillepleine/NoMount-Suite/total?style=flat-square)](https://github.com/Bouteillepleine/NoMount-Suite/releases)
[![Stars](https://img.shields.io/github/stars/Bouteillepleine/NoMount-Suite?style=flat-square)](https://github.com/Bouteillepleine/NoMount-Suite/stargazers)
[![一加内核](https://img.shields.io/badge/%E4%B8%80%E5%8A%A0%E5%86%85%E6%A0%B8-bouteillepleine.github.io-0A7EA4?style=flat-square)](https://bouteillepleine.github.io/)

**[English](README.md)** | 简体中文

> 本页与英文 README 内容一致；如有出入，以英文版为准。

无需任何挂载即可加载 root 模块（包括 RRO 覆盖层）。不使用 `overlayfs`，也不使用 `tmpfs`：由内核引擎 **Prism** 重定向 VFS 查找，`/proc/mounts` 中不会出现任何挂载。本模块是一个元模块（metamodule）。

- 不需要按应用卸载挂载：任何应用都看不到挂载（一加 `my_*` 分区除外），隐藏列表中的应用读到的是原厂文件。
- 其他模块对文件的绑定挂载会被接管：改由引擎提供，再卸载原挂载。
- `nomount check` 在你的手机上实测应用能看到什么。无法执行的检查显示为 UNMEASURED，而不是 PASS。
- 开机循环保护在连续两次启动失败或 system_server 崩溃循环后自动停用 Suite，并记录原因。

不提供回退方案：没有引擎时不提供任何内容，也不会改用 OverlayFS 或 Magic Mount。

> [!NOTE]
> **测试版。** 欢迎反馈其他机型、管理器与特殊模块的使用情况。参见[反馈问题](#反馈问题)。

<table>
  <tr>
    <td align="center"><a href="https://github.com/Bouteillepleine/NoMount-Suite/blob/main/docs/screenshots/status.jpg"><img src="https://raw.githubusercontent.com/Bouteillepleine/NoMount-Suite/main/docs/screenshots/status.jpg" width="155" alt="Status"></a></td>
    <td align="center"><a href="https://github.com/Bouteillepleine/NoMount-Suite/blob/main/docs/screenshots/hiding.jpg"><img src="https://raw.githubusercontent.com/Bouteillepleine/NoMount-Suite/main/docs/screenshots/hiding.jpg" width="155" alt="Hiding"></a></td>
    <td align="center"><a href="https://github.com/Bouteillepleine/NoMount-Suite/blob/main/docs/screenshots/rules.jpg"><img src="https://raw.githubusercontent.com/Bouteillepleine/NoMount-Suite/main/docs/screenshots/rules.jpg" width="155" alt="Rules"></a></td>
    <td align="center"><a href="https://github.com/Bouteillepleine/NoMount-Suite/blob/main/docs/screenshots/diagnostics.jpg"><img src="https://raw.githubusercontent.com/Bouteillepleine/NoMount-Suite/main/docs/screenshots/diagnostics.jpg" width="155" alt="Checks"></a></td>
    <td align="center"><a href="https://github.com/Bouteillepleine/NoMount-Suite/blob/main/docs/screenshots/duckdetector.jpg"><img src="https://raw.githubusercontent.com/Bouteillepleine/NoMount-Suite/main/docs/screenshots/duckdetector.jpg" width="155" alt="Duck Detector"></a></td>
  </tr>
  <tr>
    <td align="center"><sub><b>状态 Status</b></sub></td>
    <td align="center"><sub><b>隐藏 Hiding</b></sub></td>
    <td align="center"><sub><b>规则 Rules</b></sub></td>
    <td align="center"><sub><b>检查 Checks</b></sub></td>
    <td align="center"><sub><b>Duck Detector</b></sub></td>
  </tr>
</table>

<sub>WebUI 截图由示例数据渲染（<code>scripts/webui-harness.py readme</code>）。Duck Detector 截图为 build 1119（2026-11-23），设备为一加 15，引擎编译进内核，Duck Detector 在隐藏列表中。它反映的是这台手机上整套 root 环境的结果，而不只是 Suite。</sub>

如果 NoMount Suite 在你的手机上运行良好，欢迎给本仓库点个 ⭐ Star，让更多人能找到它。推荐给朋友也很有帮助。谢谢！

## 安装

1. 删除其他元模块（Magic Mount、Hybrid Mount、meta-overlayfs、maxsteeel 的 NoMount）并重启：同一时间只能启用一个，安装程序遇到其他元模块会中止。
2. 从[最新 Release](https://github.com/Bouteillepleine/NoMount-Suite/releases/latest) 下载 `00_NoMount-Module`。一加 [`BakaSu`](https://github.com/Bouteillepleine/OnePlus-BakaSu_NMS/releases)、[`KsuNext`](https://github.com/Bouteillepleine/OnePlus-KsuNext_NMS/releases)、[`SukiSu`](https://github.com/Bouteillepleine/OnePlus-SukiSu_NMS/releases) 内核，或使用 [`hookless/`](hookless/) 自行编译且 `CONFIG_NOMOUNT=y` 的内核，直接使用内核自带的引擎；其他内核则在开机时以内核模块加载引擎（android12-5.10 至 android17-6.18），这需要 kprobes 和 kallsyms。原厂 GKI 内核两者都有，部分第三方内核会去掉。以后刷入内置 NoMount 的内核时无需重新安装：从那次开机起，Suite 就使用内核自带的引擎。内置了其他 NoMount（例如 maxsteeel 的）的内核无法运行本引擎。
3. 在管理器中刷入，查看安装日志的最后几行，然后重启。
4. 检查是否生效。在 WebUI 中，**状态**（Status）应显示 **运行中**（Active）和 **未发现问题**（Nothing found）。在 root shell 中：

   ```sh
   nomount check      # 期望：verdict: clean, 0 failed, 0 unmeasured
   ```

   在 KernelSU 和 APatch 上，首次启动后 `nomount` 已在 root 的 `PATH` 中。在 Magisk 上请使用完整路径：`/data/adb/modules/meta-nomount/bin/arm64-v8a/nomount`。

| 检查结果 | 含义 |
| :--- | :--- |
| `FAIL` | 有问题。先看这一行；如果它没指出你能自己解决的原因，请[反馈问题](#反馈问题)。 |
| `REBOOT` | 某项更改要到下次启动才完成。重启后再检查一次。 |
| `WARN` | 值得一看。这一行会说明发现了什么。如果这是你想要的，请在 WebUI 中点“我可以接受”，或运行 `nomount accept <id>`。 |
| `UNMEASURED` | 这项检查在本机无法执行。不算通过。 |
| `NOTE`、`N/A` | 仅供参考。 |

需要 arm64，以及 KernelSU（或其分支）、APatch 或 Magisk。KernelSU 和 APatch 需要支持元模块的版本。在 FinaSU 中，请将 **Folk Mount** 保持为“自动”。无需 SUSFS。更新方式相同，设置会保留。Magisk 没有 WebUI：模块的操作按钮可查看状态，并在自动停用后重新启用。

### 支持的内核

ZIP 为每个 GKI KMI 各附一个引擎模块。KMI 由 `uname -r` 中的 `androidNN` 和前两位版本号组成：`5.15.180-android13-8-…` 即 android13-5.15。

| KMI | `uname -r` 形如 | CI 加载测试 |
| :--- | :--- | :--- |
| android12-5.10 | `5.10.x-android12-…` | Google 官方 GKI 构建 |
| android13-5.10 | `5.10.x-android13-…` | Google 官方 GKI 构建 |
| android13-5.15 | `5.15.x-android13-…` | Google 官方 GKI 构建 |
| android14-5.15 | `5.15.x-android14-…` | Google 官方 GKI 构建 |
| android14-6.1 | `6.1.x-android14-…` | Google 官方 GKI 构建 |
| android15-6.6 | `6.6.x-android15-…` | Google 官方 GKI 构建 |
| android16-6.12 | `6.12.x-android16-…` | Google 官方 GKI 构建（第 5、6、7 代） |
| android17-6.18 | `6.18.x-android17-5-…`、`6.18.x-android17-6-…` | 两代的 Google 官方 GKI 构建 |

将引擎编译进内核的 [`hookless/`](hookless/) 补丁覆盖 4.9 至 6.18。

| | 编译进内核 | 引擎模块 |
| :--- | :--- | :--- |
| 需要 | 以 `CONFIG_NOMOUNT=y` 编译的内核 | kprobes 和 kallsyms |
| 引擎更新 | 刷入重新编译的内核 | 随 Suite 更新提供，重启后生效 |
| 是否显示为内核模块 | 否 | 否：加载后会从 `/proc/modules`、`/sys/module` 和 kallsyms 中移除自己 |
| maps 隐藏未覆盖 | 地址范围（见下文）；`hookless/` 构建不含任何隐藏 | 地址范围、`VmSize`/`statm` 统计、`map_files/` 条目、`smaps_rollup` |

maps 隐藏的是库的名称，不是它占用的内存。如果某个 root 库一直加载在应用中，该应用可以用 `mmap()` 测试自己 `maps` 中的空隙，发现其中一处已被占用，并读取其中的内容。

详情见 [`lkm/README.md`](lkm/README.md)（英文）。

## 对应用隐藏

模块文件以注入方式提供，不是挂载（一加 `my_*` 分区除外）。隐藏列表中的应用还会看到原厂文件。`my_*` 是真实挂载，隐藏列表不覆盖；在 KernelSU 上，由其 DenyList 按应用卸载。

- WebUI → **隐藏**（Hiding）：添加包名、通配符（`*.duckdetector`），或用 **对检测器隐藏**（Hide from detectors）添加 5 个检测器通配符。`nomount uid preset detectors` 会再加上 43 个已知检测应用。一条记录覆盖该应用在所有用户和工作资料中的实例。
- 从 Magic Mount 或 overlay 类元模块迁移？KernelSU 应用配置中的“卸载模块”在这里不起作用，需在 **Hiding → Apps set to “Umount modules” in KernelSU** 下选择 **跟随**（Follow，`nomount uid ksu on`）。KernelSU 的“默认卸载模块”开启时（这是它的默认设置），跟随会被拒绝，因为那会对几乎所有应用隐藏：请在 **隐藏** 中逐个添加应用，或先关闭该设置。
- Suite 只隐藏它自己提供的内容。root 管理器、Zygisk/LSPosed、属性和 SUSFS 层面的痕迹需要其他工具处理。

### 应用仍能发现 root，或无法正常使用

- **仍能发现 root：** 打开 WebUI → **隐藏**，点该应用下方的 **仍能发现 root？**（Still finds root?）。它会说明该应用还能看到什么、该怎么做，最常见的是重启该应用，或在 root 管理器中对它开启“卸载模块”。也可在 shell 中运行 `nomount why <包名>`。
- **隐藏后无法正常使用：** 点该应用那一行的眼睛图标，**显示到重启**（Show until reboot），该应用会重新看到模块文件。如果这样就正常了，说明它需要其中某个文件：把它移出列表，或把该文件加入 **始终可见**（Always visible）。
- NoMount 不隐藏 root 管理器应用、Zygisk、被修改的属性或已解锁的 bootloader，也不能修复 Play Integrity。

## 暂停

在 **检查 → 开机循环保护 → 暂停**（Pause）中操作，或运行 `nomount guard pause`，然后重启。重启前一切照常，此时点 **恢复** 即可取消；重启后不提供也不隐藏任何内容，被隐藏的应用会失去保护。点 **恢复**（Resume）或运行 `nomount guard resume`，再重启一次即可恢复。

## 卡开机时

1. 再让它启动两次。连续两次启动未完成时，第三次启动会自动停用 NoMount，不注入任何内容。刚安装、更新或重新启用之后，一次启动失败就足够。同一次启动内 system_server 崩溃循环（启动完成前启动四次）也会立即停用。内核未内置引擎时，加载引擎模块也计入这次启动，加载时内核崩溃同样会触发停用。如果安装程序自己的测试加载导致手机崩溃，下次启动会直接处于停用状态。
2. **音量减**键是 root 管理器自带的安全模式，会关闭所有模块。在 KernelSU 和 APatch 上，开机早期连按三次；在 Magisk 上，按住 3 秒。KernelSU 的 late-load 模式没有安全模式。
3. 如果 adb 可用且有 root，手动停用：

   ```sh
   adb shell su -c 'mkdir -p /data/adb/nomount; touch /data/adb/nomount/disabled'
   ```

4. 在能读取 /data 的 Recovery（TWRP、OrangeFox）终端中执行同样的 `mkdir` 和 `touch`。一加原厂 Recovery 无法读取 /data。

### 自动停用之后

重新启用前不会注入任何内容。`nomount guard status` 显示停用原因，完整记录在 `/data/adb/nomount/incident.log`，请先复制保存（WebUI：**检查 → 复制故障记录**，Checks → Copy incident）。然后重新启用并重启：在 **检查 → 开机循环保护**（Checks → Bootloop guard）中操作，或使用操作按钮（点一次查看原因，15 秒内再点一次重新启用），或在 root shell 中执行：

```sh
nomount guard rearm
```

如果有模块在上次正常开机之后新安装或更新过，**开机循环保护** 卡片会列出它，并提供 **关闭** 按钮（Turn off）。它会关闭该模块、重新启用保护，并提示你重启。该模块不一定是原因；如果那次开机也失败，Suite 会再次停用。要重新开启该模块，请使用 root 管理器。如果 Suite 或内核也有变化、内核在 Suite 自己的引擎中崩溃，或更新没有改变版本号（versionCode），则不会列出模块。在 root shell 中：

```sh
nomount guard suspects
nomount guard rearm --turn-off <id>
```

重新启用会把启动计数设为 1，而不是 0。如果问题确实出在 Suite，再失败一次启动就会再次停用；顺利完成的启动会像以前一样清零计数。也可以在 adb 或 Recovery 中手动执行：

```sh
echo 1 > /data/adb/nomount/bootcount && rm /data/adb/nomount/disabled
```

如果事故记录显示内核在加载引擎模块时崩溃，请在重新启用前执行 `echo 0 > /data/adb/nomount/lkm-bl`。模块随后只用 kprobe 加载，不修补调用点。删除该文件即可恢复。

## 限制

- **没有回退方案。** 没有引擎时不提供任何内容。此时安装程序最后会显示“INSTALLED BUT INACTIVE”。
- **一个隐藏列表覆盖全部内容。** 没有可保存的“按模块指定应用”列表。要停止提供某个模块，在管理器中关闭它，然后在 **状态** 中点 **重新加载**（Reload）；它在 `my_*` 上的文件要等重启后才撤下。如果想让模块保持启用（它的脚本照常运行）但不由 Suite 提供，选择 **规则 → 模块 → 更改 → 不提供**，或运行 `nomount module skip <id>`，然后重新加载。如果它会自行挂载文件，还要运行 `nomount module leave <id>` 并重启。`nomount module list` 显示该列表，它保存在 `/data/adb/nomount/blocklist`。
- **自行挂载文件的模块。** Suite 会接管这类挂载，这可能让需要修改该文件的应用失效，例如使用 hosts 模块的 AdAway。为它选择 **不接管它的挂载**，或运行 `nomount module leave <id>`，然后重启。要让所有模块的挂载都不被接管，关闭 **规则 → 其他模块的挂载 → 接管其他模块的挂载**，或运行 `nomount module takeover off`。钩子框架（Zygisk、LSPosed）始终不接管，因为接管会破坏它们。检测工具可以看到未接管的挂载。
- **两个模块提供同一文件。** 如果一个模块自带某个文件，另一个模块又在上面挂载自己的副本，则提供自带的文件，并卸载该挂载。要改用挂载的副本，请为自带文件的模块选择 **不提供**，然后重启。
- **两个模块提供同一个文件。** 由 ID 排序靠后的模块提供；一个模块提供的文件优先于另一个模块对它的删除。`nomount check` 会把每处冲突列为“target claimed twice”，`nomount plan` 中标为 `COLLIDED`。
- **KernelSU 的开机时间限制。** KernelSU 3.3.1 及以后版本给 post-fs-data 和 post-mount 脚本合计 35 秒，之后继续开机。挂载流程本身无论用多久都会等它完成，但用时计入这 35 秒，所以挂载流程较慢时，接管其他模块脚本挂载的那一步可能在应用启动后才完成。`/data/adb/nomount/boot.log` 每行都带时间戳，可据此查看用时。在 KernelSU 的 late-load 模式下，该流程在开机后才运行，应用会在任何内容提供之前启动。Suite 目前还不能检测这两种情况。
- **Magisk。** 除非模块带有 `skip_mount` 文件（Suite 同样会跳过这类模块），Magisk 会在应用启动前自行挂载每个模块的文件。这些是真实挂载。开机后 Suite 会接管能接管的部分，剩余的显示在 **状态 → 真实挂载**（Status → Real mounts）。尚未在 Magisk 手机上测试。

## 常用命令

WebUI 可完成全部操作。Shell 中：`nomount check`、`reload`、`uid block <包名>`、`whiteout add <路径>`、`export`，其余见 `nomount --help`。

- `nomount explain <路径> [--as <包名>]` 说明某个路径为何被提供或未被提供，以及该应用看到的内容。
- WebUI 中的 **检查 → 备份**（Backup）把你的设置（隐藏列表、隐藏路径、跳过列表）保存为一个仅 root 可读的文件。卸载 Suite 会删除它，想保留请先点 **复制到 Download**（Copy to Download）。**恢复备份**（Restore）会先显示将要更改的内容，再写入。
- 在 Shell 中用 `nomount config export|import <文件>` 也可以。该文件列出了你对其隐藏的应用，请勿公开。
- `plan`、`uid list` 和 `explain` 支持 `--json`。
- 退出码：1 出错或检查失败，2 不干净（`check --strict`、`verify` 漂移），3 部分完成，4 报告未保存，5 被守护暂停。

### 进阶

只对指定应用隐藏某一条规则，而不是对所有应用：

```sh
nomount vfs add --uid-excluded com.google.android.gms /rom/path /data/adb/...
```

条目可以是包名、通配符或 appid，用逗号分隔。一个 appid 覆盖该应用在所有用户（包括工作资料）中的实例。要以同样方式隐藏**被接管的 APK**，把这些应用写入 `/data/adb/nomount/apkscope`，每行一个。文件不存在即关闭，这是默认状态。

这样添加的规则只保留到下次重启：不会写入磁盘。需要每次开机都生效的内容，请做成模块。

## 反馈问题

**检查 → 反馈问题**（Checks → Report a problem）会在 Download 中保存一个 zip。把它附到 [bug report](https://github.com/Bouteillepleine/NoMount-Suite/issues/new?template=bug_report.md) 中，然后用同一页面上的按钮删除它。不会自动发送任何内容。应用名称、已隐藏应用的 uid、序列号和账户名称会被移除；你没有对其隐藏的系统应用仍可能出现，报告也会显示你使用哪些模块，所以请先查看内容。在 root shell 中：`nomount export --report`。

各版本的改动见 [CHANGELOG](CHANGELOG.md)（英文）。

## 卸载或更换

在管理器中移除并重启。这次启动会卸载 Suite 自己的绑定挂载，清空引擎规则，并删除 `/data/adb/nomount`（包括隐藏列表）。其他模块保持安装。要换用其他元模块，在这次重启之后再安装。

## 自行构建

```sh
cargo test && ANDROID_NDK_HOME=/path/to/ndk scripts/package.sh --build --lite
```

这会构建不含引擎模块的 ZIP（用于内置 NoMount 的内核），版本号标为下一个补丁版本；`Cargo.toml`、`Cargo.lock` 和 `module.prop` 会在之后恢复原样。不加 `--lite` 时，`package.sh` 要求 CI `build.yaml` 产出的九个 `module/lkm/nomount-*.ko` 都在，否则中止；发布构建（`--version vX.Y.Z`）还需要 `module/bin/ko-loader-arm64`。

## 许可与致谢

GPL-3.0，见 [LICENSE](LICENSE)。基于 **[maxsteeel/nomount](https://github.com/maxsteeel/nomount)** 重写。感谢 [HymoFS](https://github.com/Anatdx/HymoFS)、[A7mdwassa](https://github.com/A7mdwassa)、[ZQZCC](https://github.com/ZQZCC)、[backslashxx](https://github.com/backslashxx)、[KernelSU](https://github.com/tiann/KernelSU)、SukiSU-Ultra、[SUSFS](https://gitlab.com/simonpunk/susfs4ksu) 以及每一位测试者。

> [!WARNING]
> 修改内核可能导致设备变砖或数据丢失，风险自负。
