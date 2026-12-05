# 🫥 NoMount Suite

**Hide root modules from apps: nothing in `/proc/mounts`.** Works on stock GKI
kernels (5.10 to 6.18) or built into a kernel.

[![Release](https://img.shields.io/github/v/release/Bouteillepleine/NoMount-Suite?style=flat-square)](https://github.com/Bouteillepleine/NoMount-Suite/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/Bouteillepleine/NoMount-Suite/total?style=flat-square)](https://github.com/Bouteillepleine/NoMount-Suite/releases)
[![Stars](https://img.shields.io/github/stars/Bouteillepleine/NoMount-Suite?style=flat-square)](https://github.com/Bouteillepleine/NoMount-Suite/stargazers)

**English** | [简体中文](README_zh.md)

Loads root modules without mounting anything, RRO overlays included. No
`overlayfs`, no `tmpfs`: the **Prism** kernel engine redirects VFS lookups, so
nothing shows up in `/proc/mounts`. It is a metamodule.

> **Beta.** Reports from other phones, managers and odd modules move it to
> stable. `nomount export` builds the bundle, hide list redacted.

<table>
  <tr>
    <td align="center"><a href="https://github.com/Bouteillepleine/NoMount-Suite/blob/main/docs/screenshots/status.jpg"><img src="https://raw.githubusercontent.com/Bouteillepleine/NoMount-Suite/main/docs/screenshots/status.jpg" width="155" alt="Status"></a></td>
    <td align="center"><a href="https://github.com/Bouteillepleine/NoMount-Suite/blob/main/docs/screenshots/hiding.jpg"><img src="https://raw.githubusercontent.com/Bouteillepleine/NoMount-Suite/main/docs/screenshots/hiding.jpg" width="155" alt="Hiding"></a></td>
    <td align="center"><a href="https://github.com/Bouteillepleine/NoMount-Suite/blob/main/docs/screenshots/rules.jpg"><img src="https://raw.githubusercontent.com/Bouteillepleine/NoMount-Suite/main/docs/screenshots/rules.jpg" width="155" alt="Rules"></a></td>
    <td align="center"><a href="https://github.com/Bouteillepleine/NoMount-Suite/blob/main/docs/screenshots/diagnostics.jpg"><img src="https://raw.githubusercontent.com/Bouteillepleine/NoMount-Suite/main/docs/screenshots/diagnostics.jpg" width="155" alt="Checks"></a></td>
    <td align="center"><a href="https://github.com/Bouteillepleine/NoMount-Suite/blob/main/docs/screenshots/duckdetector.jpg"><img src="https://raw.githubusercontent.com/Bouteillepleine/NoMount-Suite/main/docs/screenshots/duckdetector.jpg" width="155" alt="Duck Detector"></a></td>
  </tr>
  <tr>
    <td align="center"><sub><b>Status</b></sub></td>
    <td align="center"><sub><b>Hiding</b></sub></td>
    <td align="center"><sub><b>Rules</b></sub></td>
    <td align="center"><sub><b>Checks</b></sub></td>
    <td align="center"><sub><b>Duck Detector</b></sub></td>
  </tr>
</table>

## Compared with mounting metamodules

| | OverlayFS | Magic Mount | NoMount |
| :--- | :--- | :--- | :--- |
| In `/proc/mounts` and `mountinfo` | overlay mounts | tmpfs and bind mounts | nothing |
| Kept from apps by | unmounting per app | unmounting per app | nothing to unmount |
| Kernel needs | OverlayFS | nothing extra | the engine: built in, or the `01_` zip's module on stock GKI |

## Install

Each [release](https://github.com/Bouteillepleine/NoMount-Suite/releases/latest) has two zips:

| Zip | For |
| :--- | :--- |
| `00_NoMount-Module` | A kernel with the engine built in: the [`BakaSu`](https://github.com/Bouteillepleine/OnePlus-BakaSu_NMS/releases), [`KsuNext`](https://github.com/Bouteillepleine/OnePlus-KsuNext_NMS/releases) or [`SukiSu`](https://github.com/Bouteillepleine/OnePlus-SukiSu_NMS/releases) OnePlus kernels, or your own build with `CONFIG_NOMOUNT=y` from [`hookless/`](hookless/) |
| `01_NoMount-Module-LKM` | A stock GKI kernel. It loads the engine as a module at boot (android12-5.10 to android17-6.18) |

Flash it from your manager, reboot, then check from a root shell:

```sh
alias nomount=/data/adb/modules/meta-nomount/bin/arm64-v8a/nomount
nomount check      # want: verdict: clean, 0 failed, 0 unmeasured
```

Needs arm64 and KernelSU (or a fork) or Magisk. SUSFS is not needed. Updates
are the same flash and keep your settings. Magisk has no WebUI, so on Magisk use
the commands below from a root shell.

### Supported kernels

The `01_` zip carries one engine module per GKI KMI. Your KMI is the
`androidNN` and the first two numbers of `uname -r`: `5.15.180-android13-8-…`
is android13-5.15.

| KMI | `uname -r` looks like | Load-tested in CI on |
| :--- | :--- | :--- |
| android12-5.10 | `5.10.x-android12-…` | Google's GKI build |
| android13-5.10 | `5.10.x-android13-…` | Google's GKI build |
| android13-5.15 | `5.15.x-android13-…` | Google's GKI build |
| android14-5.15 | `5.15.x-android14-…` | Google's GKI build |
| android14-6.1 | `6.1.x-android14-…` | Google's GKI build |
| android15-6.6 | `6.6.x-android15-…` | Google's GKI build |
| android16-6.12 | `6.12.x-android16-…` | Google's GKI build |
| android17-6.18 | `6.18.x-android17-…` | a source build (no GKI release yet) |

The `00_` zip ships no modules. The [`hookless/`](hookless/) patches that
build the engine into a kernel cover 4.9 to 6.18.

## Safe Guard boot

Let it boot twice more: after two failed boots the third comes up parked, with
nothing injected. A system_server crash loop inside one boot (four starts before
the boot completes) parks it on that boot. To park it by hand from recovery:

```sh
mkdir -p /data/adb/nomount && touch /data/adb/nomount/disabled
```

### If it parked itself

Nothing is injected until you re-arm it. `/data/adb/nomount/incident.log` says
why it parked; copy it first (WebUI: **Checks → Copy incident**). Then re-arm in
**Checks → Bootloop guard**, or from a root shell, and reboot:

```sh
rm /data/adb/nomount/disabled /data/adb/nomount/bootcount
```

## Commands

The WebUI does all of this. From a shell: `nomount check`, `reload`,
`uid block <pkg>`, `whiteout add <path>`, `export`. `nomount --help` has the
rest. To report a problem, paste what **Checks → Copy report** copies; if we
need more, **Checks → Developer tools → Export** writes a zip to attach.

To hide one rule from named apps, rather than from everyone:

```sh
nomount vfs add --uid-excluded com.google.android.gms /rom/path /data/adb/...
```

Entries are package names, globs or appids, comma separated. An appid covers that
app under every user, work profile included. To hide an **absorbed APK** the same
way, list those apps in `/data/adb/nomount/apkscope`, one per line — absent means
off, which is the default.

A rule added this way lasts until the next reboot: nothing writes it to disk. For
content that must come back every boot, ship it in a module.

## Building

```sh
cargo test && ANDROID_NDK_HOME=/path/to/ndk scripts/package.sh --build --lite
```

That builds the 00_ zip, for a kernel with NoMount built in, labelled with the
next patch version; `Cargo.toml`, `Cargo.lock` and `module.prop` are put back
afterwards. Without `--lite`,
`package.sh` also packages the 01_ zip and stops unless the eight
`module/lkm/nomount-*.ko` from CI's `build.yaml` are there; a release build
(`--version vX.Y.Z`) also needs `module/bin/ko-loader-arm64`.

## License and credits

GPL-3.0, see [LICENSE](LICENSE). A rewrite of
**[maxsteeel/nomount](https://github.com/maxsteeel/nomount)**. Thanks to
[HymoFS](https://github.com/Anatdx/HymoFS), [A7mdwassa](https://github.com/A7mdwassa),
[ZQZCC](https://github.com/ZQZCC), [backslashxx](https://github.com/backslashxx),
[KernelSU](https://github.com/tiann/KernelSU), SukiSU-Ultra,
[SUSFS](https://gitlab.com/simonpunk/susfs4ksu) and every tester.

Modifying a kernel can brick a phone or lose data. Use at your own risk.
