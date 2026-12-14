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

## Install

1. Remove any other metamodule (Magic Mount, Hybrid Mount, meta-overlayfs, maxsteeel's
   NoMount) and reboot. Only one can run, and the installer stops beside another.
2. Pick one zip from the [latest release](https://github.com/Bouteillepleine/NoMount-Suite/releases/latest):

| Your kernel | Zip |
| :--- | :--- |
| A [`BakaSu`](https://github.com/Bouteillepleine/OnePlus-BakaSu_NMS/releases), [`KsuNext`](https://github.com/Bouteillepleine/OnePlus-KsuNext_NMS/releases) or [`SukiSu`](https://github.com/Bouteillepleine/OnePlus-SukiSu_NMS/releases) OnePlus kernel, or your own build with `CONFIG_NOMOUNT=y` from [`hookless/`](hookless/) | `00_NoMount-Module` |
| Anything else, or not sure | `01_NoMount-Module-LKM`. It loads the engine as a module at boot (android12-5.10 to android17-6.18), and uses the kernel's own engine when it has one |

   The `01_` zip needs kprobes and kallsyms. Stock GKI kernels have both; some custom
   kernels drop them.
3. Flash it from your manager, read the last lines of the install log, and reboot.
   Then check from a root shell:

```sh
alias nomount=/data/adb/modules/meta-nomount/bin/arm64-v8a/nomount
nomount check      # want: verdict: clean, 0 failed, 0 unmeasured
```

Needs arm64 and KernelSU (or a fork) or Magisk. SUSFS is not needed. Updates
are the same flash and keep your settings. Magisk has no WebUI: its action button
shows the status, and re-arms the Suite if it parked itself.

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

## Hiding from apps

Module files are injected, not mounted (OnePlus `my_*` partitions excepted). Apps on
the hide list also get the stock files. The `my_*` binds are real mounts the hide list
does not cover; on KernelSU, its DenyList unmounts them per app.

- WebUI → **Hiding**: add a package, a glob (`*.duckdetector`), or **Add detector
  globs** for 5 detector globs. `nomount uid preset detectors` adds those plus 43
  named detectors. One entry covers the app in every user and work profile.
- Coming from Magic Mount or an overlay metamodule? KernelSU's "Umount modules" app
  profiles do nothing here until you pick **Hiding → KernelSU DenyList → Follow**
  (`nomount uid ksu on`).
- The Suite hides what it serves. The root manager, Zygisk/LSPosed, props and
  SUSFS-level traces are other tools' job.

## If your phone bootloops

1. Let it boot twice more. After two boots that do not finish, the third comes up
   parked, with nothing injected. A system_server crash loop (four starts before the
   boot completes) parks it within that boot. On the `01_` zip, loading the engine
   module is part of the counted boot, so a kernel that panics on it parks the same way.
2. If adb answers with root, park it by hand:

   ```sh
   adb shell su -c 'mkdir -p /data/adb/nomount; touch /data/adb/nomount/disabled'
   ```

3. From a recovery that can read /data (TWRP, OrangeFox), run the same `mkdir` and
   `touch` in its terminal. Stock OnePlus recovery cannot read it.

### If it parked itself

Nothing is injected until you re-arm it. `nomount guard status` says why it
parked, and `/data/adb/nomount/incident.log` has the full record; copy it first
(WebUI: **Checks → Copy incident**). Then re-arm in **Checks → Bootloop guard**,
with the action button (on Magisk: tap once to read why, again within 15 s to
re-arm), or from a root shell, and reboot:

```sh
nomount guard rearm
```

## Commands

The WebUI does all of this. From a shell: `nomount check`, `reload`,
`uid block <pkg>`, `whiteout add <path>`, `export`. `nomount --help` has the
rest. To report a problem, paste what **Checks → Copy report** copies; if we
need more, **Checks → Developer tools → Export** writes a zip to attach.

### Advanced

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
