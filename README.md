# 🫥 NoMount Suite

**Hide root modules from apps: nothing in `/proc/mounts`.** Works on stock GKI
kernels (5.10 to 6.18) or built into a kernel.

[![Release](https://img.shields.io/github/v/release/Bouteillepleine/NoMount-Suite?style=flat-square)](https://github.com/Bouteillepleine/NoMount-Suite/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/Bouteillepleine/NoMount-Suite/total?style=flat-square)](https://github.com/Bouteillepleine/NoMount-Suite/releases)
[![Stars](https://img.shields.io/github/stars/Bouteillepleine/NoMount-Suite?style=flat-square)](https://github.com/Bouteillepleine/NoMount-Suite/stargazers)
[![OnePlus kernels](https://img.shields.io/badge/OnePlus%20kernels-bouteillepleine.github.io-0A7EA4?style=flat-square)](https://bouteillepleine.github.io/)

**English** | [简体中文](README_zh.md)

Loads root modules without mounting anything, RRO overlays included. No
`overlayfs`, no `tmpfs`: the **Prism** kernel engine redirects VFS lookups, so
nothing shows up in `/proc/mounts`. It is a metamodule.

- Nothing to unmount per app: no app sees a mount in the first place (OnePlus `my_*`
  partitions excepted), and apps on the hide list read the stock files.
- File bind mounts that other modules make are taken over: served by the engine,
  then unmounted.
- `nomount check` measures what an app can see on your phone. A check it could not
  run reads UNMEASURED, not PASS.
- A bootloop guard parks it after two failed boots or a system_server crash loop,
  and records why.

Not a goal: a fallback. With no engine, nothing is served; it does not switch to
OverlayFS or Magic Mount.

> **Beta.** Reports from other phones, managers and odd modules move it to
> stable. See [Report a problem](#report-a-problem).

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

<sub>The WebUI shots are rendered from sample data (<code>scripts/webui-harness.py readme</code>).
The Duck Detector shot is build 1119 (2026-11-23) on a OnePlus 15 with the engine built
into the kernel and Duck Detector on the hide list. It shows the whole root setup on
that phone, not the Suite alone.</sub>

If NoMount Suite works well on your phone, a ⭐ star on this repo helps other people find it. Telling a friend helps too. Thank you!

## Install

1. Remove any other metamodule (Magic Mount, Hybrid Mount, meta-overlayfs, maxsteeel's
   NoMount) and reboot. Only one can run, and the installer stops beside another.
2. Download `00_NoMount-Module` from the [latest release](https://github.com/Bouteillepleine/NoMount-Suite/releases/latest).
   It uses the engine built into a [`BakaSu`](https://github.com/Bouteillepleine/OnePlus-BakaSu_NMS/releases), [`KsuNext`](https://github.com/Bouteillepleine/OnePlus-KsuNext_NMS/releases) or [`SukiSu`](https://github.com/Bouteillepleine/OnePlus-SukiSu_NMS/releases)
   OnePlus kernel, or your own build with `CONFIG_NOMOUNT=y` from [`hookless/`](hookless/), which
   lacks the cloaks the builders add.
   On any other kernel it loads the engine as a module at boot (android12-5.10 to
   android17-6.18), which needs kprobes and kallsyms. Stock GKI kernels have both; some
   custom kernels drop them. Flashing a kernel with NoMount built in later needs no
   reinstall: from that boot on, the Suite uses the kernel's engine.
   A kernel with another NoMount built in (maxsteeel's, for example) cannot run this one.
3. Flash it from your manager, read the last lines of the install log, and reboot.
4. Check it. In the WebUI, **Status** should read **Active** and **Nothing found**.
   From a root shell:

   ```sh
   nomount check      # want: verdict: clean, 0 failed, 0 unmeasured
   ```

   On KernelSU and APatch, `nomount` is on root's `PATH` after the first boot. On
   Magisk, use the full path: `/data/adb/modules/meta-nomount/bin/arm64-v8a/nomount`.

| A check row that says | Means |
| :--- | :--- |
| `FAIL` | Something is wrong. Read the line; if it names nothing you can fix, [report it](#report-a-problem). |
| `REBOOT` | A change finishes at the next boot. Reboot, then check again. |
| `WARN` | Worth reading. The line says what it found. If you want it that way, tap **This is fine for me** in the WebUI, or run `nomount accept <id>`. |
| `UNMEASURED` | The check could not run here. It is not a pass. |
| `NOTE`, `N/A` | For information. |

Needs arm64, and KernelSU (or a fork), APatch or Magisk. KernelSU and APatch need a
build with metamodule support. In FinaSU, leave **Folk Mount** on **Automatic**. SUSFS is
not needed. Updates are the same flash and
keep your settings. Magisk has no WebUI: its action button shows the status, and
re-arms the Suite if it parked itself.

### Supported kernels

The zip carries one engine module per GKI KMI. Your KMI is the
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
| android16-6.12 | `6.12.x-android16-…` | Google's GKI builds of generations 5, 6 and 7 |
| android17-6.18 | `6.18.x-android17-5-…`, `6.18.x-android17-6-…` | Google's GKI builds of both generations |

The [`hookless/`](hookless/) patches that build the engine into a kernel cover 4.9
to 6.18.

| | Built into the kernel | Engine module |
| :--- | :--- | :--- |
| Needs | a kernel built with `CONFIG_NOMOUNT=y` | kprobes and kallsyms |
| Engine updates | flash a rebuilt kernel | come with the Suite update, after a reboot |
| Listed as a kernel module | no | no: it leaves `/proc/modules`, `/sys/module` and kallsyms once loaded |
| Maps cloak misses | the address range (below); a `hookless/` build has no cloaks | the address range, `VmSize`/`statm` totals, `map_files/` entries, `smaps_rollup` |

The maps cloak hides a library's name, not the memory it uses. If a root library stays
loaded in an app, that app can test the gaps in its own `maps` with `mmap()`, see that
one is in use, and read what is there.

[`lkm/README.md`](lkm/README.md) has the details.

## Hiding from apps

Module files are injected, not mounted (OnePlus `my_*` partitions excepted). Apps on
the hide list also get the stock files. The `my_*` binds are real mounts the hide list
does not cover; on KernelSU, its DenyList unmounts them per app.

- WebUI → **Hiding**: add a package, a pattern (`*.duckdetector`), or **Hide from
  detectors** for 5 detector patterns. `nomount uid preset detectors` adds those plus 43
  named detectors. One entry covers the app in every user and work profile.
- Coming from Magic Mount or an overlay metamodule? KernelSU's "Umount modules" app
  profiles do nothing here until you pick **Follow** under **Hiding → Apps set to
  “Umount modules” in KernelSU** (`nomount uid ksu on`). If KernelSU's "Umount modules
  by default" is on, which is its default, Follow is refused, because it would hide from
  nearly every app: add your apps under Hiding, or turn that setting off first.
- The Suite hides what it serves. The root manager, Zygisk/LSPosed, props and
  SUSFS-level traces are other tools' job.

### An app still finds root, or stops working

- **It still finds root:** WebUI → **Hiding**, tap **Still finds root?** under the app. It
  says what the app can still see and what to do, most often restarting the app or turning
  on "Umount modules" for it in your root manager. In a shell: `nomount why <package>`.
- **It stops working once hidden:** tap the eye on its row, **Show until reboot**. The app
  sees your module files again. If that fixes it, it needs one of them: take it off the
  list, or add that file under **Always visible**.
- NoMount does not hide the root manager app, Zygisk, changed properties or an unlocked
  bootloader, and it does not fix Play Integrity.

## Pausing it

**Checks → Bootloop guard → Pause**, or `nomount guard pause`, then reboot. Everything
works as usual until that reboot; after it nothing is served or hidden, so hidden apps
lose their protection. **Resume** before the reboot cancels it. After it, **Resume**, or
`nomount guard resume`, and another reboot bring it back.

## If your phone bootloops

1. Let it boot twice more. After two boots that do not finish, the third comes up
   parked, with nothing injected. Right after an install, an update or a re-arm, one
   failed boot is enough. A system_server crash loop (four starts before the
   boot completes) parks it within that boot. On a kernel without it built in, loading
   the engine module is part of the counted boot, so a kernel that panics on it parks the same way.
   If the installer's own test load took the phone down, the next boot comes up parked.
2. **Volume Down** is your root manager's own safe mode, which turns every module off.
   On KernelSU and APatch, press it three times early in boot. On Magisk, hold it for
   3 s. KernelSU's late-load mode has no safe mode.
3. If adb answers with root, park it by hand:

   ```sh
   adb shell su -c 'mkdir -p /data/adb/nomount; touch /data/adb/nomount/disabled'
   ```

4. From a recovery that can read /data (TWRP, OrangeFox), run the same `mkdir` and
   `touch` in its terminal. Stock OnePlus recovery cannot read it.

### If it parked itself

Nothing is injected until you re-arm it. `nomount guard status` says why it
parked, and `/data/adb/nomount/incident.log` has the full record; copy it first
(WebUI: **Checks → Copy incident**). Then re-arm it and reboot: in **Checks →
Bootloop guard**, with the action button (tap once to read why, again within 15 s
to re-arm), or from a root shell:

```sh
nomount guard rearm
```

If a module is new or was updated since the last boot that worked, the **Bootloop
guard** card names it with a **Turn off** button. That turns the module off, re-arms the
guard and asks you to reboot. It may not be the cause; if that boot fails too, the Suite
parks again. Turn the module on again in your root manager. No module is named when the
Suite or the kernel changed as well, when the kernel crashed in the Suite's own engine, or when an update kept its
version code. From a root shell:

```sh
nomount guard suspects
nomount guard rearm --turn-off <id>
```

Re-arming sets the boot counter to 1, not 0. If the Suite really was the cause, one
more failed boot parks it again; a boot that finishes clears the counter as before.
By hand, from adb or a recovery:

```sh
echo 1 > /data/adb/nomount/bootcount && rm /data/adb/nomount/disabled
```

If the incident says the kernel went down loading the engine module,
run `echo 0 > /data/adb/nomount/lkm-bl` before re-arming. The module then loads with kprobes
only, without patching call sites. Delete the file to go back.

## Limits

- **No fallback.** With no engine, nothing is served. The installer then ends with
  "INSTALLED BUT INACTIVE".
- **One hide list for everything served.** There is no saved per-module app list. To
  stop serving one module, turn it off in your manager and tap **Reload** on
  **Status**; its `my_*` files wait for a reboot. To keep a module enabled (its
  scripts still run) but not served, pick **Rules → Modules → Change → Don't serve**,
  or run `nomount module skip <id>` and Reload. If it mounts files itself, also run
  `nomount module leave <id>` and reboot.
  `nomount module list` shows the list, which is kept in `/data/adb/nomount/blocklist`.
- **A module that mounts its own files.** The Suite takes such mounts over, which can
  break an app that edits the file, like AdAway with a hosts module. Pick **Leave its
  mounts alone** there, or run `nomount module leave <id>`, then reboot. To leave every
  module's mounts alone, turn off **Rules → Other modules' mounts → Take over other modules'
  mounts**, or run `nomount module takeover off`. Detectors can see a mount that is left
  alone. Hook frameworks (Zygisk, LSPosed) are always left alone, because taking them
  over breaks them.
- **Two modules with the same file.** If one module ships a file and another mounts its own
  copy over it, the shipped file is served and the mount is removed. To use the mounted copy
  instead, choose **Don't serve** for the module that ships the file, then reboot.
- **Two modules, one file.** The module whose id sorts last serves it, and a file wins
  over another module's deletion of it. `nomount check` lists each case as "target
  claimed twice", and `nomount plan` marks it `COLLIDED`.
- **Boot time limit on KernelSU.** KernelSU 3.3.1 and later give post-fs-data and
  post-mount scripts 35 s in all, then let the boot go on. KernelSU waits for the mount
  pass itself however long it takes, but that time counts toward the 35 s, so after a
  slow pass the step that takes over other modules' script mounts can finish after apps
  start. Each line of
  `/data/adb/nomount/boot.log` has a timestamp, so you can see how long it took. In
  KernelSU's late-load mode the pass runs after boot, so apps start before anything
  is served. The Suite does not detect either case yet.
- **Magisk.** Magisk also mounts each module's files itself, before apps start, unless
  the module has a `skip_mount` file (the Suite skips those modules too). Those are
  real mounts. The Suite takes over the ones it can after boot, and **Status → Real
  mounts** shows any left. Not yet tested on a Magisk phone.

## Commands

The WebUI does all of this. From a shell: `nomount check`, `reload`,
`uid block <pkg>`, `whiteout add <path>`, `export`. `nomount --help` has the
rest.

- `nomount explain <path> [--as <pkg>]` says why one path is or is not served, and
  what that app sees.
- **Checks → Backup** in the WebUI saves your settings (hide list, hidden paths, skip
  lists) to one file only root can read. Uninstalling the Suite deletes it, so use
  **Copy to Download** first if you want to keep it. **Restore** shows what would change
  before it writes anything.
- `nomount config export|import <file>` does the same from a shell. The file names the
  apps you hide from, so keep it private.
- `plan`, `uid list` and `explain` take `--json`.
- Exit codes: 1 error or a failed check, 2 not clean (`check --strict`, `verify`
  drift), 3 partial pass, 4 report not saved, 5 parked by the guard.

### Advanced

To hide one rule from named apps, rather than from everyone:

```sh
nomount vfs add --uid-excluded com.google.android.gms /rom/path /data/adb/...
```

Entries are package names, globs or appids, comma separated. An appid covers that
app under every user, work profile included. To hide an **absorbed APK** the same
way, list those apps in `/data/adb/nomount/apkscope`, one per line. Absent means
off, which is the default.

A rule added this way lasts until the next reboot: nothing writes it to disk. For
content that must come back every boot, ship it in a module.

## Report a problem

**Checks → Report a problem** saves one zip to Download. Attach it to a
[bug report](https://github.com/Bouteillepleine/NoMount-Suite/issues/new?template=bug_report.md),
then delete it with the button on the same page. Nothing is sent on its own. App names,
the uids of hidden apps, serial numbers and account names are removed. System apps you do
not hide from can still be named, and it shows which modules you use, so read it first. From a root shell: `nomount export --report`.

What changed in each release is in the [CHANGELOG](CHANGELOG.md).

## Uninstall or switch

Remove it in your manager and reboot. That boot unmounts the Suite's own binds,
clears the engine's rules and deletes `/data/adb/nomount`, hide list included. Other
modules stay installed. To move to another metamodule, install it after that reboot.

## Building

```sh
cargo test && ANDROID_NDK_HOME=/path/to/ndk scripts/package.sh --build --lite
```

That builds a zip without the engine modules, for a kernel with NoMount built in,
labelled with the next patch version; `Cargo.toml`, `Cargo.lock` and `module.prop`
are put back afterwards. Without `--lite`, `package.sh` stops unless the nine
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
