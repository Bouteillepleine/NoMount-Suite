---
name: Bug report
about: Something the Suite does wrong, or a detection it does not close
labels: bug
---

## What happened

<!-- What you saw, and what you expected instead. -->

## Checks

**No PC needed: open the module's WebUI, go to *Checks*, tap *Report a problem* and
attach the zip it saves to Download.** App names, the uids of hidden apps, serial numbers
and account names are removed. System apps you do not hide from can still be named, and it
shows which modules you use, so read it first.

From a root shell instead. On KernelSU and APatch `nomount` is on su's `PATH`
(the Suite links it into `/data/adb/ksu/bin` or `/data/adb/ap/bin` at boot), so
`nomount export --report` works; on Magisk, or when that link is missing, use the full path:

```
/data/adb/modules/meta-nomount/bin/arm64-v8a/nomount export --report
```

If the module is not running at all and `export` will not work, paste instead:

```
/data/adb/modules/meta-nomount/bin/arm64-v8a/nomount check
uname -r
```

...and the last 40 lines of `/data/adb/nomount/boot.log`.

## Device

<!-- Attached the zip? Skip this part. -->

- Model / ROM:
- Android version:
- Kernel (`uname -r`):
- Root manager and version (KernelSU / SukiSU / APatch / Magisk):
- Suite version (the WebUI footer, or `... /nomount version`):
- Which builder the kernel came from, if you built it:

## Anything already tried

<!-- Reboots, reflashes, disabling other modules. Say if the problem started
     after a specific change - that is usually the fastest route to a cause. -->
