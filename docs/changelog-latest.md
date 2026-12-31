**v1.4.3 · engine v36 · 1.36.19 (engine unchanged, no new kernel needed)**

- [Suite] `nomount vfs add` can add your own CA certificate on Android 14 and newer, in `/apex/com.android.conscrypt/cacerts`

**v1.4.2 · engine v36 · 1.36.19 ([engine]: rebuilt kernel or the zip's engine module)**

- [engine] updating or removing an app whose file a module replaces no longer damages the data partition
- [engine] folders a module adds are numbered like their neighbours, and mounts inside them stay
- [Suite] fewer false warnings, one finding per module
- [Suite] new: `nomount why <package>` says what an app still sees; `nomount accept <id>` marks a warning as fine for you
- [Suite] apps you hide with HMA are now concealed in the kernel too, without listing them in `uidconceal`
- [Suite] files a module mounts over its own stay served after Reload
- [Suite] clearer install log; no pause after the manager's safe mode
- [WebUI] "This is fine for me" on warnings, "Still finds root?" under hidden apps, hide several apps at once
- [WebUI] Reload and Take over say what they did; Status keeps showing what waits for a reboot
- [WebUI] swipe between tabs, with an arrow at the edge you swipe from; the title bar stays; Back goes to Status first; findings in Chinese

**v1.4.1 · engine v36 · 1.36.17 (engine unchanged, no new kernel needed)**

- [Suite] check no longer blames Xiaomi HyperOS's own mounts on a module: two false FAIL cards gone
