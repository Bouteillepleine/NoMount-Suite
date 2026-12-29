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

**v1.4.0 · engine v36 · 1.36.17 ([engine]: rebuilt kernel or the zip's engine module)**

- [Suite] one zip instead of two: it uses NoMount built into the kernel, or loads its own engine module (GKI 5.10 to 6.18)
- [Suite] bootloop guard names the modules that changed and can turn one off
- [Suite] your choice for each module: serve it, leave its mounts alone, or don't serve it
- [Suite] files other modules mount are taken over more reliably, also after a soft reboot
- [Suite] show a hidden app everything until reboot, to test whether hiding breaks it
- [Suite] check is more accurate, and warns when the kernel's engine is older than the Suite
- [WebUI] much smoother: opens without the freeze, long app lists scroll well, swipe between tabs
- [WebUI] app names and icons, new apps marked, Undo, simpler wording
- [WebUI] fix buttons on findings, always-visible list, reboot banner
- [WebUI] backup and restore, and a problem report with private data removed
- [engine] folders, removed files and cached opens answer like stock; correct permissions when a folder replaces a file
- [engine] fonts a module replaces stay visible to hidden apps, so their text looks right
- [engine] one app looking first no longer changes what others see on overlay partitions
- [LKM] 6.18 crash at load fixed, with a module for each 6.18 kernel generation
- [LKM] faster hooks, on by default; more hidden paths and mounts answer like missing ones
