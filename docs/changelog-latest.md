**v1.4.0 · engine v36 · 1.36.17 ([engine]: rebuilt kernel or the zip's engine module)**

- [Suite] one zip for every kernel: it uses NoMount built into the kernel, or loads its own engine module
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

> One zip for every kernel: it uses NoMount built into the kernel, or loads it as a module.

```
01078dfaea7929a374d257aea85bcf56414fefc42d95b52169210054d2d9af1d  00_NoMount-Module-v1.4.0.zip
```

Built by https://github.com/Bouteillepleine/NoMount-Suite/actions/runs/51946895278 at 2c40e31006932090a2d8b79abb8717ad0c1a7cfa
