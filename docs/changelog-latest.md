**v1.3.221 — engine v36 · 1.36.12 ([engine]: rebuilt kernel or the 01_ zip)**

- [engine] O_DIRECT and direct reads as stock (6.0+, OPlus overlays, past EOF, 6.18 erofs)
- [engine] taken-over dirs stat as fast as stock; injected files answer ioctls as stock
- [LKM] guards hold under thread floods; hidden names fail like absent ones on create, rename, unlink, connect
- [LKM] mountinfo, mincore, map_files, pagemap hides hold; TracerPid 0 for hidden apps
- [Suite] recorded binds taken over before zygote, dropped on park
- [Suite] check: no false ghost "verified"; busybox timeout and absorbed tmpfs hide fixed
- [WebUI] Simplified Chinese

> `00_NoMount-Module` for a kernel with NoMount built in, `01_NoMount-Module-LKM` for one without.

```
916e0aef14bfd89e73f1426c79b9502905938917028652481860e75f9886f7fa  00_NoMount-Module-v1.3.221.zip
225d7b3dafa51bb720730aad15843334ce64f1ec448547219d65d007d25394b0  01_NoMount-Module-LKM-v1.3.221.zip
```
