# Changelog

> An update takes effect after a reboot. From v1.3.218, each line starts with the
> part it changes, which says what you need to get it:
>
> - `[Suite]`, `[WebUI]`: this module. Install the update.
> - `[LKM]`: the engine module the zip carries. Install the update.
> - `[engine]`: the engine. If the zip loads its engine module on your kernel, the
>   update brings it. If NoMount is built into your kernel (`CONFIG_NOMOUNT=y`), you
>   need a kernel built from the matching `hookless/` source.
>
> A release heading names the engine build its `[engine]` lines need, e.g.
> `engine v36 · 1.36.12`. The WebUI header shows yours. The Suite runs on an older
> engine, and `nomount check` names anything that needs a newer one. Release dates
> are on the [releases page](https://github.com/Bouteillepleine/NoMount-Suite/releases).

## v1.4.3 · engine v36 · 1.36.19 (engine unchanged, no new kernel needed)

- [Suite] `nomount vfs add` can add your own CA certificate on Android 14 and newer, in `/apex/com.android.conscrypt/cacerts`

## v1.4.2 · engine v36 · 1.36.19 ([engine]: rebuilt kernel or the zip's engine module)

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

## v1.4.1 · engine v36 · 1.36.17 (engine unchanged, no new kernel needed)

- [Suite] check no longer blames Xiaomi HyperOS's own mounts on a module: two false FAIL cards gone

## v1.4.0 · engine v36 · 1.36.17 ([engine]: rebuilt kernel or the zip's engine module)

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

## v1.3.222 — engine v36 · 1.36.14 ([engine]: rebuilt kernel or the 01_ zip)

- [engine] close events as stock, 4.x crash fixed, faster big dirs
- [LKM] maps lines and priority calls as stock
- [Suite] guard probation and boot history; CLI explain, config export/import
- [WebUI] clearer wording, KernelSU gap banner

## v1.3.221 — engine v36 · 1.36.12 ([engine]: rebuilt kernel or the 01_ zip)

- [engine] O_DIRECT and direct reads as stock (6.0+, OPlus overlays, past EOF, 6.18 erofs)
- [engine] taken-over dirs stat as fast as stock; injected files answer ioctls as stock
- [LKM] guards hold under thread floods; hidden names fail like absent ones on create, rename, unlink, connect
- [LKM] mountinfo, mincore, map_files, pagemap hides hold; TracerPid 0 for hidden apps
- [Suite] recorded binds taken over before zygote, dropped on park
- [Suite] check: no false ghost "verified"; busybox timeout and absorbed tmpfs hide fixed
- [WebUI] Simplified Chinese

## v1.3.220 — engine v36 · 1.36.11 ([engine]: rebuilt kernel or the 01_ zip)

- [engine] openat2 RESOLVE_CACHED: hidden added names read as missing
- [engine] hidden apps map replaced overlay files (no ENOEXEC)
- [engine] handed fds: stock file only when regular; no shared writable map
- [engine] F_SETFL O_DIRECT as stock below 6.0
- [engine] dir SEEK_END locks: the caller's own size
- [LKM] loads on OPlus GKI kernels whose vendor modules used the per-CPU reserve
- [LKM] open guard on LTO GKI builds; hidden opens fail like absent names
- [LKM] guards hold under load (parked opens, lock waiters)
- [LKM] lock overflow as stock; FIONREAD written once
- [LKM] no uevent names the module
- [LKM] 6.18 module built with the KMI's clang (v1.3.219's could not load on a 6.18 GKI); no 6.18 GKI yet, verified against a source build only
- [LKM] kallsyms precheck works with kptr_restrict set
- [LKM] a pruned module is reported as pruned
- [Suite] check: OxygenOS OPEX overlays read as stock
- [Suite] check: conceal-only ghost lists measured
- [Suite] check: Suite-made folders with no stock sibling measured
- [Suite] ghost: conceal rows apply to app uids only
- [Suite] export works on FUSE /sdcard again
- [Suite] the planner skips the Suite's own module
- [Suite] metamodule warning only when ksud lacks support
- [Suite] guard: late hold follows the foreground; count synced
- [Suite] APK binds kept when the engine predates uid scopes
- [Suite] more app paths redacted in shared exports
- [WebUI] slow or torn rule dump no longer reads "Suite not running"
- [WebUI] copied reports redact /data/app

## v1.3.219 — engine v36 · 1.36.8 ([engine]: rebuilt kernel or the 01_ zip)

- [engine] overlay listings end like stock; SEEK_END on taken-over dirs = stat
- [engine] NOWAIT, O_DIRECT, DONTCACHE as stock
- [engine] SEEK_END locks, FIOQSIZE, FIONREAD: the caller's size
- [engine] inherited fds (zygote, providers): stock file for hidden apps
- [engine] hidden chmod/truncate: stock file
- [engine] inotify fhandle on overlay; generation on ext4/f2fs
- [engine] no injection into user-writable dirs; tmpfs dropped
- [engine] no ENOMEM listings during bulk adds
- [LKM] 6.12 loads on GKI again
- [LKM] 6.18 module
- [LKM] kept module survives same-KMI OTAs
- [LKM] overlay dir inodes numbered like stock
- [LKM] size guard: locks, FIOQSIZE, FIONREAD for hidden apps
- [LKM] ghost cloak: held fds answer fstat
- [LKM] load failures logged with the kernel's reason
- [Suite] crash-loop park (system_server x4 before boot)
- [Suite] two quick reboots no longer park
- [Suite] no late passes when the mount pass never ran
- [Suite] read-only OEM overlays counted
- [Suite] safe exports; hidden apps redacted from shared incident logs
- [Suite] ghost row: no false "not fully measured"
- [WebUI] engine offline vs unreachable; declined check falls back
- [WebUI] guard "not armed this boot"; crash-loop chip; last incident kept

## v1.3.218 — engine v36 · 1.36.6 ([engine] lines need a rebuilt kernel; the LKM zip carries them except FIONREAD)

- [LKM] ⚠ The 6.12 and 6.18 modules in this release load on no GKI kernel: their symbol versions match no 6.12 or 6.18 kernel. Use v1.3.219.
- [engine] Replaced files answer FIONREAD with the size the caller reads (built-in kernels only), and a hidden app's lookup no longer shows them as "(deleted)" in other apps' maps.
- [engine] Directories the engine takes over list and report file flags like stock ones.
- [engine] Fixed a kernel oops an app could reach by reading fdinfo on /product overlays.
- [LKM] No longer panics the kernel when it loads on 5.10 and 5.15 GKI (since v1.3.207), or on rmmod of a hide=0 build. The 6.1 and 6.6 modules now carry symbol versions, as the 5.10 and 5.15 ones did.
- [Suite] The bootloop guard now parks the Suite when loading the engine module panics the phone.
- [Suite] An app with a DenyList profile is no longer concealed from itself (getpriority on its own uid answered ESRCH).
- [Suite] A shared-storage export says in WITHHELD.txt what it left out.
- [WebUI] Copied reports no longer name hidden apps.

## v1.3.217 — engine v36 (the engine fixes below need a kernel rebuild; the LKM zip carries them)

- Emoji and zero-width filenames work again for hidden apps.
- Synthesized directories no longer flash a wrong inode and block size while being built.
- They now report a creation time where the ROM has one. Directories the engine takes over answer ioctls like stock ones; the ones it creates still refuse them.
- The engine's build version moves when the engine does, so a rebuilt kernel is identifiable.
- The LKM arms its guards and hides itself on 4.9 and 4.14; it did neither.
- A `ghostpaths` bind root is hidden from mountinfo on the LKM too.
- The maps dev/ino spoof holds 512 pending answers instead of 64, and says when it drops one.
- Below 5.10 the path-hiding guards report unavailable, not armed.

## v1.3.216 — engine v36 (the engine fixes below need a kernel rebuild; the LKM zip carries them)

- `apkscope`, `public.txt` and `accepted.list` survive a module update.
- `nm add|del --uid/--uid-range/--uid-excluded` reach the engine; the short form took the flags and served the rule to every uid.
- The bootloop guard arms before the engine module loads, honours `disabled`, and now counts a crash in the late reload pass.
- `nomount check` compares the bytes an app sees, not just the size, and stops reporting a canary it could not run as a kernel fault.
- A whiteout is refused on `/vendor_dlkm`, `/system_dlkm` and `/odm_dlkm`, and `whiteout add` refuses a path another module serves.
- Uninstalling removes its `nm` symlinks and no longer keeps `/data/adb/nomount` for good.
- WebUI: no "reflash your kernel" on an SELinux denial, no counts it could not read, no 100-second wait on a stale check request.
- Engine: the file and directory inode placers share one exclusion set, a synthesized directory is placed among its own siblings where there is room, and a rule under one is no longer freed with its children still pointing at it.

## v1.3.215 — engine v36 (the engine fixes below need a kernel rebuild; the LKM zip carries them)

- A synthesized directory took an inode number above every number on the mount, so one `find -type d -inum +1000` named the injected directories. Each now takes a free number from inside the range its stock siblings occupy.
- On an overlay mount that number is reserved from overlayfs's own counter, which never issues it again, so a directory added when the range is already dense stays in band too.

## v1.3.214 — engine v36 (unchanged)

- `uidconceal` no longer needs the manager: its appid comes from the kernel, so a repackaged manager rebuilt under a new random name stays concealed.

## v1.3.213 — engine v36 (unchanged)

- `nm --uid-excluded` takes upstream's `C-D` range again, read as those appids, so Morphe's "NoMount only" installs work. v1.3.212 took only a comma-separated list and refused `1000-1000`.
- `nm rule list` answers, which Morphe uses to spot an existing redirect and clear a stale one.

## v1.3.212 — engine v36 (needs a kernel rebuild)

- Hide a rule from named apps: `nomount vfs add --uid-excluded <pkg,...>`. One entry covers that app under every user.
- `absorb` can do the same for an absorbed APK. Opt in with `/data/adb/nomount/apkscope`.
- A uid-scoped rule leaked to every uid once a permitted one looked it up. Legacy `--uid` too.

## v1.3.210 — engine v34 (the engine fixes below need a kernel rebuild)

- `statmount`/`listmount` handed a hide-listed app the module mounts that
  `/proc/<pid>/mountinfo` already hid. Both are filtered now, so the two views agree.
- Every app granted root is concealed automatically, and a conceal entry naming a
  package that is gone is reported instead of sitting there.
- A finding you have accepted stays out of the findings and is named once as a note.
- The engine pins itself once a rule exists, so `rmmod` cannot free a live vtable.
- A virtual parent another uid already owns is refused instead of stolen.
- `nm knobs` reads the live knob state back out of the engine.
- `nomount check` no longer calls a check unmeasured when it looked and there was
  nothing yet to look at.

## v1.3.208 — engine v34 (unchanged)

- `nomount check` from the WebUI could not run the four checks that need an app's uid
  — it crashed once per check instead. It now says why, and runs them through a
  watcher that can.
- A check that measured nothing no longer overwrites one that measured everything.
- The `su` probes use absolute paths, so they work when the caller has no `PATH`.

## v1.3.207 — engine v34 (the engine fixes below need a kernel rebuild)

- The LKM's path and stat guards no longer fail open under load: the kretprobes that
  carry them have room for 64 concurrent calls per core, not 8.
- `unbind` restores a SELinux label longer than 256 bytes instead of writing the
  `adb_data_file` default over it.
- The package watcher no longer removes a lock another watcher owns.
- `boot.log` survives a rotation a full `/data` could not write.
- The LKM no longer calls `path_put()` from a kretprobe handler. Dropping the last
  reference there can sleep, and the dentries these two guards fire for are the
  ones `dput()` kills rather than keeps, so it could.
- `/proc/<pid>/maps` and `/proc/<pid>/map_files` are matched by one renderer and
  one rule scan instead of two copies of the same substring test.
- A path carrying any Unicode default-ignorable code point is refused for a hidden
  caller, not just the eight that had been seen in use. The built-in engine needs a
  kernel rebuild for this one.
- The maps spoof parks the answer rather than a pointer to the inode it came from.
- Uninstalling clears the engine's rule table, so it takes effect without a reboot,
  and it keeps `binds.list` when it could not find a binary to unbind with.
- An engine module that loads but whose `nm` probe does not answer says so, instead
  of reporting that no module loads on this kernel.
- The lite zip says it carries no engine module, and names the LKM zip. It bundles
  none by design, so "no bundled module loads on it either" read as a verdict on
  the kernel and sent people to reflash one.
- A netlink socket that was *denied* is told apart from one the kernel does not
  have. `nm` already reported the difference and the installer discarded it, so an
  SELinux denial was answered with "flash a kernel built with CONFIG_NOMOUNT".
- Another metamodule is recognised when its `module.prop` says `metamodule=true`,
  not only `1`. The manager accepts either spelling, so the guard had been blind to
  the one upstream NoMount uses, and two installed at once is silent - whichever
  was flashed last takes the role and the loser's `metamount.sh` is never called.
- Installing no longer deletes the bundled engine modules. It decided they were
  surplus from `lsmod` showing nothing, which is also what a loaded-and-hidden
  module shows.
- The engine module is loaded on the metamodule path too, so its ordering against
  `post-fs-data.sh` no longer decides whether the first boot serves anything.
- The LKM symbol gate reads the module instead of the modpost log, which stops
  after ten warnings - it had been checking ten symbols of a hundred and more.
- The LKM resolves `kallsyms_lookup_name` by kprobe on every kernel. Below 5.7 it
  took the address directly, which android-4.19-stable does not export at all - so
  that build could never have linked there. Found by the gate above.
- Neither build writes the module's name to the kernel log any more. The LKM's
  guards printed their "armed" lines a moment before unlinking the module from
  `/proc/modules`, and the Suite's own boot logging went to `/dev/kmsg` on every
  boot of both builds. `boot.log` carries the same lines; `touch
  /data/adb/nomount/kmsg` puts them back in dmesg, and `hide=0` restores the
  kernel-side ones.
- The subtree scan that places an injected inode can be preempted, instead of
  walking up to 8192 directories without yielding. The built-in engine needs a
  kernel rebuild for this one.
- The engine declares its write on the mount it writes to. Nothing changes on a
  read-only stock mount, which is every rule today. The built-in engine needs a
  kernel rebuild for this one.
- Releases publish `SHA256SUMS`. The install log says the payload is intact rather
  than unmodified, because the manifest ships inside the zip it checks.
- `hookless/README.md` names what the four integration hunks cover and what they
  do not.

## v1.3.206 — engine v34 (unchanged)

- Bundled engine modules ship without `.BTF`; some kernels reject it.
- `ko-loader` output reaches the install log instead of being dropped.
- A self-mount with a runtime target is seen, not just a literal path.
- A self-mount note no longer promises absorb will take it over.
- Install ends on `INSTALLED BUT INACTIVE` when no engine answers and no bundled module loads.

## v1.3.205 — engine v34 (unchanged)

- The LKM keeps a hidden mapping out of maps, smaps, pagemap and mincore.

## v1.3.204 — engine v34 (unchanged)

- Module-rooted binds no longer appear in any mount table.
- A path carrying a zero-width or ignorable code point is refused for a hidden caller — closes an `Android/data` bypass. The built-in engine needs a kernel rebuild for this one.
- `uidconceal` and `ghostpaths` survive a module update.

## v1.3.203 — engine v34 (unchanged)

- `uidconceal`: apps on this list read as idle to the callers already hidden from —
  `getpriority` answers `-ESRCH`, the same as a user owning no task.
- `ghostpaths`: extra cloak entries beside the synced ones — absolute paths, and `@name`
  for abstract sockets, which refuse with `-ECONNREFUSED`.
- Both need a kernel built with the `_ghost` patches; the LKM build cannot carry them.
  (Not true from v1.3.204 on: the LKM compiles `ghost.c` in and reaches the same
  guards through kretprobes.)

## v1.3.202 — engine v34 (unchanged)

- A third bottom bar: **Compact**, a short floating pill with icons only. Checks › Appearance
  picks between Dock, Capsule and Compact.

## v1.3.201 — engine v34 (unchanged)

- New dock bottom bar. The floating capsule is still there, under Checks › Appearance.
- Module rows line up, and `mountless` is quiet so a module that owns a mount stands out.

## v1.3.200 — engine v34 (unchanged)

- Reload picks up a module that was updated in place, without a reboot. KernelSU's new hot
  install replaces the module's directory, so the files a rule serves are new while its path
  reads the same — Reload was reporting nothing to do and the old version kept being served
  until the next boot. It now re-points those rules, without dropping them in the meantime.

## v1.3.199 — engine v34 (unchanged)

- A second zip, `01_NoMount-Module-LKM`, carries the engine as a loadable module for a
  kernel without NoMount built in. `00_NoMount-Module` is unchanged.

## v1.3.198 — engine v34 (unchanged)

- The WebUI and the check notes read in shorter sentences. Nothing behaves differently.
- The installer and the WebUI name the renamed `OnePlus-BakaSu_NMS` prebuilts.

## v1.3.197 — engine v34 (unchanged)

- The hide list can follow KernelSU's DenyList: `nomount uid ksu on`, or the switch in
  Apps. It asks the kernel per app, so per-app profiles, root grants and the global
  default all count. Refused while KernelSU's global umount-by-default is on, which
  would cover every app. The hide list still works alongside it.
- Our real `my_*` binds are registered with KernelSU's try-umount list, so the DenyList
  unmounts them per app as it does for a mount-based metamodule.
- `uidhide.conf` no longer loses one knob when the other is written.
- `check` notes and the module card are shorter.

## v1.3.196 — engine v34 (unchanged)

- The WebUI is rebuilt: Status leads with one verdict, every pane groups its cards
  under a heading, and the light theme is derived from the same colours as the dark one
  instead of being written out rule by rule.
- A card now opens with one line; the longer explanation is folded behind a disclosure.
- The hide list puts each app's uid on its own line, under the package name.
- A path can be declared must-stay-visible in `public.txt`, instead of only being
  inferred from the package manager.

## v1.3.192 — engine v34

- The maps cloak is programmed at boot, on kernels that carry it.
- `nm list p` prints the cloak's rules.

## v1.3.191 — engine v34

- `nm v` prints the engine build after the protocol number.
- The engine check names that build, so two v34 kernels are told apart.

## v1.3.190 — engine v34

- An injected file now keeps the stock file's owner and mode.
- A `.replace` module no longer hides a file another module serves.
- A module folder over a stock file is refused, not silently dropped.
- A directory listing cut short by low memory says so.
- Whiteouts that the engine refuses now name the path and the reason.
- An `nm` call that wedges can no longer hang the boot.
- A redacted hide-list glob is no longer printed in the refusal.

## v1.3.189 — engine v33 (unchanged)

- Absorb no longer unmounts a directory it cannot then hide.
- The posture card re-counts mounts after Absorb instead of reusing the old number.
- Checks stop reporting a pass for what they could not measure.
- New check: a kernel built without the maps patch is now caught.
- A replaced split APK no longer keeps serving its old parse.
- A failed app scan keeps the previous cache.

## v1.3.188 — engine v33 (unchanged)

- Fix: five controls did nothing under the new CSP, including Hide selected and the app picker.
- Fix: Enter on a card header toggled it twice.
- Tests now scan the js parts, not only index.html.

## v1.3.187 — engine v33 (unchanged)

- WebUI split into `css/app.css` and seven `js/` parts.
- CSP drops both `unsafe-inline` grants.
- Controls carry `data-act`, not `onclick`; inline styles are classes.
- Every card with a header retracts.

## v1.3.186 — engine v33 (unchanged)

- A kernel flashed from inside the root manager can leave the stock kernel running while root still works. The banner is spoofed to match stock, so nothing in the report gave that away and the engine looked broken. The report now says whether root is a loaded module, which settles it on sight.
- `nm` prints the errno when it cannot open its netlink socket. It used to blame `CONFIG_NOMOUNT` for every failure, including a socket the kernel refused with the engine loaded and working.
- The copied report carries the kernel build stamp, and names the device when the market name is empty.
- `verify` no longer calls a field that a newer Suite added drift on every install. Within one Suite version a missing field is still drift.

## v1.3.185 — engine v33 (the engine fixes below need a kernel rebuild)

- Engine: `lseek`, `mmap` and `fsync` on an injected file answer like erofs, and an injected file carries its neighbours' creation time.
- Engine: an unmounting superblock frees its directory nodes, a snapshot read stays in one offset space, and an xattr write takes the right mount.
- Empty directory binds hide instead of injecting, and an all-refused bind is reported, not hidden.
- Whiteouts, the pass lock and bind counts agree across boot, reload and mount; uninstall keeps `binds.list` if unbind fails.
- Hide-list applies pick up package events, and every pane redacts the app a check names.
- The Rules card collapses all six panes, and help text and counts match what runs.
- Build: releases are tagged from Cargo.toml, and the config gate is pinned and tested.

## v1.3.184 — engine v33 (the engine fix below needs a kernel rebuild)

- Engine: a synthesized directory takes an inode above every inode the partition has shown, not just above its directories. On overlayfs those differ, and the old choice could land on a stock directory.
- Checks is a tab of its own, and one Rules card shows the set by module or by file.

## v1.3.183 — engine v33 (the engine fix below needs a kernel rebuild)

- Engine: a hidden app gets the stock file under a stock-shadowing directory rule, and no other caller reuses that inode.
- A wedged `exec` times out, a check and a refresh cannot double-fire, and the confirm dialog keeps focus.
- The header fits a phone, and un-hiding a path asks first.
- Build: the config gate is derived from the engine source, and the screenshots are the four panes that ship.

## v1.3.182 — engine v33 (the engine fixes below need a kernel rebuild)

- Engine: the mirrored stat carries the alignment erofs reports, so `statx` no longer named every injected file by one missing bit.
- An inode band is a device and a range. The overlay check was comparing across devices, and passed a band that was entirely ours.
- `check` is faster: one `su` answers for every sampled path.
- The headline counts what the exit code counts, and never hides an unmeasured check.
- The findings list redacts an appid like every other way out.
- Build: the case gate sees a moved line, a camel-cased key and `module.prop`.

## v1.3.181 — engine v33 (the engine fixes below need a kernel rebuild)

- Detections are shown as information, not alarm. A finding never repaints the page: the status stays green with findings open, and nothing in the diagnostics uses amber, brown or red any more. Red is kept only on the buttons that destroy something, where it describes what the button does. The verdicts themselves are unchanged, and the report, the exit code and the sort order still separate them. Only the presentation changed.
- Recovery flashing works again. The generated recovery installer had lost its `#!/sbin/sh` line to a comment strip, so recovery ran a file with no interpreter and the flash failed with no message on screen. The manager install path invokes it through `sh`, which is why nothing looked wrong. No published release ever carried this; it is now checked at packaging time.
- Engine: an inode invented for an injected file no longer lands on one a file inside a subdirectory already holds. The placer knew only about the files sitting beside it, so two names on one filesystem could report the same inode while each claimed a single link, something nothing real does and one pass over the partition finds.
- Engine: the directory link-count fix now covers every erofs directory rather than only small ones, and a hidden subdirectory no longer leaves the count too high.
- Engine: one generation bump per change to the rule table, instead of two on the add path.
- `nm` refuses a reply shorter than a netlink header rather than reading its length from whatever was in the buffer.
- The status pane counted a pending-reboot check twice, so it could report more open findings than the report below it listed.
- Build: every pinned CI action says which version its commit is again, and the engine compile matrix lets patch fuzz do its job instead of gating it away.

- The existence cloak covered fewer processes than the hiding did. The engine normalises a uid before deciding (`uid % 100000`, plus the sdksandbox remap), so one hide-list entry covers an app in every work profile, clone and sandbox. The cloak compared the raw uid, though, so those same processes were hidden and not absent: `stat` said ENOENT while `truncate` still answered EROFS. The cloak now normalises the same way. Until you flash a kernel carrying it, userspace expands the table instead, and says so if it runs out of room.
- Engine: a `getdents64` whose buffer could not hold even the first entry was read as the end of the directory, which moved the offset into the synthesized range and dropped the whole real listing on the next call.
- Engine: every change to the rule table now bumps the generation a `nm list` dump checks, including the path that puts a replaced rule back after a failure. A dump could previously finish claiming consistency while having skipped a rule.
- Engine: `NM_FLAG_VIRTUAL_DIR` is no longer accepted from userspace: no client sends it, and the engine's own directories set it themselves.
- Engine: a directory that gains synthesized subdirectories reports the matching link count instead of the stock one.
- Absorb no longer drops a redundant `my_*` mount from another namespace at runtime. The in-namespace pass has always refused that, because re-asserting a `my_*` rule on a live system has rebooted a device, and the cross-namespace pass was not applying the same rule.
- Absorb refuses the entries the planner refuses: `.replace` markers, whiteout markers, and symlinks resolving somewhere a non-root process could write.
- A failed install no longer deletes your settings. `customize.sh` removed the stash whether or not the copy succeeded, and said nothing when it had not.
- Verdicts say what they measured. Not finishing a scan, an unreadable mount table, an unreadable namespace, an unreadable pending-reboot list and a failed absence probe were each reported as a clean or failed result; all of them now read as not measured.
- `check` no longer writes. It created the hide-list file as a side effect of reading it, and it now takes the pass lock so it cannot sample the engine halfway through a reload.
- A stale hide-list entry no longer raises a permanent alarm. Retiring an appid the engine was not hiding counted as a failure, which then blocked the mirror rewrite, so the same warning repeated on every apply until reboot.
- Every command and flag has help text. `uid hide` / `uid unhide` are accepted, and `vfs clear` says how to get the rules back.
- The status pane says what it found: a healthy device gets its verdict and a freshness stamp back, findings lead with plain English, and the wrong-kernel first run can produce a bug report instead of pointing at a button that does not exist.
- Build: the release gate escapes the version it greps for, refuses to ship an unknown commit stamp, and parses the generated installer before packaging it. A non-release build now says so in the footer.

## v1.3.180 — engine v33 (unchanged)

- Absorb can now drop a mount from zygote's namespace, which is the one every app inherits: a module that binds with `nsenter` put its mount in every app's table however clean ours was. Only a mount a live injection already serves is dropped, since anything else is content the owning module is the only source of. An app already running keeps the copy it forked with until it is restarted.
- A hiding bind no longer waits for `--include-dirs`. That flag guards a directory bind whose listing an injection would snapshot; a bind carrying no files has no listing to snapshot, so the boot passes take it like any other mount. A debloater that re-creates its binds every boot is now clean without anyone running a command.

## v1.3.179 — engine v33 (unchanged)

- `absorb --include-dirs` un-debloated a device. A bind whose source carries no files is hiding what the ROM ships there, not serving anything; absorb unmounted it, injected the nothing it contained, and reported success while every hidden app came back. Such a bind is now emptied mountlessly (unmount, then whiteout) on the same record that already expires a module tmpfs, so uninstalling the module still restores the directory.
- Absorb will not report a mount absorbed when it served no rule: if nothing replaced the mount it just removed, it hides the directory instead, and says so when it cannot.

## v1.3.178 — engine v33

- Engine v33: synthesized inodes now sit above the partition maximum, so an injected file can no longer land on a shipped file's inode; the range is read with the caller's credentials when the kernel domain cannot read it.
- Status leads with module coverage: served, absorbed, and what the Suite is not serving, with the reason on the row. Notes are gone from the WebUI, Check is Diagnostics off the main path, and Absorb sits with Rules as Absorbable mounts.
- A comment sweep had quietly broken the build stamp, the su source line, Absorb's Scan tags and the WebUI harness. All four are fixed, and tests now read both ends of anything a sweep can rewrite.
- `whiteout add --force` never refused anything; its help said it did.

## v1.3.176 — engine v32 (unchanged)

- Two layout fixes to the Hidden apps list, both introduced by v1.3.174.

## v1.3.174 — engine v32

- The hide list was still reaching shared storage, one file over.
- The status card said "clean" while the engine was down.
- An unexpected value blanked the whole app.
- Warnings you cannot act on are no longer warnings.

## v1.3.173 — engine v31 (unchanged)

- A hook framework's own mounts are information, not a warning.

## v1.3.172 — engine v31 (unchanged)

- A version bump could not be built.
- "will bite later" was the old ladder talking.
- The nav bar covered the last thing you were reading.

## v1.3.171 — engine v31

- The wrong-kernel card could never fire.
- One `:` could kill the boot script.
- `nomount export` shipped the hide list.
- A module could still forge a rule.
- A stacked mount was stranded forever.
- mount and reload disagreed a fourth time.
- The report says what it measured.
- `nomount` is not a command.

## v1.3.170 — engine v30 (unchanged)

- Absorbed rows survived their module's uninstall forever.

## v1.3.169 — engine v30 (unchanged)

- "Other modules' mounts: none", directly above "Already absorbed · 2".

## v1.3.168 — engine v30 (unchanged)

- The same fix, in the copy that mattered.

## v1.3.167 — engine v30 (unchanged)

- "Hidden paths: 0 - Nothing hidden", with two ROM directories hidden.
- The inode-collision check went UNMEASURED once a module was absorbed.
- What the modules exercised, for the record.
- Module content: nothing to inject, correctly.
- The runtime binds (issue #14).

## v1.3.166 — engine v30 (unchanged)

- `lseek(SEEK_DATA)` on a synthesized directory: fixed and boot-verified.

## v1.3.165 — engine v30 (unchanged)

- The engine fix is boot-verified.
- ...and this check now says what it measured.

## v1.3.164 — engine v30 (unchanged)

- New check: every synthesized directory shares an inode with a real.

## v1.3.163 — engine v30 (unchanged)

- "Real mounts: none" sat directly under "1 mount by design".

## v1.3.162 — engine v30 (unchanged)

- The Rules tab counted 260 while every other surface said 257.
- The panes the harness had not walked.

## v1.3.161 — engine v30 (unchanged)

- A device that had switched itself off said "Active", in green.
- ...and a stale paint could overwrite the fix.
- How both were found.

## v1.3.160 — engine v30 (unchanged)

- The two halves of the front page can no longer disagree about the engine.
- `scripts/webui-harness.py`: the WebUI can be run outside a phone.

## v1.3.159 — engine v30 (unchanged)

- Verified: the Magisk entry point.

## v1.3.158 — engine v30 (unchanged)

- A nested RRO was badged as a plain file redirect.
- Found by the category harness, which is the point.

## v1.3.157 — engine v30 (unchanged)

- The card now says when a module is installed but not served.
- `mounts ?` → `mounts unknown`.
- Measured, not changed.

## v1.3.156 — engine v30 (unchanged)

- An unreadable `apkstate.list` invalidated PM's parse of every injected APK.
- A re-absorbed target kept the source it was first absorbed.
- Measured, not changed.
- The `_ghost` cloak does cover the isolated pools.
- `MIN_PATTERN_LITERAL` counts bytes, not characters.
- `metamount`'s flock and `is_hook_framework`.

## v1.3.155 — engine v30 (unchanged)

- ksud is answered from every exit, not four of them.
- the uidwatch reaper tests death, not age.

## v1.3.154 — engine v30 (unchanged)

- `uid unblock` reported a removal it had not made.
- `nomount uid preset` with no name re-derived both kernel cloak tables.
- `boot.log` was unreachable from the app.

## v1.3.153 — engine v30 (unchanged)

- `File injections: mountless`.
- The unmeasured arm asserted the answer.
- Two packaging fallbacks.

## v1.3.152 — engine v30 (unchanged)

- One bootloop guard, not two.
- `NM_MY_HOOKLESS` is gone.

## v1.3.151 — engine v30 (unchanged)

- One content walk, not four.
- One probe harness, not three.
- A second definition of the erofs dirent formula.
- A second `statfs` decode and a second `0xE0F5E1E2`.
- Two of the three renderers of `ghost::Summary`.

## v1.3.150 — engine v30 (unchanged)

- The boot path deleted the one sentence that explains.
- A successful mount pass left no durable record.
- The WebUI's dead end.
- The readme never mentioned `CONFIG_NOMOUNT` on the first screen.

## v1.3.149 — engine v30 (unchanged)

- ### Fixed: Repairs a defect introduced in v1.3.148: the two hidden-app probes had their pipe sizes crossed.

## v1.3.148 — engine v30 (unchanged)

- The manager card said `healthy` while `check` reported FAILED.
- An unreadable mount table rendered as a clean mount posture.
- `check_xattr_agrees_when_hidden` passed when its own case could not arise.
- The verdict line ranked and named the wrong things.
- The "other modules' mounts" chip was dead.
- Two hide-list states rendered as green, counted, hidden apps.
- Two scans reported a green "nothing found" when they had not run.
- Re-arming the guard left "Nothing is being injected" on screen.

## v1.3.147 — engine v30 (unchanged)

- A corrupted download uninstalled the Suite you already had.
- One `mkdir` permanently disarmed the bootloop guard.
- A newline in a module filename forged a rule that `absorb` acted.
- One non-UTF-8 byte anywhere in the mount table stopped all injection.
- `absorb` injected over live mounts and stranded them forever.
- `run_mount` stole other modules' `my_*` binds.
- Three "only copy" records could be lost.

## v1.3.146 — engine v30 (unchanged)

- The notes, held to the same rule.

## v1.3.145 — engine v30 (unchanged)

- The rest of the plan section, audited against the same rule.

## v1.3.144 — engine v30 (unchanged)

- The Suite reports what a detector can see, and stops there.

## v1.3.143 — engine v30 (unchanged)

- "Delete the marker" told you the wrong thing about when it comes back.

## v1.3.142 — engine v30 (unchanged)

- The manager card counted whiteouts as rules; nothing else did.
- A whiteout-only module was reported as contributing nothing.
- A `my_*`-only module was reported as shipping no partition at all.
- `module content not served` double-counted convergence symlinks.
- The incompatibility lint stated a conditional branch as fact.
- `nomount export` reported "File exists" for a directory that does not exist.
- The Magisk boot path wrote a poorer incident record than the KSU.
- The manager card is one short line.

## v1.3.141 — engine v30 (unchanged)

- The incompatibility lint was blind to every `my_*` partition.
- `my_hookless` was read as intent whoever created.
- The bootloop guard bound the boot path and nothing else.
- The `_ghost` cloak went stale on every verb except `mount` and `reload`.
- The `_ghost` uid table was built from `uidhide.cache`, not from the engine.
- `nomount mount` applied every whiteout before every injection.
- An update threw away `absorbed-tmpfs.list` and `apkstate.list`.
- A module deleting ROM content was invisible if the line started with `rm`.

## v1.3.140 — engine v30 (unchanged)

- `updateJson`, so a manager can offer the update in-app.

## v1.3.139 — engine v30 (unchanged)

- A copy out of a ROM partition was reported as a write into.

## v1.3.138 — engine v30 (unchanged)

- ### Fixed: The incompatibility scanner never read the helper scripts its entry points source.

## v1.3.137 — engine v30 (unchanged)

- `bind-mounts its own content`, a fourth module-incompatibility finding.
- The record of what absorb already took over is now visible.
- Recorded rows from uninstalled modules were never retired.

## v1.3.136 — engine v30 (unchanged)

- ### Fixed: `nomount check --json` writes operational warnings to stdout ahead of the document.

## v1.3.135 – v1.3.126 — engine v30 (unchanged)

- The WebUI is organised by task instead of by data model.
- The hero verdict re-checks when the page opens.
- "What apps can see" folds to its verdict line.
- The mountless headline matches the row underneath.
- A card for the mounts other modules make.
- The six collapsible card headers were `<div onclick>`.

## v1.3.125 — engine v30 (unchanged)

- The `_ghost` tables were populated once per boot and never re-synced.
- The mount pass did one `fork`+`exec` of `nm` per rule.
- Four different idioms for `Path` → `CString`, two of them lossy.
- `nm block <uid>` parsed the uid with no overflow bound.
- Unaligned stores in `nm.c`'s batch encoder.
- The zip was not reproducible.
- `nomount check` reports the isolated-process pool setting.
- `nomount ghost sync` and `nomount ghost list`.

## v1.3.124 — engine v30 (unchanged)

- An image-backed module is a note now, not a warning.

## v1.3.123 — engine v30 (unchanged)

- ### Fixed: An incompatibility was reported against the wrong line, a probe instead of the use.

## v1.3.122 — engine v30 (unchanged)

- `check`: "xattr agrees with open for a hidden app".
- `verify` could not see a field that disappeared, and had no test at all.

## v1.3.121 — engine v30 (unchanged)

- The kernel's `_ghost` dump trusted another repository for a NUL.
- A redaction test stopped claiming coverage it could not have.

## v1.3.120 — engine v30 (unchanged)

- A shared `nomount export` published an appid off the hide list.
- Every state file except `binds.list` was a non-atomic `fs::write`.
- `service.sh` validated the boot epoch's two inputs concatenated.
- `package.sh` never enforced the versionCode field widths it reasons about.

## v1.3.119 — engine v30

- An app update permanently killed the absorbed-APK record.
- The Hidden paths card is back in the WebUI.
- `nm_dsnap_make()` cached its remaining failures as verdicts.
- `metamount.sh` could exit without `ksud kernel notify-module-mounted`.
- A genuine uninstall could leave `/data/adb/nomount.bak` behind forever.
- A guard that always passed, in both copies.
- doctor kept its own `is_partition_root`.
- Two hand-rolled `nm list` parsers survived in `whiteout.rs`.

## v1.3.118 — engine v29

- `nomount export` published a hidden app's appid to shared storage.
- An image mounted over the ROM passed every mount check.
- `uidwatch.sh`: the one entry point without the house guards.
- `nm_dsnap_make()` cached "could not ask" as a verdict.
- `nomount_hijack_superblock()` could not report failure.
- `absorb::refresh_app_apks()` re-implemented the one `nm list` parser.
- The last unquoted expansions in the module scripts.
- One `lib.sh`, sourced by all five entry points.

## v1.3.95 – v1.3.117

- WebUI "Tools" tab.
- `pathhide`, end to end.
- Dead `nm` surface.
- The boot-identity knobs and the pathhide forwarder, in the kernel too.
- The status dot answers "is the engine up?", not "is anything wrong?".
- "Idle" is gone.
- "no rules - re-apply" on a device with nothing to apply.
- "Nothing to test" was reported as "did not run".

## v1.3.94

- - An inert SUSFS module is reported as information, not a warning.

## v1.3.93

- - An absent bootcount reads as zero, not as unknown.

## v1.3.92

- - A process that vanished mid-probe is no longer counted as a failed measurement.

## v1.3.91

- Unmeasured stopped being reported as clean.

## v1.3.88

- One findings list instead of seven cards.

## v1.3.81

- - A mount the table says is not there is no longer asserted.

## v1.3.80

- - One inode is not a bucket.

## v1.3.78

- - Each target is applied once, and what cannot work on this device is named.

## v1.3.76

- - An absorb a `my_` bind cannot accept is no longer offered.

## v1.3.69

- The detection audit reports differently.
- `SKIP` is now `N/A` or `UNMEASURED`.
- Every check carries a plain-language line.
- Findings name their owner.
- Findings carry a reachability tag.
- `--json` on `audit`, `doctor`, `selfcheck`.
- The posture shield contradicted the audit.
- The ghost path populator split rule paths on spaces.

## v1.3.48 – v1.3.65

- Engine floor rose to v26.
- The existence cloak went live.
- The state directory's SELinux label was repaired.
- The early absorb pass moved to post-mount.

## v1.3.47

- The audit probe kept root's supplementary groups.

## v1.3.46

- Per-UID hiding leaked through the xattr path.
- The maps/fd cloak announced itself.
- `nm` dispatched on the first character of the command.

## v1.3.17

- `doctor` told KernelSU Next users to delete a working module.

## v1.3.16

- Rules that hide nothing were counted as hidden apps.

## v1.3.15

- `uidscan.sh` + a Scan button.
- `nomount uid preset --globs`.
- The scanner could silently check nothing.
- Globs could not be typed or removed in the WebUI.
- Whiteout paths reached the shell unquoted.

## v1.3.14

- Globs in the hide list.
- `nomount uid preset detectors`.
- The isolated-process control could lie about the kernel's state.
- A bad `packages.list` read could have un-hidden every hidden app.
- A glob can no longer reach a platform UID.
- Per-UID hiding card rebuilt.

## v1.3.13

- A hidden app could still see the shape of what was hidden.
- A hidden app could read through its own SDK-runtime sandbox process.
- "Re-apply" silently unhid every app.
- The hide list and the module-skip list were the same file.
- Apps were unhidden for the first ~10-20 s of every boot.
- An entry for a not-yet-installed app stayed inert until the next reboot.
- `uid apply` could not fail.
- Blocking a platform uid was one keystroke away.

## v1.3.6

- A single Reload deleted every durable whiteout and every absorbed rule.
- Every module-mount counter was a constant zero.
- The posture shield said "fully mountless - zero mounts" while another module was mounting.
- `ro.boot.vbmeta.size` was never set.
- `/data/local/tmp` read as permanently dirty.
- Durable whiteouts did not apply until well after boot.
- `whiteout list` reported a path as hidden when nothing was hiding.
- Packaging silently shipped a stale `nm`.

## v1.3.0

- Injecting over a live mount stranded it in `mountinfo` permanently.

## v1.2.9

- A mount left standing on purpose is now info, not a warning.
- The rules breakdown bar now reads as the same material as the capsules.

## v1.2.8

- `/data/local/tmp` is restored to the owner, mode and SELinux context AOSP ships.

## v1.2.7

- Absorb now leaves every hook framework alone, by what it ships rather than by its name.

## v1.2.6

- Module whiteouts are held to the same rule as manual ones.

## v1.2.5

- `whiteout add` now refuses a target that is not on overlayfs.

## v1.2.4

- Absorb and `doctor` named a skip file that may not exist.

## v1.2.3

- The hook-path skip missed half of Vector's dex2oat paths.

## v1.2.2

- The absorb opt-out no longer depends on knowing a fork's module id.
- A missing skip file no longer fails open.

## v1.2.1

- `absorb-skip` is now `absorb-skip.txt`.

## v1.2.0

- `nomount absorb`: take over bind mounts other modules made.
- `nomount whiteout`: durable whiteouts.
- `/my_*` content is always served.
- `doctor` gained an informational level.
- Boot-time root code execution via the state directory.
- World-writable `/dev` lock that could wedge the mount pass.
- Bind-list locking silently degraded to no locking.
- Module files were permanently relabelled.

## v1.1.2

- Hookless `/my_*` serving (opt-in, `NM_MY_HOOKLESS`).
- Self-manage detection matches across the script and resolves simple vars.

## v1.1.1

- Self-manage detection no longer trips on comments.
- reload re-binds a my_* backing whose source changed.

## v1.1.0

- reload reconciles changed source/kind, not just presence.
- my_* bind hardening.
- Self-manage detection narrowed.
- Partition discovery follows symlinks again.
- reload safety + robustness.

## v1.0.13

- Dynamic resolver mistook `/system`-symlinks for partitions.

## v1.0.12

- Gap-free hot load / unload.

## v1.0.11

- my_* partition support via a scoped bind hybrid.
- `system/<X>` resolution is now dynamic.

## v1.0.10

- Procfs boot-state spoof now rides on the Boot-state toggle.

## v1.0.9

- `/proc/cmdline` + `/proc/bootconfig` boot-state sanitizer.

## v1.0.6

- Cloak scanner is ~8× faster.

## v1.0.5

- Re-arm & enable also clears the incident record.

## v1.0.4

- Cloak scanner is fast and no longer hangs.

## v1.0.3

- Cloak scanner found no Xposed modules.

## v1.0.2

- metamount.sh module counter.

## v1.0.1

- False "per-UID inconsistency" on the manager card at boot.

## v2.1.0 — superseded engine (historical)

- Mountless VFS redirection.
- Hybrid RRO overlay support.
- Self-mounting module blocklist.
- Detection hiding (own footprint).
- Per-app UID isolation.
- Manager & WebUI.
- Per-module manager tags.
- Install-time sha256 integrity check.
