# NoMount as a loadable kernel module (LKM)

This is the engine the Suite zip loads at boot on a kernel without NoMount built
in. It is built from the same engine source as the in-tree build and serves the
same rules. A module cannot patch the kernel's own code, though, so some of its
cloaks reach less. If you can build your kernel, the in-tree engine avoids the
costs below, as long as the build has the cloaks from `kernel_patches`: `hookless/`
alone has none.

Against the in-tree build, in short:

- It is a discrete kernel object, and removes itself from `/proc/modules`,
  `/sys/module` and `/proc/kallsyms` by default (point 1).
- The maps cloak misses `VmSize`/`statm` totals, `map_files/` entries,
  `smaps_rollup` and `PROCMAP_QUERY` (point 3). In both, `mmap()` still shows that
  the address range is in use.
- It needs kprobes and kallsyms.
- It compiles on ten kernel versions; the module ships for the eight GKI KMIs, with
  two builds on 6.18, each load-tested in CI.

## What it costs

**1. A module is a discrete object (hidden by default).** A loadable module is
listed in `/proc/modules`, which is world-readable on most Android builds, and
also has a `/sys/module` directory and symbols in `/proc/kallsyms`. Left there,
anything that greps `/proc/modules` finds it in one read, with no analysis and no
root. The in-tree build has no such surface: the engine is part of the kernel
image and appears nowhere as a discrete object.

So by default `nm_hide.c` takes the module out of `/proc/modules`, `/sys/module`
and `/proc/kallsyms` once it is up, which closes those three for every reader
including root, at the cost of `rmmod` no longer being able to find it
(`insmod nomount.ko hide=0` keeps it listed and unloadable). The guards print
their "armed" lines only on a `hide=0` build, because on a hiding one those
lines put the module's name in the kernel ring buffer a moment before it
unlinks itself - three readers closed and a fourth left open. Warnings still
print either way: they fire when an arm did NOT come up, and then the name in
the log is what lets you find out why.

With `hide=0` you can rename the module, and the name is the only thing renaming changes. A
scanner that lists modules and compares against a known-good set for the device
still sees one that should not be there.

**2. The `/proc/<pid>/maps` spoof works, but by a different route.** The in-tree
build patches one call into `fs/proc/task_mmu.c`:

```c
vfs_map_meta_override(inode, &dev, &ino);   /* inside show_map_vma() */
```

That rewrites the device and inode a mapped file reports, so an injected file
does not stand out in a process's own memory map. A module cannot patch a
compiled-in call site, so this variant reaches the same function with two
kprobes instead - `nm_maps_spoof.c`:

| probe | what it has | what it does |
| :--- | :--- | :--- |
| `show_map_vma(m, vma)` | the VMA, and through `vm_file->f_inode` the inode `vfs_map_meta_override()` needs - it tests `i_op` against NoMount's vtables and reads `i_private` | calls it there, where the VMA still pins the inode, and records the **answer** against this `seq_file` |
| `show_vma_header_prefix(..., dev, ino)` | `dev` in `x5`, `ino` in `x6` | consumes the record and rewrites both registers |

What is parked between the two is the dev/ino pair, not a pointer to the inode
it came from, and the key is the `seq_file` being rendered rather than the task.
The first version stored the inode and keyed on `current`: a slot is only ever
cleared by the probe that consumes it, so a tree that inlined its own copy of
`show_vma_header_prefix()` would fill the table and never drain it, and a later
read would match a recycled `task_struct` and dereference an inode that had been
freed. Resolving at note time means the consuming side dereferences nothing, so
a stale slot is at worst a wrong line. A slot older than a jiffy is reclaimable,
so a table that does fill drains itself instead of wedging.

It takes two because neither function has both halves. The decision itself is
not reimplemented: both variants call the same `vfs_map_meta_override()`.

Some GKI builds inline `show_vma_header_prefix()` into `show_map_vma()` (OnePlus
6.1.141 and 6.1.157), so its arguments never exist. The module checks for that call
at load, and where it is missing a kretprobe on `show_map_vma()` takes over:
its entry asks the same question, and for an injected mapping its return rewrites the
dev and ino in the line just printed, keeping the path in its column
(`nm_maps_line.h`, tested by `tests/maps-line-check.sh`). A line not in the exact
shape the kernel prints is left alone. Others inline `show_map_vma()` into
`show_map()` (an OnePlus 6.12.69 build), so the first probe only ever sees smaps;
there `show_map()` gets the same kretprobe. Stock GKIs inline neither, so CI loads the
module with `maps_rw_vma=1` (rewrite from `show_map_vma()`) and `maps_rw_map=1` (from
`show_map()` alone) to run both on every KMI.

An earlier version of this file said the workaround meant "a kprobe on a static
function, on arm64, with bti and cfi in the way", and left it there. Having
built it: BTI is handled by kprobes themselves, and cfi does not apply - a
pre-handler rewriting registers is not an indirect call, so there is no target
for cfi to check. What *is* real is that both functions are `static` and could
be inlined away on some future kernel, leaving nothing to probe. They are
present on every supported GKI KMI (checked against each `System.map`), and if
registration ever fails the module logs it and carries on with paths redirected
and maps un-spoofed, rather than failing to load.

It compiles on ten kernel versions, 4.9 to 6.18 (`lkm-build.yml`), and the Suite
zip ships it for eight GKI KMIs, 5.10 to 6.18, with two builds on 6.18. On a phone, the maps spoof, the xattr
guard and the self-hide were measured on an OP15 (6.12) in October. In CI the
`lkm-smoke` job of `build.yaml` loads every shipped module with ko-loader on
Google's own GKI build of its KMI under qemu and runs the engine checks there.
6.12 and 6.18 also boot Google's certified images of their other KMI generations.
Those cover the load, the engine, and, from a hide-listed uid, the size guards,
the ghost open guard and the uevent the load would send. The path guards, the
mount filter and the pathhide guards hold no per-call instance: they are kprobe
entry redirects or early returns, and the smoke floods the path and mountinfo
guards with more threads than a kretprobe pool holds. The guards still on
kretprobes are asked again with more calls parked inside them than their pool
has instances, since a full pool runs neither handler.

**3. The maps cloak is here, minus its accounting arm and two vma walkers.** `pathhide` keeps the
root stack's own libraries out of an app's `/proc/<pid>/maps`. Dropping the line
is not the whole job: the mapping is still there, so the same gap is readable
three more ways. `pathhide.c` is derived from the in-tree file (here its path
buffer is allocated at load, and it adds `pathhide_active()`), as `ghost.c` is
(here it adds `ghost_hidden_prefix`/`ghost_hidden_parent` and load-time buffers,
and TracerPid is a redirect on `proc_pid_status` instead of `ghost_tracer_hidden`).
Three of the four readers are closed.

| reader | in-tree | here |
| :--- | :--- | :--- |
| `/proc/<pid>/maps` | `show_map()` returns 0 | kprobe on `show_map`, same early return |
| `/proc/<pid>/smaps` | `show_smap()` returns 0 | kprobe on `show_smap` |
| `/proc/<pid>/numa_maps` | `show_numa_map()` returns 0 | kprobe on `show_numa_map` |
| `/proc/<pid>/map_files/` link | `map_files_get_link()` skips a hidden vma | redirect: `path_put` + `-ENOENT` in the caller's context |
| `/proc/<pid>/map_files/` entries | not instantiated, skipped in readdir | **absent** - the address range still lists |
| `smaps_rollup`, `PROCMAP_QUERY` | `continue` / `goto skip_vma` | **absent** - neither is a plain early return |
| `/proc/<pid>/pagemap` | `pagemap_pmd_range()` returns `pagemap_pte_hole()` | kprobe on `pagemap_pmd_range`, returning the kernel's own `pagemap_pte_hole()` result |
| `PAGEMAP_SCAN` | `pagemap_scan_test_walk()` returns 1 | kprobe on `pagemap_scan_test_walk`, same early return |
| `mincore(2)` | `do_mincore()` returns `-ENOMEM` | redirect of `__arm64_sys_mincore`: runs over the part before the hidden vma, then `-ENOMEM` |
| `VmSize` / `VmPeak` / `statm` | `task_mem()` and `task_statm()` subtract `pathhide_hidden_vm_pages(mm)` | **absent** |

The pagemap guard is the one with no precedent in this module, because it has
to make a compiled-in function return early rather than correct what it
returned - `add_to_pagemap()` is inlined, so the entries cannot be rewritten as
they are emitted. It uses the mechanism arm64 already has for this shape: a
pre-handler puts a value in `x0`, points `pc` at `x30` and returns non-zero,
which is `override_function_with_return()` in `arch/arm64/lib/error-inject.c`
verbatim. `kprobe_breakpoint_handler()` states the contract in a comment. The
value is the kernel's own `pagemap_pte_hole()` result, resolved via kallsyms, so
a hidden vma emits the bytes the kernel emits for a real hole. If that symbol
does not resolve the guard does not arm, because a pagemap guard that emits
*some* real entries is worse than one that declares itself absent.

Hugetlb is uncovered in both builds: `pagemap_ops` also carries
`.hugetlb_entry`, and the in-tree patch touches only `.pmd_entry`.

**Why accounting is missing.** The other three guards read one
`vm_area_struct` the kernel has already handed them, and two of them run with
`mmap_read_lock` already held. The accounting guard cannot:
`pathhide_hidden_vm_pages()` walks every vma in the mm and renders `d_path()`
for each distinct mapped file. That is fine in-tree, where `task_mem()` runs in
process context. It is not fine in a kprobe. On arm64 a kprobe handler is
reached through `el1_dbg()`, which calls `ct_nmi_enter()` and never restores
`DAIF_PROCCTX`, and `kprobes_save_local_irqflag()` runs only afterwards from
`setup_singlestep()` - so handlers run with interrupts disabled, in RCU-NMI
context. A few thousand vmas with a few hundred `d_path()` renders is a few
hundred microseconds with interrupts off, on every read of
`/proc/<pid>/status` and `/proc/<pid>/statm`, which are read constantly. That
is a latency bug, and a bounded or cached version that corrects some reads and
not others is a louder signal than no guard at all.

`pathhide_hidden_vm_pages()` is therefore compiled in with no caller, waiting
for a mechanism that lands in process context. Two would work and neither is a
kprobe: an ftrace redirect on the two functions, whose replacement runs in the
original caller's context where sleeping is allowed; or a per-mm count
maintained as vmas come and go, so the read path is O(1). The second is cheaper
to run and much easier to get subtly wrong - a count that drifts produces
impossible values, which the in-tree `pathhide.c` comments at length about
avoiding. Until one exists, an LKM user's `VmSize` still counts what their
`maps` does not, and a `hide=0` build says so on load.

**Readers that still disagree.** Hiding the maps line without hiding
`map_files` was measured on CPH2745 to produce exactly the contradiction the
in-tree `pathhide.c` comments warn about: adbd read `maps=0 map_files=3`,
zygiskd64 `maps=0 map_files=6`. A cloak whose two views disagree is a louder
signal than the leak it replaced, which is why in tree the maps hunk and the
three `fs/proc/base.c` hunks land in one change. The link guard closes the path
half of that.

What remains: a `map_files` entry still exists under its address range, because
readdir emits entries through `proc_fill_cache()` with no per-entry hook to
fail - so an address present there and absent from `maps` is still visible,
though the path behind it is not. `smaps_rollup`'s totals also still include
hidden vmas. Both are weaker than a path string; both, and the accounting arm,
could use the process-context redirect `mincore` now uses, which is not done.
`tests/lkm-pathhide.sh` checks that no `map_files` link still names a hidden
path; it does not compare the address ranges of the two.

Not every symbol the module imports is exported by a stock GKI. A GKI release
exports only its KMI symbol list, and the DDK trees the modules link against do
not trim, so modpost accepts imports a phone has no `__ksymtab` entry for: 7 on
android16-6.12, up to 51 on android13-5.10 (`d_lookup`, `netlink_rcv_skb`,
`vfs_getxattr`, ... and, on 5.10 and 5.15, `percpu_counter_batch` through the
accounting helper that has no caller). Those resolve only through ko-loader or
`ksud insmod`, which bind them from `/proc/kallsyms`. `lkm/kmi-imports/<kmi>.txt`
names them per KMI, and CI checks each list against a pinned GKI build's
`System.map`: a new one fails the build until it is listed, and a listed one with
no symbol of its own there (inlined or renamed, so kallsyms has nothing to bind)
fails too. The android17-6.18 list is checked on a kernel built from source, which
exports everything, so its imports are checked against the KMI's symbol lists
(`gki/aarch64/symbols/*` at the pinned commit) instead.

**4. Raw size readers.** `ioctl(fd, FIONREAD)` answers `i_size` off the file's
inode before any file operation runs, and an engine inode is shared by every
caller, so a caller the rule hides it from was told the module file's size: a
hidden app saw `/system/etc/hosts` as 56 bytes by `fstat` and `read`, and
2,033,224 by FIONREAD. The in-tree build answers through `nm_fionread_isize()`
from a hook in `fs/ioctl.c`. Here `do_vfs_ioctl()` is inlined into
`__arm64_sys_ioctl` (OP15 6.12.69 and the GKI builds), so the size guard probes
the syscall itself: its entry declines every other command and every file whose
size is the caller's already. For the rest it works out the size the caller is
served and, when the caller's int is mapped, nulls the syscall's argument, so the
kernel's own write fails and writes nothing; the return handler puts the argument
back and writes that size. An int that is not mapped yet (a handler cannot fault it
in) falls back to rewriting what the kernel wrote, which leaves the module copy's
size there for the length of the return path.

Two more readers of the raw inode are covered by the same guard
(`nm_size_probes.c`) instead of a hook. A byte-range lock with `l_whence =
SEEK_END` (`fcntl(F_GETLK)` and friends) measures from `i_size`, and FIOQSIZE
(root and shell only) reports `i_blocks`. Kretprobes on `fcntl_getlk()` and
`fcntl_setlk()` rewrite the range to the size the caller is served before it is
computed and put the caller's fields back, and one on `inode_get_bytes()`
answers a caller served the stock file with that file's bytes. A range that
overflows from the caller's size is refused with `EOVERFLOW`, as stock refuses it,
even where the module copy is smaller. A directory the engine creates keeps its own
`i_size`. One it takes over on erofs or overlayfs is measured from the size `stat`
last gave a served caller, and from the stock `i_size` for a hidden one; two served
callers whose rules are scoped differently share that one value.

**5. What the hidden-path guards leave open.** They answer the calls that name a path.
A listing of the folder it sits in still shows the name, so a `ghostpaths` entry in a
folder apps can list (`/dev/socket`, shared storage) reads as listed but absent;
`nomount ghost sync` and the doctor name such entries. For an `@name` socket,
`connect()` answers that nobody is there while `bind()` still answers that the name is
taken. In a folder the caller can write, creating a hidden name is refused, where an
absent one would be created. Where `inode_get_bytes()` is inlined (GKI
6.18.32), FIOQSIZE tells a hidden caller the module file's size; the SELinux rules for
apps refuse that ioctl.

On `/proc`, the pids of a concealed app are left to `hidepid=2` where it is mounted, as
Android does, since any other answer would single them out.

## When it is the right choice

- A kernel you cannot rebuild, where in-tree is not on the table at all.
- Bring-up and bisecting: `insmod` / `rmmod` beats a flash-and-reboot cycle when
  you are chasing one behaviour. Note that `rmmod` only works until the engine
  takes its first rule: hijacking a directory points its `inode->i_op` at a copy
  of its vtable that the VFS will not let us put back, so from the first rule
  onward the module pins itself and `rmmod` returns `-EBUSY`. Unload before the
  Suite's boot scripts program rules, or reboot.
- A device whose KMI you can match but whose source you do not have.

If you *can* build the kernel, build it in-tree. See the repository root readme.

## What to use instead

| | surface it adds |
| :--- | :--- |
| **in-tree** (`CONFIG_NOMOUNT=y`) | none |
| **KPM** (`kpm/`, on the `KPM` branch - not on `main`) | a KernelPatch module; no `lsmod` entry, and the same maps spoof through KernelPatch hooks. Capped at kernel 6.6 and older by KernelPatch itself, and it bootlooped every OP15 ReSukiSU build it was tried on. Listed for completeness; it is not a recommendation, and the branch is parked |
| **LKM** (here) | none in `/proc/modules`, `/sys/module` or kallsyms by default (`hide=0` keeps it listed); the maps spoof works, via kprobes; the maps cloak misses the readers in point 3 |

## Building

```
make -C /path/to/kernel/source M=$PWD modules
```

The engine source is not copied - `nomount_lkm.c` includes
`../hookless/src/nomount.c` so there is exactly one copy of the engine in this
repository, and this variant cannot silently drift from the in-tree one.

### Building it in CI

Two jobs build it, in two different workflows, and the difference between them
is the difference between "it still compiles" and "here is a module you can
load". A third proves the second.

| where | what it does | cost |
| :--- | :--- | :--- |
| **`.github/workflows/lkm-build.yml`** - *NoMount LKM - out-of-tree build* | compile gate across all ten kernels, on every push to `main` touching `lkm/**`, `hookless/src/**` or the workflow itself. Stops at `modules_prepare`, so there is no `Module.symvers` and modpost cannot tell an exported symbol from a missing one. Its `.ko` is not evidence of anything. Dispatchable with `only: 4.9,6.12` to run a subset. | ~10 min |
| **the `kmi-modules` job in `.github/workflows/build.yaml`** | the nine modules that ship. The two android17-6.18 rows, one per KMI generation, build against that generation's KMI branch at a pinned commit (their image's own tree is the -lts branch) and ship an empty `__versions`. One job per module in `ghcr.io/ylarod/ddk:<kmi>`, a digest-pinned image whose tree already has a real `Module.symvers`, so modpost checks every import against an export table - the untrimmed one; `lkm-smoke` checks them against what a stock GKI exports. The 6.18 rows have no `Module.symvers` (`modules_prepare` writes none), so modpost checks nothing there, and they fail unless the tree keeps the per-task stack guard the GKI uses. Output is `nomount-<kmi>.ko` (6.18: `nomount-<kmi>-<gen>.ko`), staged into `module/lkm/` and packaged into the zip. | ~5 min |
| **the `lkm-smoke` job in `.github/workflows/build.yaml`** | takes each module, ko-loader and `nm` out of the packaged zip, checks the module's imports against `lkm/kmi-imports/<kmi>.txt` and the GKI's `System.map` (6.18: the KMI's symbol lists), boots Google's GKI build of that KMI (`kernel/prebuilts/<ver>/arm64`, pinned by commit and sha256; 6.18: the `gki-src-kernel` build), plus the certified boot images of the other 6.12 and 6.18 generations, under qemu, loads the module and runs `tests/qemu/smoke.py`'s checks. | ~3 min |

There is no dispatch-only "build me a loadable module" workflow. An earlier
version of this file described one, with `kernel_repo`/`kernel_ref`/`defconfig`
inputs; it never existed in this repository. To get a module for a kernel the
DDK images do not cover, build it yourself against that kernel's own tree -
`make -C <ktree> M=$PWD modules` from `lkm/`, which is what the top of this file
documents.

**A `.ko` from the zip is not bound to your kernel by its filename.** An
out-of-tree module requires a matching vermagic, and with `CONFIG_MODVERSIONS`
matching symbol CRCs too, and a GKI `.ko` built for `android16-6.12` will
refuse a 6.12 kernel from a different point release - correctly. That is what
`module/bin/ko-loader-arm64` is for. It rewrites vermagic to whatever the kernel
asks for and pre-resolves the module's undefined symbols out of `/proc/kallsyms`,
writing each address in as `SHN_ABS`. `simplify_symbols()` only version-checks
`SHN_UNDEF` symbols, so those per-symbol CRCs are never compared. `ksud insmod`
does the same two things. On a stock GKI one of the two is required: plain
`insmod` stops at the first import outside the KMI symbol list ("Unknown
symbol", or "Protected symbol" for an unsigned module on 6.6+), and every module
has some (see `lkm/kmi-imports/`). Two checks still run first and stay in force:
the `module_layout` CRC from the module's own `__versions` section, and on 6.6+
the size of `struct module`. CI pins each KMI's own `module_layout` value and
fails a module that carries another. The android16-6.12 and android17-6.18
modules ship an empty `__versions`, so neither CRC is checked and the first load
logs "nomount: no symbol version for module_layout". On 6.12 the DDK image computes
different CRCs from Google's for every symbol, and `module_layout` itself differs
per KMI generation (5: 6.12.23 and .38, 6: 6.12.74, 7: 6.12.97), so a module
carrying one generation's row loads on no other.

**6.18 has one module per KMI generation.** The generation is the number after
`androidNN-` in `uname -r`. Generation 6 moved `current` from `sp_el0` to
`tpidrro_el0`, and the compiler builds that register into every function, so a
module of the wrong generation panics the kernel; none of the checks above sees it.
CI stamps `nomount_gen=` into those modules (`make ... NM_KMI_GEN=5`),
`module/lkm-load.sh` inserts none whose stamp differs from the running kernel's, and
the module's init checks that `current` is a task before doing anything else. A
module you build for your own 6.18 kernel needs the stamp, or that kernel's exact
release in its vermagic. Past those checks, loading is a bet on "same KMI => same
struct layout", the GKI contract, which is why `module/lkm-load.sh` uses neither
ko-loader nor `ksud insmod` for a module whose KMI it had to guess; such a module
loads only on a kernel that exports everything it imports. To see what you have:

```
cat /proc/version      # on the phone
modinfo nomount-<kmi>.ko | grep vermagic
```

If those disagree and ko-loader did not reconcile them, `insmod` refuses the module.
On a `CONFIG_MODVERSIONS` kernel a CRC refusal (*"disagrees about version of symbol
..."*) names the symbol, not the release string, which those kernels do not compare.
It says the CRCs differ, not why: on 6.12 every CRC the DDK image computes differs
from Google's, struct layouts or not. `boot.log` carries the kernel's line for a
failed load (`kernel: nomount: ...`).

### Testing the pathhide guards on a device

`../tests/lkm-load.sh` is a host-side unit test for the installer's `.ko`
search order and does not touch a kernel. The guards are kprobes, so they need
a device with the module loaded, a kernel that has no NoMount built in, the
Suite installed (or the client's path as a second argument) and at least one
hidden path. From the repository root:

```
clang --target=aarch64-linux-android31 -O2 -static tests/pathhide-probe.c -o pathhide-probe
adb push pathhide-probe /data/local/tmp/
adb push tests/lkm-pathhide.sh /data/local/tmp/
adb shell su -c 'sh /data/local/tmp/lkm-pathhide.sh /data/local/tmp/pathhide-probe'
```

It maps two identical files - a control under `/data/local/tmp` and a subject
under `/data/adb`, which the shipped rule set covers - and asks `maps`,
`pagemap` and `mincore` about each. The control case is what proves the probe
works; if the control comes back hidden, the test is broken, not the cloak.
