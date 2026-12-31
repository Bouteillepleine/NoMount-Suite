#!/usr/bin/env python3
"""Boot an arm64 kernel under qemu and run the engine smoke checks in it.

  builtin: a kernel with CONFIG_NOMOUNT=y (hookless-matrix's link job)
  lkm:     a stock GKI kernel; the init loads --ko with --loader (ko-loader) first

The initramfs holds tests/qemu/smoke-init.c as /init, the nm client, an erofs and an ext4
victim image and a module tree. Every check the mode expects must report PASS (or XFAIL, for
a name in tests/qemu/xfail); a missing check, a FAIL, an XPASS, no END line, a qemu that does
not power off, a kernel splat after BEGIN, or an LKM line saying a guard or one of its probes is
off all fail the run (a probe line may be excused per KMI in tests/qemu/xfail). --maps-rw 1|2 loads
the module with maps_rw_vma=1|maps_rw_map=1 and also needs the line saying it took; --bl 1|2
loads it with bl=1|2 and hide=0 (its lines are quiet on a hidden load), so module_listed stands in
for uevent_quiet and module_hidden, and needs a line saying it patched (1) or would patch (2).
--bl-like LOG (with --bl 1) also needs every redirect a --bl 2 run's LOG said it would patch to
be patched. --bl-hidden keeps hide=1 with --bl, the load users get, and runs the full set.
--pkvm boots with EL2 and kvm-arm.mode=protected, where the hypervisor's sections are not the
kernel's to read, and needs the line saying protected mode came up.
"""
import argparse
import gzip
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))

COMMON = [
    "engine_answers",
    "rules_added_erofs", "served_bytes_erofs", "served_stat_erofs", "injected_listed_erofs",
    "injected_bytes_erofs", "maps_devino_erofs", "smaps_devino_erofs",
    "rules_added_ext4", "served_bytes_ext4", "served_stat_ext4", "injected_listed_ext4",
    "injected_bytes_ext4", "maps_devino_ext4", "smaps_devino_ext4",
    "dio_eof_erofs", "dio_eof_ext4", "dio_unaligned_erofs", "dio_unaligned_ext4",
    "dio_short_erofs", "dio_short_ext4", "ioc_flags_erofs", "ioc_flags_ext4",
    "seek_end_erofs", "list_shape_erofs", "list_shape_made", "list_shape_moved", "nested_rule", "retyped_mode",
    "dir_number", "numbers_apart",
    "retyped_back_mode",
    "slab_names",
    "hidden_stock_bytes", "hidden_stat_stock", "hidden_no_injected", "xattr_hidden", "lock_eof_hidden",
    "fioqsize_hidden", "fionread_hidden", "fionread_cow_hidden", "lock_dir_hidden", "lock_overflow_hidden",
    "fionread_spin_hidden", "setlkw_pool_hidden", "cached_cold_hidden", "cached_warm_hidden",
    "cached_wo_served", "cached_wo_hidden", "cached_wodir_hidden", "inotify_added_quiet",
    "hidden_unblock",
    "maps_devino_ovl", "del_restores", "clear_restores_listing",
    "ovl_hidden_first", "ovl_served_after_hidden", "cached_ovl_hidden", "cached_gone_hidden",
    "cached_moddir_hidden", "xattr_public", "inotify_public_added", "cached_after_clear",
    "app_file_served", "app_file_deleted", "app_file_replaced", "app_file_no_link", "app_file_mounted", "app_folder_mounted",
    "app_file_on_disk", "app_file_kept",
    "apex_file_added", "apex_unmounted",
    "setxattr_freeze",
]
EXPECTED = {
    # The open gate is in-tree only: out of tree that row reads EAGAIN.
    "builtin": COMMON + ["cached_wo_cross"],
    "lkm": ["module_loaded", "uevent_quiet", "module_hidden", "prio_conceal_hidden",
            "fifo_pool_hidden", "open_guard_quiet_hidden",
            "ghost_errno_hidden", "opath_owner_hidden", "ghost_creat_hidden",
            "owner_errno_hidden", "ghost_unsearchable_hidden", "ghost_rows_hidden",
            "proc_pid_hidden", "rename_onto_hidden", "remove_slash_hidden",
            "flood_hidden", "mountinfo_hidden", "statmount_hidden", "open_guard_no_trunc", "map_files_hidden",
            "map_files_root_exempt", "abstract_sock_hidden"] + COMMON,
}

STOCK_HOSTS = "127.0.0.1 localhost\n::1 ip6-localhost\n"
MODULE_HOSTS = "# NoMount smoke: served from the module\n127.0.0.1 localhost\n0.0.0.0 ads.example\n"
MODULE_INJECTED = "injected by the smoke module\n"
FS_UUID = "4e4d534d-4f4b-4500-8000-000000000001"

SPLAT = re.compile(
    r"(BUG:|Oops|Kernel panic|KASAN|UBSAN|WARNING:|Call trace:|CFI failure|"
    r"Unable to handle kernel|kernel BUG|list_(add|del) corruption|refcount_t:|"
    r"soft lockup|hard LOCKUP|rcu_.* detected stalls|blocked for more than)")
RESULT = re.compile(r"NMSMOKE (PASS|FAIL|XFAIL|XPASS) ([a-z0-9_]+)")
# The LKM's pr_warn lines for a whole guard left off.
GUARD_OFF = re.compile(r"nomount: (guard \S+ +OFF \(|NO guard armed|\d+ of \d+ guards armed, \d+ "
                       r"unavailable - |[a-z ]+ off: )")
# And for one probe of a guard that still counts as armed: one surface left open.
PROBE_OFF = re.compile(r"(^|\] ?)nomount: .*(cannot (probe|redirect)|staying visible|is inlined into|"
                       r"not inside nm_rd_call)")
# An xfail line `warn:<text> [kmi ...]` excuses the PROBE_OFF lines that contain <text>.
WARN = "warn:"


class Cpio:
    """newc archive with fixed metadata, so the same inputs give the same bytes."""

    def __init__(self):
        self.buf = io.BytesIO()
        self.ino = 1

    def _entry(self, name, mode, data=b"", rdev=(0, 0)):
        hdr = "070701" + "".join("%08x" % v for v in (
            self.ino, mode, 0, 0, 1, 0, len(data), 0, 0, rdev[0], rdev[1], len(name) + 1, 0))
        self.ino += 1
        self.buf.write(hdr.encode() + name.encode() + b"\0")
        self.buf.write(b"\0" * (-(110 + len(name) + 1) % 4))
        self.buf.write(data)
        self.buf.write(b"\0" * (-len(data) % 4))

    def dir(self, name):
        self._entry(name, 0o040755)

    def file(self, name, data, mode=0o644):
        self._entry(name, 0o100000 | mode, data)

    def chardev(self, name, major, minor):
        self._entry(name, 0o020600, rdev=(major, minor))

    def finish(self):
        self._entry("TRAILER!!!", 0)
        return gzip.compress(self.buf.getvalue(), compresslevel=9, mtime=0)


def sh(*cmd, **kw):
    subprocess.run(cmd, check=True, **kw)


TWIN_NAMES = ["file%03d%s.apk" % (i, "-long" * (i % 7)) for i in range(240)] + ["file120x.apk"]


def victim_tree(root):
    # The two lower layers of the overlay ovl_maps_check and overlay_checks mount on /o.
    for name in ("ovl/stock.bin", "ovl2/other.bin", "ovl/repl.bin", "ovl/wo.bin",
                 "ovl/app/Stock/Stock.apk", "ovl2/app/Two/Two.apk", "app/Stock/Stock.apk", "fw/one/f"):
        os.makedirs(os.path.dirname(os.path.join(root, name)), exist_ok=True)
        with open(os.path.join(root, name), "wb") as f:
            f.write(b"o" * 6000)
    # Pairs for list_shape_*: stock has in twin/ and pair/ what the engine makes of grow/ and
    # of two folders that are not there. twin/ spans blocks.
    for d, names in (("twin", TWIN_NAMES), ("grow", [n for n in TWIN_NAMES if n != "file120x.apk"]),
                     ("pair", ("in1", "in2"))):
        os.makedirs(os.path.join(root, d))
        for n in names:
            with open(os.path.join(root, d, n), "w") as f:
                f.write("t\n")
    os.makedirs(os.path.join(root, "void"))
    etc = os.path.join(root, "etc")
    os.makedirs(os.path.join(etc, "sub"))
    os.makedirs(os.path.join(etc, "wo"))
    files = {
        "hosts": STOCK_HOSTS,
        "a.conf": "a\n",
        "b.conf": "bb\n",
        "fstab.stub": "none\n",
        "sub/c.conf": "c\n",
        "sub/big.bin": "s\n",
        "wo/d.conf": "d\n",
        # Larger than the module copy: a lock past its end overflows only from the stock size.
        "shrink.conf": "s" * 600 + "\n",
    }
    for rel, text in files.items():
        with open(os.path.join(etc, rel), "w") as f:
            f.write(text)


def build_images(work):
    tree = os.path.join(work, "victim")
    victim_tree(tree)
    erofs = os.path.join(work, "victim.erofs")
    ext4 = os.path.join(work, "victim.ext4")
    sh("mkfs.erofs", "-T0", "--all-root", "-U" + FS_UUID, erofs, tree, stdout=subprocess.DEVNULL)
    sh("mkfs.ext4", "-q", "-F", "-O", "^has_journal", "-E", "root_owner=0:0", "-U", FS_UUID, "-d", tree, ext4, "8M")
    # After -d, so last/stock gets the highest number whatever order mkfs copies in.
    for d in ("/last", "/last/stock"):
        sh("debugfs", "-w", "-R", "mkdir " + d, ext4, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    # Empty: the init copies the module tree in, so the files stay root's.
    module = os.path.join(work, "module.ext4")
    sh("mkfs.ext4", "-q", "-F", "-O", "^has_journal", "-E", "root_owner=0:0", "-U", FS_UUID, module, "8M")
    # With a journal: a delete that goes to the wrong file only shows through ext4's orphan list.
    writable = os.path.join(work, "writable.ext4")
    sh("mkfs.ext4", "-q", "-F", "-E", "root_owner=0:0", "-U", FS_UUID, writable, "8M")
    return erofs, ext4, module, writable


def build_init(cc, work):
    out = os.path.join(work, "init")
    sh(cc, "-static", "-pthread", "-O2", "-Wall", "-Wextra", "-Werror", os.path.join(HERE, "smoke-init.c"), "-o", out)
    return out


def read(path):
    with open(path, "rb") as f:
        return f.read()


def initramfs(args, work):
    erofs, ext4, module, writable = build_images(work)
    init = build_init(args.cc, work)
    c = Cpio()
    for d in ("dev", "proc", "sys", "v", "x", "o", "bin", "mnt", "m", "m/v", "m/v/etc", "m/v/etc/sub", "m/x",
              "m/x/etc", "m/x/etc/sub", "m/o", "m/v/moved", "m/v/nest"):
        c.dir(d)
    c.chardev("dev/console", 5, 1)
    c.chardev("dev/ttyAMA0", 204, 64)
    c.chardev("dev/kmsg", 1, 11)
    c.chardev("dev/null", 1, 3)
    c.chardev("dev/loop-control", 10, 237)
    for r in ("v", "x"):
        c.file("m/%s/etc/hosts" % r, MODULE_HOSTS.encode())
        c.file("m/%s/etc/injected.conf" % r, MODULE_INJECTED.encode())
        # Three blocks where the stock file has one: FIOQSIZE tells the two copies apart.
        c.file("m/%s/etc/sub/big.bin" % r, b"M" * 12288)
        c.file("m/%s/etc/shrink.conf" % r, b"m\n")
    # Added names for the RESOLVE_CACHED checks: one nothing served looks up, one it holds open.
    c.file("m/o/inj.bin", b"i" * 5000)
    c.file("m/o/repl.bin", b"r" * 7000)
    c.file("m/o/Mod.apk", b"m" * 5000)
    c.file("m/v/etc/cold.conf", b"cold\n")
    c.file("m/v/etc/warm.conf", b"warm\n")
    for n in ("moved/in1", "moved/in2", "nest/orig.txt", "inner.txt"):
        c.file("m/v/" + n, b"t\n")
    c.file("init", read(init), 0o755)
    c.file("bin/nm", read(args.nm), 0o755)
    c.file("victim.erofs", read(erofs))
    c.file("victim.ext4", read(ext4))
    c.file("module.ext4", read(module))
    c.file("writable.ext4", read(writable))
    if args.mode == "lkm":
        c.file("nomount.ko", read(args.ko), 0o600)
        c.file("bin/loader", read(args.loader), 0o755)
    out = os.path.join(work, "initramfs.cpio.gz")
    with open(out, "wb") as f:
        f.write(c.finish())
    return out


def boot(args, rd, log):
    append = "console=ttyAMA0 panic=-1 nmsmoke.mode=%s" % args.mode
    if args.xfail:
        append += " nmsmoke.xfail=%s" % args.xfail
    if args.maps_rw:
        append += " nmsmoke.maps_rw=%d" % args.maps_rw
    if args.bl:
        append += " nmsmoke.bl=%d" % args.bl
    if args.bl_hidden:
        append += " nmsmoke.bl_hidden=1"
    machine = "virt"
    if args.pkvm:
        machine += ",virtualization=on,gic-version=3"
        append += " kvm-arm.mode=protected"
    cmd = [args.qemu, "-M", machine, "-cpu", args.cpu, "-smp", "2", "-m", "1536",
           "-display", "none", "-monitor", "none", "-serial", "stdio", "-nic", "none", "-no-reboot",
           "-kernel", args.kernel, "-initrd", rd, "-append", append]
    print("+ " + " ".join(cmd), flush=True)
    t0 = time.monotonic()
    lines = []
    with open(log, "w", errors="replace") as lf:
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT)
        timed_out = False
        os.set_blocking(p.stdout.fileno(), False)
        pending = b""
        while True:
            chunk = p.stdout.read()
            if chunk:
                pending += chunk
                *done, pending = pending.split(b"\n")
                for raw in done:
                    line = raw.decode(errors="replace").rstrip("\r")
                    lines.append(line)
                    lf.write(line + "\n")
                    print(line, flush=True)
            elif p.poll() is not None:
                break
            else:
                time.sleep(0.05)
            if time.monotonic() - t0 > args.timeout:
                timed_out = True
                p.kill()
                p.wait()
                break
        if pending:
            lines.append(pending.decode(errors="replace"))
    return lines, timed_out, time.monotonic() - t0


def expected(args):
    want = EXPECTED[args.mode]
    if args.bl and not args.bl_hidden:
        want = ["module_listed"] + [n for n in want if n not in ("uevent_quiet", "module_hidden")]
    return want


def verdict(args, lines, timed_out):
    problems = []
    begin = next((i for i, l in enumerate(lines) if "NMSMOKE BEGIN" in l), None)
    end = next((i for i, l in enumerate(lines) if "NMSMOKE END" in l), None)
    if timed_out:
        problems.append("qemu did not power off within %d s" % args.timeout)
    if begin is None:
        problems.append("the init never started (no NMSMOKE BEGIN): the kernel did not boot to userspace")
    if end is None:
        problems.append("no NMSMOKE END line: the init died or hung before finishing")
    if begin is not None and "mode=%s " % args.mode not in lines[begin]:
        problems.append("the init ran in another mode than %s: %s" % (args.mode, lines[begin]))
    seen = {}
    for l in lines:
        m = RESULT.search(l)
        if m:
            seen.setdefault(m.group(2), []).append(m.group(1))
    want = expected(args)
    xfail = set(filter(None, args.xfail.split(","))) if args.xfail else set()
    for name in sorted(xfail - set(want)):
        problems.append("--xfail names %s, which this mode does not run" % name)
    missing = [n for n in want if not seen.get(n)]
    if missing:
        problems.append("%d of %d checks did not report, and a check that does not run cannot pass: %s"
                        % (len(missing), len(want), ", ".join(missing)))
    for name in want:
        got = seen.get(name)
        if not got:
            continue
        if len(got) != 1:
            problems.append("%s reported %d times: %s" % (name, len(got), got))
        elif got[0] in ("FAIL", "XPASS"):
            problems.append("%s: %s" % (name, got[0]))
    for name in sorted(set(seen) - set(want)):
        if "FAIL" in seen[name] or "XPASS" in seen[name]:
            problems.append("%s: %s" % (name, seen[name]))
    if begin is not None:
        for l in lines[begin:]:
            if "NMSMOKE" not in l and SPLAT.search(l):
                problems.append("kernel log after BEGIN: %s" % l.strip())
    printed = set()
    for l in lines:
        if GUARD_OFF.search(l):
            problems.append("guard off: %s" % l.strip())
        elif PROBE_OFF.search(l):
            known = [w for w in args.xwarn if w in l]
            printed.update(known)
            if not known:
                problems.append("probe off: %s" % l.strip())
    for w in args.xwarn:
        if w not in printed:
            problems.append("tests/qemu/xfail excuses %s%s, which this run did not print - drop the line"
                            % (WARN, w))
    if args.maps_rw:
        want_rw = "nomount: maps spoof: line rewrite forced on %s" % (
            "show_map_vma" if args.maps_rw == 1 else "show_map")
        if not any(want_rw in l for l in lines):
            problems.append("maps_rw=%d did not take: no \"%s\" line" % (args.maps_rw, want_rw))
        # Before 6.8 maps_devino_ovl gives the rewrite a line to change; from 6.8 there is none.
        v = re.search(r"-(\d+)\.(\d+)$", args.kmi or "")
        did = "nomount: maps spoof: rewrote a line (forced)"
        if v and (int(v.group(1)), int(v.group(2))) < (6, 8) and not any(did in l for l in lines):
            problems.append("maps_rw=%d never rewrote a line: no \"%s\" line" % (args.maps_rw, did))
    if args.pkvm and not any(PKVM_UP.search(l) for l in lines):
        problems.append("protected KVM did not come up: no \"Protected hVHE/nVHE mode initialized\" line")
    if args.bl:
        bl = [l for l in lines if "nomount: bl: " in l]
        for l in bl:
            if "failed" in l or "redirects stay kprobes" in l:
                problems.append("bl=%d: %s" % (args.bl, l.strip()))
    if args.bl and not args.bl_hidden:
        took = "redirected at" if args.bl == 1 else "would patch"
        if not any(took in l for l in bl):
            problems.append("bl=%d did not take: no \"nomount: bl: ... %s\" line" % (args.bl, took))
        if args.bl == 2 and args.bl_expect:
            problems += bl_drift(bl, args.bl_expect)
        for sym in bl_promised(args.bl_like) if args.bl == 1 and args.bl_like else []:
            if not any("nomount: bl: %s redirected at" % sym in l for l in bl):
                problems.append("bl=1: %s stayed a kprobe, but the bl=2 run would patch it" % sym)
        # Reached only through the syscall table from 6.1, exported from 6.6: entry patches.
        v = re.search(r"-(\d+)\.(\d+)$", args.kmi or "")
        kv = (int(v.group(1)), int(v.group(2))) if v else (0, 0)
        entry = [("__arm64_sys_getpriority", (6, 1)), ("vfs_getattr", (6, 6))]
        for sym, since in entry if args.bl == 1 else []:
            want_e = "nomount: bl: %s redirected at its entry" % sym
            if kv >= since and not any(want_e in l for l in bl):
                problems.append("bl=1: %s is not entry-patched on %s" % (sym, args.kmi))
    for l in lines:
        if "was not in the shape" in l:
            problems.append("maps line rewrite refused a line: %s" % l.strip())
    for l in lines:
        if "Kernel panic" in l and not any(l.strip() in p for p in problems):
            problems.append("kernel log: %s" % l.strip())
    passed = sum(1 for n in want if seen.get(n) == ["PASS"])
    xfailed = sorted(n for n in want if seen.get(n) == ["XFAIL"])
    return problems, passed, xfailed


PKVM_UP = re.compile(r"Protected [hn]VHE mode initialized successfully")


def bl_drift(bl, path):
    """What a bl=2 run says about each redirect, against the reviewed list for this kernel.

    bl=1 is only held to bl=2, and one scanner writes both: a scanner that finds nothing
    leaves a kprobe in each, which works and passes. Call-site counts are the compiler's."""
    got = {}
    for l in bl:
        m = re.search(r"nomount: bl: (\S+) (would patch its entry|would patch \d+ sites|stays a kprobe)", l)
        if m:
            got[m.group(1)] = ("entry" if m.group(2).endswith("entry") else
                               "calls" if m.group(2).endswith("sites") else "kprobe")
    with open(path) as f:
        want = dict(l.split() for l in f if l.strip() and not l.startswith("#"))
    return ["bl=2: %s is %s, %s lists %s" % (s, got.get(s, "absent"), path, want.get(s, "nothing"))
            for s in sorted(set(got) | set(want)) if got.get(s) != want.get(s)]


def bl_promised(log):
    """The redirects a bl=2 run's console log said it would patch."""
    syms = []
    with open(log, errors="replace") as f:
        for l in f:
            m = re.search(r"nomount: bl: (\S+) would patch", l)
            if m and m.group(1) not in syms:
                syms.append(m.group(1))
    if not syms:
        sys.exit("smoke: %s names no redirect a bl=2 run would patch" % log)
    return syms


def known_issues(path, kmi=None, image=None):
    """Lines are `check [kmi ...]  # why` or `warn:<text> [kmi ...]  # why`; one that names KMIs
    or certified images is known only on those."""
    names = []
    with open(path) as f:
        for l in f:
            words = l.split("#", 1)[0].split()
            if words and (len(words) == 1 or {kmi, image} & set(words[1:])) and words[0] not in names:
                names.append(words[0])
    return names


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--kernel", required=True)
    ap.add_argument("--nm", required=True, help="nm client built static for arm64")
    ap.add_argument("--mode", choices=sorted(EXPECTED), default="builtin")
    ap.add_argument("--ko")
    ap.add_argument("--loader")
    ap.add_argument("--maps-rw", type=int, choices=(1, 2),
                    help="force the LKM's maps line rewrite: 1 from show_map_vma, 2 from show_map")
    ap.add_argument("--bl", type=int, choices=(1, 2),
                    help="load the LKM with bl=1 (branch-link redirects) or bl=2 (dry run)")
    ap.add_argument("--bl-like", metavar="LOG",
                    help="with --bl 1: every redirect a bl=2 run's console LOG would patch must patch")
    ap.add_argument("--bl-expect", metavar="FILE",
                    help="with --bl 2, the reviewed list of redirects for this kernel (tests/qemu/bl)")
    ap.add_argument("--bl-hidden", action="store_true",
                    help="with --bl: keep hide=1, as users load it, and run the full set")
    ap.add_argument("--pkvm", action="store_true",
                    help="boot with EL2 and kvm-arm.mode=protected")
    ap.add_argument("--xfail", default=None,
                    help="comma-separated checks known to fail today (default: tests/qemu/xfail)")
    ap.add_argument("--kmi", help="the booted kernel's KMI, for the KMI-scoped lines of tests/qemu/xfail")
    ap.add_argument("--image", help="the certified GKI image booted, for the lines of tests/qemu/xfail that name one")
    ap.add_argument("--cc", default="aarch64-linux-gnu-gcc")
    ap.add_argument("--qemu", default="qemu-system-aarch64")
    # android12-5.10 (5.10.43) hangs before its first printk on -cpu max under QEMU 8.2.
    ap.add_argument("--cpu", default="max,pauth-impdef=on")
    ap.add_argument("--timeout", type=int, default=600)
    ap.add_argument("--log", default="smoke-console.log")
    args = ap.parse_args()
    known = known_issues(os.path.join(HERE, "xfail"), args.kmi, args.image or None)
    if args.xfail is None:
        args.xfail = ",".join(n for n in known if not n.startswith(WARN))
    args.xwarn = [n[len(WARN):] for n in known if n.startswith(WARN) and n != WARN and args.mode == "lkm"]
    if args.mode == "lkm" and not (args.ko and args.loader):
        ap.error("--mode lkm needs --ko and --loader")
    if args.maps_rw and args.mode != "lkm":
        ap.error("--maps-rw needs --mode lkm")
    if args.bl and args.mode != "lkm":
        ap.error("--bl needs --mode lkm")
    if (args.bl_like or args.bl_hidden) and not args.bl:
        ap.error("--bl-like and --bl-hidden need --bl")
    if args.bl_like and args.bl != 1:
        ap.error("--bl-like needs --bl 1")
    if args.bl_like and args.bl_hidden:
        ap.error("--bl-like reads the redirect lines a hidden load does not print")
    for tool in (args.cc, args.qemu, "mkfs.erofs", "mkfs.ext4", "debugfs"):
        if not shutil.which(tool):
            sys.exit("smoke: %s is not installed" % tool)

    work = tempfile.mkdtemp(prefix="nmsmoke-")
    try:
        rd = initramfs(args, work)
        lines, timed_out, secs = boot(args, rd, args.log)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    problems, passed, xfailed = verdict(args, lines, timed_out)
    print()
    print("smoke %s: %d of %d checks passed in %.0f s%s" % (
        args.mode, passed, len(expected(args)), secs,
        (", known issues still failing: " + ", ".join(xfailed)) if xfailed else ""))
    if problems:
        for p in problems:
            print("FAIL: " + p)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
