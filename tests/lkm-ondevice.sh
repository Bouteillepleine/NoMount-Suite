#!/system/bin/sh
# The changes that exist ONLY in the LKM build, checked on a device.
#
# None of them can be observed on a kernel with NoMount built in. The module
# cannot load beside a built-in engine - nomount_init() binds netlink proto 29
# and the second copy's init fails - so every guard below is simply absent
# there. This needs a stock GKI kernel, with the Suite having loaded the module.
#
#   adb push tests/lkm-ondevice.sh tests/lkm-pathhide.sh /data/local/tmp/
#   clang --target=aarch64-linux-android31 -O2 -static \
#         tests/pathhide-probe.c -o pathhide-probe
#   adb push pathhide-probe /data/local/tmp/
#   adb shell su -c 'sh /data/local/tmp/lkm-ondevice.sh'
#
# One thing here is deliberately reported rather than asserted: a kretprobe's
# nmissed counter is only legible through /sys/kernel/debug/kprobes/list, which
# is usually not mounted. Where it is, the numbers are printed; where it is not,
# this says "unmeasured" rather than implying zero.

PROBE=${1:-/data/local/tmp/pathhide-probe}
BIN=${2:-/data/adb/modules/meta-nomount/bin/arm64-v8a/nomount}
NMC=$(dirname "$BIN")/nm
fail=0
unmeasured=0
note() { echo "NOTE $*"; }
um()   { echo "NOTE $* - UNMEASURED"; unmeasured=1; }
ok()   { echo "ok   $*"; }
bad()  { echo "FAIL $*"; fail=1; }

[ "$(id -u)" = 0 ] || { echo "fatal: needs root"; exit 1; }

echo "== variant =="
# There are THREE states here and the kallsyms test alone separates only two:
#
#   hidden LKM  not in kallsyms      not in /proc/modules
#   hide=0 LKM  IS in kallsyms       IS in /proc/modules
#   in-tree     IS in kallsyms       not in /proc/modules
#
# Keying on kallsyms alone put the hide=0 build in the in-tree bucket -- and that is
# precisely the build these tests get run against, because it is the only one you can
# rmmod. The run then printed SKIP and exited 0, which reads as a pass for a run that
# tested nothing. Ask whether the module is LOADED first; that answer is unambiguous.
VARIANT=hide1
if grep -q '^nomount ' /proc/modules 2>/dev/null || [ -d /sys/module/nomount ]; then
	echo "variant: LKM (hide=0 - the module is listed, so its symbols are visible)"
	VARIANT=hide0
elif grep -qE ' (vfs_map_meta_override|nm_uid_blocked)$' /proc/kallsyms 2>/dev/null; then
	echo "SKIP: this kernel has NoMount built in, so the LKM's guards are not"
	echo "      present and nothing below can be observed. Boot a stock GKI"
	echo "      kernel and run this there."
	exit 0
fi
[ -n "$("$NMC" v 2>/dev/null | tr -dc 0-9)" ] || {
	echo "fatal: the engine does not answer - the module is not loaded"; exit 1; }
ok "engine answers and is not in kallsyms: this is the LKM build"

echo "== is the module actually hidden? =="
# Only a hide=1 build claims to hide itself. The detection above already decided which
# build this is, and then this block asserted invisibility unconditionally -- so on a
# hide=0 build, which is the only one you can rmmod and therefore the one these tests are
# usually run against, it reported three failures for behaviour that is working as built.
for probe in "grep -c '^nomount' /proc/modules" "ls -d /sys/module/nomount" \
             "grep -c 'nomount' /proc/kallsyms"; do
	n=$(eval "$probe" 2>/dev/null | tr -dc 0-9)
	[ -z "$n" ] && n=0
	if [ "$VARIANT" = hide0 ]; then
		note "$probe -> $n (hide=0 build: invisibility is not asserted)"
	elif [ "$n" = 0 ]; then
		ok "clear: $probe"
	else
		bad "visible ($n): $probe"
	fi
done

echo "== does it name itself in the ring buffer? =="
# lib.sh's nmlog writes to /dev/kmsg only when /data/adb/nomount/kmsg exists, so the
# opt-in marker still governs those lines.
#
# The engine's own boot report is only PARTLY governed by it. NM_GUARD in
# lkm/nomount_lkm.c prints `guard <name> armed` and `guard <name> unavailable` through
# nm_say(), so a hide=1 build suppresses those; `guard <name> OFF (rc)` and the summary
# are raw pr_warn/pr_err and land on every build, deliberately -- an OFF guard should be
# findable. This gate is run against a hide=0 build (see the header), where all of them
# print, so counting every 'nomount:' line made the section fail on every LKM build for
# lines the module is built to print. Filter the boot report out and keep failing on
# anything else, which is what the section is actually about.
#
# Only hide=1 claims silence. hide=0 also prints a per-surface "... active" line for
# every guard set through nm_say(), and new ones keep appearing, so on that build the
# count is reported, not asserted.
#
# Keyed on the `nomount: guard <name>` PREFIX, not on the state words. The filter used to
# spell out (armed|OFF); when NM_GUARD grew a third state the unmatched line would have
# been counted as a leak and failed this section on every pre-5.10 build. A per-guard
# line is a per-guard line whatever it ends with.
k=$(dmesg 2>/dev/null | grep 'nomount:' \
	| grep -vE 'nomount: guard [a-z_]+ |[0-9]+ of [0-9]+ guards armed' \
	| grep -c .)
if [ -e /data/adb/nomount/kmsg ]; then
	note "kmsg opt-in marker present, so $k line(s) is expected"
elif [ "$VARIANT" = hide0 ]; then
	note "$k non-guard 'nomount:' line(s): the hide=0 build prints its boot report"
elif [ "${k:-0}" = 0 ]; then
	ok "no 'nomount:' line in dmesg"
else
	bad "$k 'nomount:' line(s) in dmesg with no opt-in marker"
	dmesg | grep 'nomount:' | head -4 | sed 's/^/     /'
fi

echo "== hammer the path and stat guards, then look for a sleep in atomic =="
# The deferred path_put and the kretprobe pool are what this exercises: every
# lookup by a hidden caller goes through user_path_at's and do_filp_open's
# return handlers. A kernel that still put a path from one of those complains.
# A LIVE row only. `uid list` prints a "uid NNNNN" field for saved-but-not-applied and
# engine-unreadable rows too, so taking the first row with any uid could drive every probe
# below against a uid no guard is installed for -- which then reports ok, having measured
# a uid nothing was hiding from.
HID=$("$BIN" uid list 2>/dev/null \
	| grep -E 'uid [0-9]{4,}' \
	| grep -v 'not applied' \
	| grep -v 'unreadable' \
	| grep -E 'live' \
	| sed -n 's/.*uid \([0-9]\{4,\}\).*/\1/p' | head -1)
if [ -z "$HID" ]; then
	um "no LIVE uid on the hide list, so the guards cannot be driven"
else
	t0=$(dmesg 2>/dev/null | tail -1 | sed -n 's/^\[ *\([0-9.]*\)\].*/\1/p')
	i=0
	while [ "$i" -lt 12 ]; do
		# shellcheck disable=SC2016  # expanded by the inner shell, not this one
		su "$HID" -c 'for d in /data/adb /data/adb/modules /system/bin /system/etc; do
			ls "$d" >/dev/null 2>&1; stat "$d" >/dev/null 2>&1
			cat "$d/.nonexistent" >/dev/null 2>&1
		done' >/dev/null 2>&1 &
		i=$((i + 1))
	done
	wait
	# shellcheck disable=SC2010  # /proc entries are pids and names, and the
	# grep is how the pids are selected; no filename can be awkward here
	for p in $(ls /proc 2>/dev/null | grep -E '^[0-9]+$' | head -60); do
		ls -l "/proc/$p/map_files" >/dev/null 2>&1
	done
	# Lines since t0 only. A hung-task trace needs a task stuck for 60 s, so it cannot come
	# from this loop; OPlus prints one for ufcs_sm and smcinvoke every ~61 s (CPH2645).
	new=$(dmesg 2>/dev/null | awk -v t0="${t0:--1}" '
		{ t = $0; sub(/^\[ */, "", t); sub(/\].*/, "", t) }
		/INFO: task .* blocked for more than/ { hung = 1; next }
		/Call trace:/ { if (!hung && t + 0 > t0) print; hung = 0; next }
		t + 0 <= t0 { next }
		/sleeping function called from invalid context|scheduling while atomic|BUG: / { print }')
	if [ -n "$new" ]; then
		bad "the kernel complained while the guards ran"
		echo "$new" | head -4 | sed 's/^/     /'
	else
		ok "12 concurrent hidden callers + 60 map_files reads: no atomic-context complaint"
	fi
fi

echo "== kretprobe misses (a miss is a guard that silently failed open) =="
KP=/sys/kernel/debug/kprobes/list
if [ -r "$KP" ]; then
	hot=$(grep -cE 'user_path_at|do_filp_open|vfs_getattr|vfs_getxattr|security_inode_getattr' "$KP" 2>/dev/null)
	ok "kprobes/list readable: $hot handler(s) on the hot symbols"
	note "per-probe nmissed is in $KP; any non-zero means a guard failed open"
	grep -E 'user_path_at|do_filp_open|vfs_getattr|vfs_getxattr' "$KP" 2>/dev/null | head -6 | sed 's/^/     /'
else
	note "$KP not readable (debugfs not mounted) - nmissed UNMEASURED."
	note "mount -t debugfs none /sys/kernel/debug to read it."
fi

echo "== maps spoof: an injected file must not report its backing dev:ino =="
# Read as root, a caller the rule IS served to: a hidden uid gets the stock file, whose
# maps row is stock without any spoof. The stock invariant is that maps agrees with stat
# on the same path; the defect is maps naming the backing file under /data/adb.
RULE=$("$NMC" list 2>/dev/null | grep -E '\.apk -> ' | grep -v '(whiteout)' | head -1)
APK=$(printf '%s\n' "$RULE" | sed 's/ -> .*//')
SRC=$(printf '%s\n' "$RULE" | sed 's/.* -> //; s/ (public)$//; s/ \[.*//')
if [ -z "$APK" ] || [ ! -r "$APK" ] || [ ! -x "$PROBE" ]; then
	um "no readable injected .apk or no probe - maps spoof"
else
	out=$("$PROBE" "$APK" "$(basename "$APK")" 2>/dev/null)
	mrows=$(printf '%s\n' "$out" | sed -n 's/^maps  *//p')
	mdev=$(printf '%s\n' "$out" | sed -n 's/^mapsdev  *//p')
	mino=$(printf '%s\n' "$out" | sed -n 's/^mapsino  *//p')
	fino=$(printf '%s\n' "$out" | sed -n 's/^statino  *//p')
	sdev=$(stat -c '%d' "$APK" 2>/dev/null); sino=$(stat -c '%i' "$APK" 2>/dev/null)
	bino=$(stat -c '%i' "$SRC" 2>/dev/null)
	# /proc/<pid>/maps prints MAJOR:MINOR in hex; stat %d is the packed decimal dev_t.
	# Both guarded: a malformed $((...)) ends the whole script in sh.
	case "$sdev" in ''|*[!0-9]*) sdev=0 ;; esac
	smaj=$(( ((sdev >> 8) & 0xfff) | ((sdev >> 32) & ~0xfff) ))
	smin=$(( (sdev & 0xff) | ((sdev >> 12) & ~0xff) ))
	case "$mdev" in
	*[!0-9a-f:]* | '' | :* | *: | *:*:*) mmaj=x; mmin=x ;;
	*) mmaj=$((0x${mdev%%:*})); mmin=$((0x${mdev##*:})) ;;
	esac
	note "$APK: maps rows=$mrows dev=$mdev ino=$mino | stat dev=$smaj:$smin ino=$sino | backing ino=${bino:-?}"
	if [ "${mrows:-0}" = 0 ] || [ "${mino:-0}" = 0 ]; then
		um "the probe found no maps row for the mapping"
	elif [ "$mino" != "$sino" ] || [ "$mino" != "$fino" ]; then
		bad "maps reports ino $mino, stat says $sino (fstat $fino): the two views disagree"
	elif [ "$mmaj:$mmin" != "$smaj:$smin" ]; then
		bad "maps reports dev $mmaj:$mmin, stat says $smaj:$smin"
	elif [ -n "$bino" ] && [ "$mino" = "$bino" ]; then
		bad "maps and stat both report the backing file's ino $bino"
	else
		ok "maps agrees with stat ($smaj:$smin ino $sino) and does not name the backing ino"
	fi
fi

echo "== delegate the maps/pagemap/mincore/map_files set =="
if [ -r /data/local/tmp/lkm-pathhide.sh ]; then
	sh /data/local/tmp/lkm-pathhide.sh "$PROBE" "$BIN"
	case $? in
	0) ;;
	2) unmeasured=1 ;;
	*) fail=1 ;;
	esac
else
	um "lkm-pathhide.sh not pushed - that set"
fi

echo
if [ "$fail" != 0 ]; then
	echo "RESULT: FAILED"
	exit 1
fi
if [ "$unmeasured" != 0 ]; then
	echo "RESULT: UNMEASURED (not a pass)"
	exit 2
fi
echo "RESULT: PASS"
exit 0
