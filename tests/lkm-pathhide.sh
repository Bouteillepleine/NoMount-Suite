#!/system/bin/sh
# Does a mapping pathhide hides stay hidden from every reader, and do those
# readers agree with each other?
#
# Unlike lkm-load.sh next to it, this one does not run on the host: the guards
# are kprobes, so the only place they can be observed is a device with the
# module loaded and a kernel that has no NoMount built in.
#
# It maps two identical files - a control under /data/local/tmp and a subject
# under /data/adb, which the shipped rule set covers - and asks each reader
# about both. The control is what proves the probe works: if the control comes
# back hidden, the test is broken, not the cloak.
#
# The numbers it checks against are not invented. Measured on CPH2745, 6.12.69,
# with the IN-TREE build as the reference, on a 4-page mapping:
#
#              control    subject
#   maps       1          0
#   mincore    ok         Out of memory      <- bionic's spelling of ENOMEM
#   pagemap    4          0
#   vmsize     8668928    8668912            <- 16 kB, the 4 hidden pages
#   statm      2167232    2167228            <- 4 pages
#
# The first three are what this LKM build reproduces. The last two are the
# accounting arm it does not have, so the subject's vmsize and statm read the
# same as the control here and the script says so rather than failing.
#
# Measured on CPH2747, 6.12.69-android16-6-4k, IN-TREE, 64-page subject under the
# shipped /data/adb/ rule, with the -c section below:
#
#              control    subject
#   smaps      1          0
#   rollup     256        0            <- kB of Rss the mapping added
#   pmquery    1          0            <- PROCMAP_QUERY, 6.12+
#   pmscan     1          0            <- PAGEMAP_SCAN regions, 6.7+
#   numa       -1         -1           <- no /proc/self/numa_maps on this kernel
#   vmsize     8669632    8669376      <- 256 kB, the accounting arm working
#   statm      2167408    2167344      <- 64 pages
#
# No nm client is needed: the rules are programmed by the Suite's own service
# at boot, and the module reports on load whether the knob exists at all.
#
# Build the probe for the device first:
#   clang --target=aarch64-linux-android31 -O2 -static \
#         tests/pathhide-probe.c -o pathhide-probe
#
# Run as:  sh lkm-pathhide.sh /data/local/tmp/pathhide-probe [nomount-bin] [reader-uid]
# Root readers are exempt from pathhide, so the probe reads as uid 2000 by default.

PROBE=${1:-/data/local/tmp/pathhide-probe}
BIN=${2:-/data/adb/modules/meta-nomount/bin/arm64-v8a/nomount}
CTL=/data/local/tmp/ph-control.bin
READER=${3:-2000}
# Exits 0 PASS, 1 FAIL, 2 UNMEASURED (nothing programmed, or the list could not be read).
SUBJ=/data/adb/ph-subject.bin
fail=0

[ "$(id -u)" = 0 ] || { echo "fatal: needs root"; exit 1; }
[ -x "$PROBE" ] || { echo "fatal: no probe at $PROBE (see header)"; exit 1; }

# Ask the Suite whether the cloak is programmed. NOT dmesg.
#
# This gate used to be `dmesg | grep -q 'pathhide guards active'`. That line only
# ever existed on an LKM build, and it is deliberately silent on one that hides
# itself - so the gate matched nothing, the script exited 0, and a run that had
# tested nothing read as a pass. The rule table answers the same way on both
# builds, and an engine without the knob answers nothing at all.
# A failed list is not "no rules", and nothing tested is not a pass: both exit 2.
plist=$("$BIN" pathhide list 2>&1)
prc=$?
if [ "$prc" != 0 ]; then
	echo "UNMEASURED: pathhide list failed (rc $prc): $(printf '%s\n' "$plist" | tail -1)"
	exit 2
fi
rules=$(printf '%s\n' "$plist" | grep -c '^/')
if [ "${rules:-0}" = 0 ]; then
	echo "UNMEASURED: no pathhide rule is programmed - either an engine without the"
	echo "      knob, or the boot-time sync has not run. Nothing was tested."
	exit 2
fi

# A hidden LKM takes its own symbols out of kallsyms, so finding the engine there
# USUALLY means it is part of the kernel image -- but not on the hide=0 build, where the
# module is loaded and its symbols are visible. That build was classified in-tree, and
# this script then asserted the accounting arm that an LKM build does not have, failing a
# device that was behaving correctly. Whether the module is loaded is unambiguous; ask
# that first and fall back to kallsyms only for the hidden case.
if grep -q '^nomount ' /proc/modules 2>/dev/null || [ -d /sys/module/nomount ]; then
	VARIANT=lkm
elif grep -qE ' (vfs_map_meta_override|nm_uid_blocked)$' /proc/kallsyms 2>/dev/null; then
	VARIANT=in-tree
else
	VARIANT=lkm
fi
echo "variant: $VARIANT - pathhide rules programmed: $rules"
dmesg | grep -o 'pathhide guard[s]* .*' | tail -3
t0=$(dmesg 2>/dev/null | tail -1 | sed -n 's/^\[ *\([0-9.]*\)\].*/\1/p')

cleanup() { rm -f "$CTL" "$SUBJ"; }
trap cleanup EXIT

dd if=/dev/urandom of="$CTL" bs=4096 count=4 2>/dev/null
cp "$CTL" "$SUBJ" 2>/dev/null || { echo "fatal: cannot write $SUBJ"; exit 1; }

field() { echo "$1" | sed -n "s/^$2  *//p"; }

ctl=$("$PROBE" -u "$READER" "$CTL" ph-control.bin)
subj=$("$PROBE" -u "$READER" "$SUBJ" ph-subject.bin)
echo "-- control (no rule covers it) --"; echo "$ctl"
echo "-- subject (under /data/adb) --"; echo "$subj"

[ "$(field "$ctl" maps)" = 1 ]    || { echo "FAIL control: cannot see its own mapping"; exit 1; }
[ "$(field "$ctl" mincore)" = ok ] || { echo "FAIL control: mincore already failing"; exit 1; }
[ "$(field "$ctl" pagemap)" -gt 0 ] || { echo "FAIL control: pagemap already empty"; exit 1; }
echo "ok   control is visible to all three readers"

[ "$(field "$subj" maps)" = 0 ] \
	&& echo "ok   maps   : line gone" \
	|| { echo "FAIL maps   : line still rendered"; fail=1; }

case "$(field "$subj" mincore)" in
*"annot allocate memory"*|*"ut of memory"*)
	echo "ok   mincore: ENOMEM" ;;
*)
	echo "FAIL mincore: got '$(field "$subj" mincore)', wanted ENOMEM"; fail=1 ;;
esac

if [ "$(field "$subj" pagemap)" = 0 ]; then
	echo "ok   pagemap: every entry reads as a hole"
else
	echo "FAIL pagemap: $(field "$subj" pagemap) non-zero entries remain"; fail=1
fi

# The readers must agree with each other. A mapping that maps denies while
# map_files resolves it to a path is a louder signal than either leak alone.
#
# Measured by the probe, IN the process that owns the mapping. This used to be a loop here
# over every pid in /proc, run after the probe - a command substitution - had already
# exited, so the only thing it could find was an unrelated process with an incidental
# /data/adb mapping, and finding none was reported as agreement. It could not fail for the
# property it is named after.
echo "-- do the readers agree? --"
case "$(field "$ctl" mapfiles)" in
1) ;;
*) echo "FAIL control: map_files does not resolve its own mapping - the probe is wrong"; fail=1 ;;
esac
case "$(field "$subj" mapfiles)" in
0)  echo "ok   map_files: no covering entry resolves to the subject's path" ;;
-1) echo "KNOWN map_files: the probe could not read /proc/self/map_files" ;;
*)  echo "FAIL map_files: a covering entry still resolves the subject's path while maps denies it"
    fail=1 ;;
esac

# "an injected file must not report its backing dev:ino" - the section title, and until now
# nothing read those columns. The only thing asserted was that root's stat() of the path
# reported some device other than /data's, which is a different claim. The probe now prints
# the maps row's own dev and inode beside an fstat of the mapped fd, both from inside the
# process that owns the mapping.
echo "-- does the maps row name the backing file? --"
cmi=$(field "$ctl" mapsino);  csi=$(field "$ctl" statino)
smi=$(field "$subj" mapsino); ssi=$(field "$subj" statino)
if [ "${cmi:-0}" != "${csi:-1}" ]; then
	echo "FAIL control: its maps row reports ino ${cmi:-?}, its fstat says ${csi:-?} - the probe is wrong"
	fail=1
elif [ "$(field "$subj" maps)" = 0 ]; then
	echo "ok   dev:ino: the subject has no maps row, so it reports nothing"
elif [ "${smi:-0}" = "${ssi:-0}" ]; then
	echo "FAIL dev:ino: the subject's maps row reports its backing ino $smi (dev $(field "$subj" mapsdev))."
	echo "     If this build has no dev/ino spoofing arm, that is the finding - say so here"
	echo "     rather than leaving the section unable to fail."
	fail=1
else
	echo "ok   dev:ino: maps reports ino ${smi:-?} (dev $(field "$subj" mapsdev)), not the backing ${ssi:-?}"
fi

echo "-- accounting (VmSize / statm) --"
cv=$(field "$ctl" vmsize);  sv=$(field "$subj" vmsize)
cs=$(field "$ctl" statm);   ss=$(field "$subj" statm)
if [ "$VARIANT" = in-tree ]; then
	# task_mem() and task_statm() subtract pathhide_hidden_vm_pages(mm), so a
	# four-page mapping costs 16 kB of VmSize and 4 pages of statm.
	if [ "${cv:-0}" -gt "${sv:-0}" ] && [ "${cs:-0}" -gt "${ss:-0}" ]; then
		echo "ok   accounting: subject is $((cv - sv)) kB / $((cs - ss)) page(s) smaller"
	else
		echo "FAIL accounting: an in-tree build subtracts the hidden pages, but"
		echo "     control vmsize=$cv statm=$cs / subject vmsize=$sv statm=$ss"
		fail=1
	fi
else
	echo "KNOWN accounting: this build has no accounting arm, so VmSize and statm"
	echo "      still count the hidden mapping - control vmsize=$cv statm=$cs,"
	echo "      subject vmsize=$sv statm=$ss"
	echo "KNOWN map_files still lists the address range even when the path is gone."
fi

# The surfaces apply_nomount_stack.sh asserts in SOURCE and this gate did not read.
#
# verify_pathhide() names eleven containing functions; the two probe invocations above
# reach six of them. smaps_rollup and PROCMAP_QUERY used to be two echoed KNOWN lines
# right here - prose, which cannot fail - and show_smap() and show_numa_map() were not
# mentioned at all. infn() greps for a needle inside a function, so it cannot tell a
# guard with inverted polarity, or one placed after the leak, from a working one.
#
# One extra invocation in -c mode, because these need a control taken in the SAME
# process. rollup especially: it is an aggregate with no path in it, so the only
# question it can answer is "did Rss move by about the size of the mapping", and
# whichever mapping runs first in a process pays one-time first-touch costs that
# swallow a 16 kB answer. -c mode runs a discarded warm-up pass first.
echo "-- surfaces the source gate asserts and this gate did not measure --"
both=$("$PROBE" -u "$READER" -c "$CTL" "$SUBJ" ph-subject.bin)
vrow() { echo "$1" | sed -n "s/^v:$2  *\([A-Za-z]*\).*/\1/p"; }
echo "$both" | sed -n '/^v:/p'

for row in smaps:show_smap rollup:show_smaps_rollup pmquery:query_matching_vma pmscan:pagemap_scan_test_walk numa:show_numa_map
do
	name=${row%%:*}
	fn=${row#*:}
	case "$(vrow "$both" "$name")" in
	CLEAN)
		echo "ok   $name: $fn() withheld it, and the control proves the surface is readable" ;;
	TELL)
		if [ "$VARIANT" = in-tree ]; then
			echo "FAIL $name: $fn() still renders the subject while maps denies it"
			fail=1
		else
			echo "KNOWN $name: no $fn() arm on this LKM build - the subject is still"
			echo "      visible through it. Measured, not assumed."
		fi ;;
	INSTRUMENT)
		echo "FAIL $name: the CONTROL is invisible to this surface too, so the"
		echo "     subject's result means nothing - the probe is wrong, not the cloak"
		fail=1 ;;
	SKIP)
		echo "KNOWN $name: not measurable on this kernel (no /proc/self/numa_maps, or"
		echo "      an ioctl this version predates). $fn() stays unexercised - which is"
		echo "      not the same as clean." ;;
	*)
		echo "FAIL $name: no v:$name row - probe too old for this gate"; fail=1 ;;
	esac
done

# Reported, never failed. VmSize is deducted and RSS is not, so a hidden mapping that
# dominates total_vm would order them impossibly - but it needs
# total_vm - hidden_vm < rss, and on CPH2747 total_vm is ~8.3 GB before the subject is
# mapped, so no file size reaches it. The probe says UNREACHABLE rather than CLEAN so
# this cannot be read as a pass.
echo "-- VmRSS vs VmSize invariant --"
echo "     $(echo "$both" | sed -n '/^v:rssinv/p')"


# Case-SENSITIVE and anchored. The kernel prints these in capitals, and `-i` also matched
# OPlus's own `osi_debug:` lines, which contain "debug:" -- so on an OPlus device this
# section failed for vendor logging that has nothing to do with the guards. Measured on a
# CPH2747, where 21 "fault" lines were all osi_debug.
# Only lines logged since t0. A hung-task trace needs a task stuck for 60 s, so it cannot
# come from this run; OPlus prints one for ufcs_sm and smcinvoke every ~61 s (CPH2645).
complaints=$(dmesg 2>/dev/null | awk -v t0="${t0:--1}" '
	{ t = $0; sub(/^\[ */, "", t); sub(/\].*/, "", t) }
	/INFO: task .* blocked for more than/ { hung = 1; next }
	/Call trace:/ { if (!hung && t + 0 > t0) print; hung = 0; next }
	t + 0 <= t0 { next }
	/(^|[[:space:]])BUG:|Unable to handle kernel/ { print }')
if [ -n "$complaints" ]; then
	echo "FAIL kernel complained while the guards ran"
	printf '%s\n' "$complaints" | head -4 | sed 's/^/     /'
	fail=1
fi

[ "$fail" = 0 ] && echo "PASS" || echo "FAILED"
exit "$fail"
