#!/bin/sh
# The bootloop guard across simulated boots: module/lib.sh's real nm_guard_* functions,
# a fake boot_id per boot, nothing else stubbed but the paths.
set -u
HERE=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
pass=0; fail=0
check() {
	if [ "$2" = "$3" ]; then pass=$((pass + 1)); printf '  ok   %s\n' "$1"
	else fail=$((fail + 1)); printf '  FAIL %s\n       want=%s got=%s\n' "$1" "$3" "$2"; fi
}
. "$HERE/module/lib.sh"
sync() { :; }
NMDIR="$WORK/nm"; BOOTLOG="$NMDIR/boot.log"; MODDIR="$WORK/mod"; NM_BIN=/bin/false
NM_BOOT_ID="$WORK/boot_id"; NM_GUARD_FG_WAIT=0
mkdir -p "$MODDIR"; echo 'version=vtest' > "$MODDIR/module.prop"
n=0
fresh() { rm -rf "$NMDIR"; mkdir -p "$NMDIR"; n=0; }
# One boot up to the given point. The guard is bumped once at post-fs-data, as on a device.
boot() {
	n=$((n + 1)); echo "boot-$n-$$" > "$NM_BOOT_ID"
	nm_guard_bump "test"; rc=$?
	[ "$rc" = 0 ] || return "$rc"
	count=$(cat "$NMDIR/bootcount" 2>/dev/null)
	case "$1" in
	foreground) return 0 ;;                                   # dies before the foreground returns
	fg-done) nm_guard_fg_done; return 0 ;;                    # user reboots in the gap
	late) nm_guard_fg_done; nm_guard_late_hold "$count"; return 0 ;;  # dies in the late pass
	hung) nm_guard_late_hold "$count"; return 0 ;;            # boot never completes, late pass runs
	unlock) nm_guard_fg_done; nm_guard_late_hold "$count"; count=$(cat "$NMDIR/bootcount"); nm_guard_late_release
		nm_guard_pass "$count" eval 'cp "$NMDIR/bootcount" "$WORK/dead"'; cp "$WORK/dead" "$NMDIR/bootcount"; return 0 ;;  # dies in the pass after the unlock
	clean) nm_guard_fg_done; nm_guard_late_hold "$count"; nm_guard_late_release; return 0 ;;
	esac
}
tripped() { [ -e "$NMDIR/disabled" ] && echo tripped || echo armed; }

echo "bootloop guard"
fresh; boot fg-done; boot fg-done; boot fg-done
check "three reboots after the foreground passes do not park the Suite" "$(tripped)" "armed"
fresh; boot late; boot late; boot late
check "a panic in the late pass every boot parks it on the third" "$(tripped)" "tripped"
fresh; boot foreground; boot foreground; boot foreground
check "a panic before the foreground returns parks it on the third" "$(tripped)" "tripped"
fresh; boot clean; boot clean; boot clean
check "clean boots leave no count behind" "$([ -e "$NMDIR/bootcount" ] && cat "$NMDIR/bootcount" || echo none)" "none"
check "  and never park" "$(tripped)" "armed"
fresh; boot late; boot clean
check "a clean boot after a late-pass panic clears the count" "$([ -e "$NMDIR/bootcount" ] && cat "$NMDIR/bootcount" || echo none)" "none"
fresh; echo "boot-1-$$" > "$NM_BOOT_ID"; nm_guard_bump test; c=$(cat "$NMDIR/bootcount")
rm -f "$NMDIR/.guard_fg"; nm_guard_late_hold "$c"
check "the late hold re-arms the count even when the foreground never signalled" "$(cat "$NMDIR/bootcount")" "1"
fresh; nm_guard_late_hold ""
check "an unread count holds nothing" "$([ -e "$NMDIR/bootcount" ] && echo held || echo none)" "none"
fresh; echo "boot-1-$$" > "$NM_BOOT_ID"; nm_guard_bump test; c=$(cat "$NMDIR/bootcount")
rm -f "$NMDIR/.guard_fg"; (sleep 3; nm_guard_fg_done) & fg=$!
nm_guard_late_hold "$c" "$fg"; wait "$fg"
check "a slow foreground: the hold waits for it, so its fg_done cannot delete the hold" "$(cat "$NMDIR/bootcount" 2>/dev/null || echo none)" "1"
fresh; echo "boot-1-$$" > "$NM_BOOT_ID"; nm_guard_bump test; c=$(cat "$NMDIR/bootcount")
rm -f "$NMDIR/.guard_fg"; sh -c 'exit 0' & fg=$!; wait "$fg"
nm_guard_late_hold "$c" "$fg"
check "a foreground that died without signalling: the hold still takes the count" "$(cat "$NMDIR/bootcount" 2>/dev/null || echo none)" "1"

fresh; boot unlock; boot unlock; boot unlock
check "a panic in the pass after the unlock every boot parks it on the third" "$(tripped)" "tripped"
fresh; boot clean; nm_guard_pass 1 true
check "  and a pass that returns leaves no count" "$([ -e "$NMDIR/bootcount" ] && cat "$NMDIR/bootcount" || echo none)" "none"
nm_guard_pass "" true
check "  nor one whose count was never read" "$([ -e "$NMDIR/bootcount" ] && cat "$NMDIR/bootcount" || echo none)" "none"
hung_unlock() { boot hung && nm_guard_pass "" true; }
fresh; hung_unlock; hung_unlock; hung_unlock
check "boots that never complete still park on the third when storage comes up late" "$(tripped)" "tripped"
check "  service.sh passes no count for such a boot" "$(grep -c '^ *\[ "\$booted" = 1 \] || _guard_count=$' "$HERE/module/service.sh")" "1"

echo
echo "probation after a re-arm or an install"
probation() { fresh; echo 1 > "$NMDIR/bootcount"; : > "$NMDIR/probation"; }
probation; boot foreground
check "the first boot after it does not park" "$(tripped)" "armed"
boot foreground
check "  but one failed boot parks the next" "$(tripped)" "tripped"
check "  and the incident says it was on probation" "$(grep -c '^probation=1' "$NMDIR/incident.log")" "1"
probation; boot clean
check "a clean boot ends the probation" "$([ -e "$NMDIR/probation" ] && echo on || echo off)" "off"
boot foreground; boot foreground
check "  and the usual two failed boots are back" "$(tripped)" "armed"
probation; boot late; boot foreground
check "a reboot during the late pass of a probation boot does not park" "$(tripped)" "armed"
probation; boot late; boot late; boot late
check "  but a late pass that fails twice still does" "$(tripped)" "tripped"
probation; boot unlock; boot foreground
check "nor does one during the pass after the unlock" "$(tripped)" "armed"
probation; boot hung; boot foreground
check "a probation boot that never completes keeps its count" "$(tripped)" "tripped"
fresh; boot hung; boot hung; boot hung
check "  and hung boots park on the third" "$(tripped)" "tripped"
probation; boot fg-done; boot foreground; boot foreground; boot foreground
check "a reboot after the foreground ends the probation" "$(grep -c '^probation=1' "$NMDIR/incident.log")" "0"
NM_TOMBSTONES="$WORK/tomb"; mkdir -p "$NM_TOMBSTONES"; : > "$NM_TOMBSTONES/tombstone_00"
probation; boot foreground
check "a probation boot snapshots the tombstones it starts with" \
	"$(grep -c "tombstone_00" "$NMDIR/guard.since" 2>/dev/null)" "1"
rm -f "$NM_TOMBSTONES/tombstone_00"; NM_TOMBSTONES=/data/tombstones

echo
echo "an install while a boot is still running"
NM_MODULES="$WORK/m/modules"; upd="${NM_MODULES}_update/meta-nomount"
install() { echo 1 > "$NMDIR/bootcount"; : > "$NMDIR/probation"; mkdir -p "$upd"; }
held() { echo "$(cat "$NMDIR/bootcount" 2>/dev/null || echo none) $([ -e "$NMDIR/probation" ] && echo on || echo off)"; }
fresh; boot foreground; c=$(cat "$NMDIR/bootcount"); nm_guard_fg_done; nm_guard_late_hold "$c"; install; nm_guard_late_release
check "its late pass leaves the new version's probation alone" "$(held)" "1 on"
nm_guard_pass 1 true
check "  and so does the pass after the unlock" "$(held)" "1 on"
rmdir "$upd"; boot foreground; boot foreground
check "  so one failed boot of the new version parks it" "$(tripped) $(grep -c '^probation=1' "$NMDIR/incident.log")" "tripped 1"
fresh; boot foreground; c=$(cat "$NMDIR/bootcount"); install; nm_guard_fg_done; nm_guard_late_hold "$c"; nm_guard_late_release
check "the same when it lands before the first passes are done" "$(held)" "1 on"
rmdir "$upd"; boot clean
check "  and a clean boot of the new version ends it" "$(held)" "none off"
NM_MODULES=/data/adb/modules

echo
echo "a boot that finished without NoMount: the manager's safe mode, or the module turned off"
NM_BOOTSTAT="$WORK/last_boot"; t=1000
# Android stamps the end of every boot, ours or not.
finished() { t=$((t + 1)); : > "$NM_BOOTSTAT"; touch -d "@$t" "$NM_BOOTSTAT"; }
dies() { boot foreground; nm_stage "${1:-waiting-for-boot-completed}"; }
good() { fresh; finished; boot clean; finished; }
good; dies; dies; finished; boot foreground
check "after two failed boots the next one runs" "$(tripped) $(cat "$NMDIR/bootcount")" "armed 1"
check "  and boot.log says why" "$(grep -c 'a boot without NoMount finished' "$BOOTLOG")" "1"
nm_stage waiting-for-boot-completed; dies; finished; dies
check "  but only once: a loop that goes on still parks" "$(tripped)" "tripped"
good; dies; dies; finished; boot clean; finished; dies; dies; finished; boot foreground
check "  a clean boot in between allows it again" "$(tripped)" "armed"
good; dies; dies; dies
check "without such a boot the third parks" "$(tripped)" "tripped"
good; install; rmdir "$upd"; dies; finished; boot foreground
check "after an update that failed once the next one runs" "$(tripped) $(held)" "armed 2 on"
nm_stage mount-pass; boot foreground
check "  still on probation" "$(tripped)" "tripped"
good; for i in 1 2 3; do dies foreground-done; finished; done
check "boots that finish and then die still park" "$(tripped)" "tripped"
good; for i in 1 2 3 4; do dies; finished; done
check "  also when they die the moment they finish, one boot later" "$(tripped)" "tripped"
good; rm -f "$NM_BOOTSTAT"; dies; dies; dies
check "no such stamp on the phone: counted as before" "$(tripped)" "tripped"
unset NM_BOOTSTAT upd t c

echo
echo "what a park records"
fresh; boot clean
check "a clean boot saves what it ran on" "$(sed -n 's/^suite=//p' "$NMDIR/lastgood")" "vtest"
boot late; boot late; boot late
check "a park lists what changed since the last good boot" \
	"$(sed -n 's/^since_last_good=//p' "$NMDIR/incident.log")" "none"
check "  and the stage each failed boot reached" "$(grep -c 'the boot before reached foreground-done' "$NMDIR/incident.log")" "2"
fresh; boot clean; echo 'module.hookfw=3' >> "$NMDIR/lastgood"
boot foreground; boot foreground; boot foreground
check "a module gone since the last good boot, Suite unchanged: probably not us" \
	"$(sed -n 's/^since_last_good=//p' "$NMDIR/incident.log")" \
	"module.hookfw gone; the Suite and kernel are unchanged, so probably not the Suite"
fresh; boot clean; echo 'version=vtest2' > "$MODDIR/module.prop"
boot foreground; boot foreground; boot foreground
check "  but not when the Suite itself changed" \
	"$(sed -n 's/^since_last_good=//p' "$NMDIR/incident.log")" "suite vtest -> vtest2"
echo 'version=vtest' > "$MODDIR/module.prop"
rm -f "$NMDIR/disabled"; boot foreground; boot foreground; boot foreground
check "a second park keeps the first record as incident.1" "$([ -s "$NMDIR/incident.1" ] && echo kept || echo lost)" "kept"

echo
echo "the crash hint"
onetomb() { printf 'Cmdline: zygote64\npid: 1, tid: 1, name: main  >>> zygote64 <<<\nbacktrace:\n%s\n\nmemory map:\n' "$1" > "$WORK/onetomb"; }
onetomb "      #00 pc 000000734761a8d8  <unknown>
      #01 pc 0000000100005f94  <unknown>"
check "names a frame no file backs" "$(nm_crash_injected_frame "$WORK/onetomb")" "#00 pc 000000734761a8d8  <unknown>"
onetomb "      #00 pc 0000000000012345  /apex/com.android.runtime/lib64/bionic/libc.so (abort+164)
      #01 pc 0000000000023456  /data/adb/modules/x/zygisk/arm64-v8a.so"
check "  skips the system library to the injected one" "$(nm_crash_injected_frame "$WORK/onetomb")" \
	"#01 pc 0000000000023456  /data/adb/modules/x/zygisk/arm64-v8a.so"
onetomb "      #00 pc 0000000000012345  /apex/com.android.runtime/lib64/bionic/libc.so (abort+164)
      #01 pc 0000000000001234  /memfd:jit-cache (deleted)"
check "  and stays quiet for system code and JIT" "$(nm_crash_injected_frame "$WORK/onetomb")" ""

echo
echo "system_server crash loop inside one boot"
soft() { nm_guard_soft_loop "$1" >/dev/null 2>&1 && echo parked || echo running; }
incident() { [ -e "$NMDIR/incident.log" ] && echo written || echo none; }
fresh; boot foreground
check "a healthy start parks nothing" "$(soft 1)" "running"
check "one restart parks nothing" "$(soft 2)" "running"
check "two restarts park nothing" "$(soft 3)" "running"
check "  nor leave an incident" "$(incident)" "none"
check "a third restart before boot completed parks it" "$(soft 4)" "parked"
check "  with the guard's own marker" "$(tripped)" "tripped"
check "  and an incident naming the crash loop" \
	"$(grep -c '^reason=system_server restarted 3 times before boot completed' "$NMDIR/incident.log")" "1"
check "  once: a parked Suite is not parked again" "$(soft 9)" "running"
fresh; boot foreground; rm -f "$NMDIR/guard.ts"
check "a boot the guard did not arm never parks on it" "$(soft 9)" "running"
fresh; boot foreground
check "an unreadable start count parks nothing" "$(soft "")$(soft x)" "runningrunning"
fresh; boot foreground; : > "$NMDIR/incident.log"; touch "$NMDIR/disabled"
soft 9 >/dev/null
check "a Suite parked before keeps its incident" "$([ -s "$NMDIR/incident.log" ] && echo rewritten || echo kept)" "kept"
fresh; boot foreground; NM_SOFT_LOOP_MAX=6
check "the threshold is a knob" "$(soft 5)$(soft 6)" "runningparked"
unset NM_SOFT_LOOP_MAX
printf '#!/bin/sh\necho "$*" >> "%s/bin.calls"\nexit "${STUB_RC:-0}"\n' "$WORK" > "$WORK/stub"
chmod +x "$WORK/stub"
fresh; boot foreground; rm -f "$WORK/bin.calls"; BIN="$WORK/stub"
soft 4 >/dev/null
check "the park takes the recorded binds down too" "$(cat "$WORK/bin.calls" 2>/dev/null)" "unbind"
fresh; boot foreground; STUB_RC=1; export STUB_RC
soft 4 >/dev/null
check "  and says so when one stays" "$(grep -c 'could not umount every recorded bind' "$BOOTLOG")" "1"
unset STUB_RC BIN

echo
echo "manager soft reboots inside one kernel boot"
since() { nm_ssc_since "$1" "$(nm_ssc_base)"; }
fresh; boot foreground; nm_ssc_base_record ""
check "a cold boot counts from zero" "$(soft "$(since 4)")" "parked"
fresh; boot foreground; nm_ssc_base_record 3
check "a third soft reboot's first start parks nothing" "$(soft "$(since 4)")" "running"
check "  but three restarts after it still do" "$(soft "$(since 7)")" "parked"
fresh; boot foreground; nm_ssc_base_record 3; echo "boot-other-$$" > "$NM_BOOT_ID"
check "a count recorded in an earlier kernel boot is ignored" "$(nm_ssc_base)" "0"
probation; boot foreground; nm_ssc_base_record 2; nm_guard_fg_done; nm_guard_late_release
check "a soft-reboot session keeps the install probation" "$([ -e "$NMDIR/probation" ] && echo on || echo off)" "on"
boot clean
check "  and the cold boot after it ends it" "$([ -e "$NMDIR/probation" ] && echo on || echo off)" "off"
probation; boot foreground; nm_ssc_base_record 2; c=$(cat "$NMDIR/bootcount")
nm_guard_fg_done; nm_guard_late_hold "$c"; nm_guard_late_release
check "  keeping its counter at 1" "$(cat "$NMDIR/bootcount" 2>/dev/null || echo none)" "1"
boot foreground; boot foreground
check "  so one failed cold boot after it still parks" "$(tripped)" "tripped"
fresh; boot foreground; nm_ssc_base_record 2; nm_guard_fg_done; nm_guard_late_release
check "a soft session with no probation leaves no count" "$([ -e "$NMDIR/bootcount" ] && echo held || echo none)" "none"

echo
echo "a root loaded after Android is up"
on_probation() { [ -e "$NMDIR/probation" ] && echo on || echo off; }
KSU_LATE_LOAD=1
probation; boot foreground; nm_ssc_base_record 1; nm_guard_fg_done; nm_guard_late_release
check "its first good session ends the install probation" "$(on_probation)" "off"
boot foreground; nm_ssc_base_record 1; boot foreground; nm_ssc_base_record 1
check "  so one session cut short later does not park" "$(tripped)" "armed"
check "  and its start count is still the base" "$(nm_ssc_base)" "1"
: > "$NMDIR/probation"; nm_ssc_base_record 1; nm_guard_fg_done; nm_guard_late_release
check "a soft reboot after an update keeps the new one" "$(on_probation)" "on"
boot foreground; nm_ssc_base_record 1; nm_guard_fg_done; nm_guard_late_release
check "  and the next late-load ends it" "$(on_probation)" "off"
unset KSU_LATE_LOAD
APATCH_LATE_LOAD=1
probation; boot foreground; nm_ssc_base_record 1; nm_guard_fg_done; nm_guard_late_release
check "the same under APatch" "$(on_probation)" "off"
unset APATCH_LATE_LOAD

echo
echo "service.sh once per session"
claim() { command -v nm_service_claim >/dev/null 2>&1 || { echo runs; return; }; nm_service_claim && echo runs || echo exits; }
fresh; boot foreground; nm_watch_state_reset; APATCH=true
check "APatch's first service.sh runs" "$(claim)" "runs"
check "  its second does not" "$(claim)" "exits"
nm_watch_state_reset
check "  and a soft reboot gets its own" "$(claim)" "runs"
boot foreground
check "a marker from an earlier boot stops nothing" "$(claim)" "runs"
nm_watch_state_reset
check "  and is cleared with the next pass" "$(find "$NMDIR" -name '.service.*' | wc -l | tr -d ' ')" "0"
twice=0; t=0
while [ "$t" -lt 20 ]; do
	fresh; echo "claim-$t-$$" > "$NM_BOOT_ID"
	claim > "$WORK/c1" & claim > "$WORK/c2" & wait
	[ "$(cat "$WORK/c1" "$WORK/c2" | grep -c runs)" = 1 ] || twice=$((twice + 1))
	t=$((t + 1))
done
check "started together, one of the two runs" "$twice" "0"
unset APATCH twice t
fresh; boot foreground; claim >/dev/null
check "KernelSU, which starts it once, is not guarded" "$(claim)" "runs"
check "service.sh asks before it does anything" \
	"$(sed -n '/^nm_service_claim || exit 0$/,/^nm_set_bin$/p' "$HERE/module/service.sh" | wc -l | tr -d ' ')" "2"

echo
echo "the manager's module card"
{ echo 'if false; then :'; sed -n '/mount pass never ran - see the WebUI/,/^        fi$/p' "$HERE/module/service.sh" | sed 1d; } > "$WORK/card"
card() {
	( _hv=$1; _wrn=${2:-0}; _armed=1; _docok=1; _hfresh=1; _consbad=0
	  _health_get() { :; }; nm_lkm_zip() { return 1; }
	  . "$WORK/card"; echo "$_health" )
}
check "a clean verdict reads healthy" "$(card clean)" "healthy"
check "  with accepted findings too, and says how many" "$(card 'clean, 2 accepted')" "healthy, 2 accepted"
check "  but not with a finding" "$(card '1 finding worth reading')" "ℹ️ 1 finding worth reading - see the WebUI"
check "  nor with one the plan check adds" "$(card 'clean, 2 accepted' 1)" "ℹ️ 1 finding(s) - see the WebUI"

sed -n '/^ *if .*_hookran.* _mark=/,/^ *else _mark=/p' "$HERE/module/service.sh" > "$WORK/mark"
mark() { ( _hookran=1 _armed=1 _nmlrc=0 _rules=9 _health=$1; _health_get() { :; }; . "$WORK/mark"; echo "$_mark" ); }
check "the green mark is for a healthy one, accepted findings included" \
	"$(mark healthy)$(mark 'healthy, 2 accepted')" "✅✅"
check "  and for nothing else" "$(mark 'health unknown (no record)')$(mark 'ℹ️ 1 finding(s) - see the WebUI')" "ℹ️ℹ️"

echo
echo "the saved check after the late passes"
{ sed -n '/^    _late_absorb() {/,/^    }$/p;/^    _late_check() {/,/^    }$/p' "$HERE/module/service.sh"
  echo 'late_reload() {'; grep '_recheck=1 ;; esac$' "$HERE/module/service.sh"; echo '}'; } > "$WORK/recheck"
# recheck <reload counters> <absorb output> [exit of the check]: how often the check ran, and
# whether it is still due.
recheck() {
	( BIN=bin; _recheck=0; nmlog() { :; }; nmlog_absorb_notes() { :; }; : > "$WORK/ran"; _want=${3:-0}
	  nmto() { shift; case "$2" in absorb) echo "$_out" ;; check) echo "$*" >> "$WORK/ran"; _rc=${_want%% *}; _want=${_want#* }; return "$_rc" ;; esac; }
	  sleep() { :; }
	  . "$WORK/recheck"; _rl2_all="nomount reload: $1, +0 -0 binds, 0 failed, 0 skipped"; _out=$2
	  late_reload; _late_absorb late; _late_check "late passes"
	  echo "$(grep -c '^bin check --write$' "$WORK/ran") due=$_recheck" )
}
fresh
same='+0 ~0 -0 rules' idle='nomount absorb: nothing to absorb; 1 mount(s) left by design and still visible'
check "nothing changed: not run again" "$(recheck "$same" "$idle")" "0 due=0"
check "  nor with a clean mount table" "$(recheck "$same" 'nomount absorb: nothing mounted over the ROM (posture clean)')" "0 due=0"
check "  nor with the switch off" "$(recheck "$same" "nomount absorb: off - other modules' mounts are left alone, and apps can see them")" "0 due=0"
check "the late reload changed a rule: run again" "$(recheck '+0 ~1 -0 rules' "$idle")" "1 due=0"
check "absorb took a mount: run again" "$(recheck "$same" 'nomount absorb: 1 mount(s) absorbed')" "1 due=0"
check "  also one only another process saw" "$(recheck "$same" "dropped redundant mount /system/etc/hosts in zygote64 (pid 9) (already served by an injection)
$idle")" "1 due=0"
check "  also next to a my_* mount that has to stay" "$(recheck "$same" "nomount: LEAK /my_product/a <- /data/adb/modules/m/a is redundant - the next boot then serves it by injection with nothing to absorb
nomount absorb: 1 mount(s) absorbed as 0 rule(s)")" "1 due=0"
check "  the my_* mount alone changes nothing" "$(recheck "$same" "nomount: LEAK /my_product/a <- /data/adb/modules/m/a is redundant - the next boot then serves it by injection with nothing to absorb
nomount absorb: nothing to absorb, but 1 foreign mount(s) remain, plus 0 more left by design - the posture is not clean")" "0 due=0"
check "a tmpfs over a ROM folder was taken: run again" "$(recheck "$same" "nomount absorb: 1 ROM director(ies) emptied mountlessly (0 failed)
$idle")" "1 due=0"
check "absorb dropped a rule of its own: run again" "$(recheck "$same" "released 1 absorbed rule(s) now on the opt-out list: /system/etc/x
$idle")" "1 due=0"
check "an app's APK was served again: run again" "$(recheck "$same" "re-served 1 recorded APK rule(s)
$idle")" "1 due=0"
check "a check that found something is done" "$(recheck '+0 ~1 -0 rules' "$idle" 2)" "1 due=0"
check "  one that timed out is tried once more, and stays due" "$(recheck '+0 ~1 -0 rules' "$idle" 124)" "2 due=1"
check "  and one that could not be saved" "$(recheck '+0 ~1 -0 rules' "$idle" 4)" "2 due=1"
check "  the second try can settle it" "$(recheck '+0 ~1 -0 rules' "$idle" '124 1')" "2 due=0"
: > "$NMDIR/disabled"
check "a paused Suite does not run it" "$(recheck '+0 ~1 -0 rules' "$idle")" "0 due=1"

echo "watchers across a soft reboot"
fresh; boot foreground; : > "$NMDIR/.uidwatch.lock"; echo "$(cat "$NM_BOOT_ID") 1" > "$NMDIR/.watchers"
nm_watch_state_reset
check "watcher locks from this kernel boot are kept" "$([ -e "$NMDIR/.uidwatch.lock" ] && echo kept || echo gone)" "kept"
echo "boot-next-$$" > "$NM_BOOT_ID"; nm_watch_state_reset
check "  and an earlier boot's are cleared" "$([ -e "$NMDIR/.uidwatch.lock" ] && echo kept || echo gone)" "gone"
# A fake inotifyd whose command line names its handler, as the real one's does.
printf '#!/bin/sh\nwhile :; do sleep 1; done\n' > "$WORK/inotifyd"; chmod 0755 "$WORK/inotifyd"
"$WORK/inotifyd" "$MODDIR/uidwatch.sh" /data/system:w & w1=$!
"$WORK/inotifyd" "$WORK/other/uidwatch.sh" /data/system:w & w3=$!
sleep 30 & w2=$!
sleep 0.3
fresh; boot foreground; echo "$(cat "$NM_BOOT_ID") $w1 $w2 $w3" > "$NMDIR/.watchers"
nm_watchers_stop; sleep 1
check "a soft reboot stops this boot's watchers before starting new ones" \
	"$(kill -0 "$w1" 2>/dev/null && echo alive || echo stopped)" "stopped"
check "  and nothing that is not inotifyd" "$(kill -0 "$w2" 2>/dev/null && echo alive || echo stopped)" "alive"
check "  nor another module's inotifyd on a reused pid" "$(kill -0 "$w3" 2>/dev/null && echo alive || echo stopped)" "alive"
"$WORK/inotifyd" "$MODDIR/checkwatch.sh" /x:c & w1=$!
sleep 0.3
echo "boot-old-$$ $w1" > "$NMDIR/.watchers"; nm_watchers_stop
check "  and no pid recorded in an earlier kernel boot" "$(kill -0 "$w1" 2>/dev/null && echo alive || echo stopped)" "alive"
kill "$w1" "$w2" "$w3" 2>/dev/null
unset w1 w2 w3

echo
echo "absorb on a boot whose mount pass never ran"
fresh; boot foreground; rm -f "$WORK/bin.calls"; BIN="$WORK/stub"; : > "$NMDIR/my_hookless"
nm_early_absorb
check "another metamodule's boot runs no early absorb" "$(cat "$WORK/bin.calls" 2>/dev/null)" ""
cat "$NM_BOOT_ID" > "$NMDIR/mountpass.ts"; nm_early_absorb
check "  while this boot's own pass does" "$(cat "$WORK/bin.calls" 2>/dev/null)" "absorb --early --auto"
unset BIN

echo
echo "two boot scripts arming at once"
double=0; t=0
while [ "$t" -lt 20 ]; do
	fresh; echo "race-$t-$$" > "$NM_BOOT_ID"; echo 1 > "$NMDIR/bootcount"; : > "$NMDIR/probation"
	nm_guard_bump a >/dev/null 2>&1 &
	nm_guard_bump b >/dev/null 2>&1 &
	wait
	[ "$(cat "$NMDIR/bootcount")" = 2 ] || double=$((double + 1))
	t=$((t + 1))
done
check "a probation boot armed twice at once is counted once" "$double" "0"
unset double t

echo
echo "what the incident says about the cause"
NM_MODULES="$WORK/modules"; NM_TOMBSTONES="$WORK/tomb"
mkdir -p "$NM_MODULES/hma/zygisk" "$NM_MODULES/pif/zygisk" "$NM_MODULES/off/zygisk" "$NM_MODULES/plain" "$NM_TOMBSTONES" "$WORK/bin"
touch "$NM_MODULES/off/disable"
fresh; boot foreground; boot foreground; boot foreground
check "a hard trip names its reason, not the stage that noticed it" \
	"$(grep -c '^reason=the last 2 boots did not finish (boot counter 3, parks at 3)$' "$NMDIR/incident.log")" "1"
check "  keeps the counter line" "$(grep -c '^bootcount=3 guard_max=3$' "$NMDIR/incident.log")" "1"
check "  and drops the rule count, always 0 that early" "$(grep -c '^rules_at_trip=' "$NMDIR/incident.log")" "0"
check "  and lists the enabled Zygisk modules" \
	"$(sed -n 's/^zygisk_modules=//p' "$NMDIR/incident.log")" "hma pif "
fresh; boot foreground
cat > "$NM_TOMBSTONES/tombstone_00" <<'EOF'
pid: 6141, tid: 6149, name: Thread-2  >>> system_server <<<
Abort message: 'Check failed: IsExceptionPending() Pending exception expected.'
backtrace:
      #00 pc 000000000008990c  /apex/com.android.runtime/lib64/bionic/libc.so (abort+160)
      #11 pc 0000000000046656  [anon:dalvik-DEX data]

backtrace:
      #00 pc 0000000000001000  /data/adb/modules/other/lib.so
EOF
soft 4 >/dev/null
check "a crash in dex loaded from memory gives a hint" \
	"$(grep -c '^hint=system_server crashed in code another module loaded.*Likely cause, one of: hma pif $' "$NMDIR/incident.log")" "1"
check "  quoting the first such frame of the crashing thread" \
	"$(grep -c '^  #11 pc 0000000000046656  \[anon:dalvik-DEX data\]$' "$NMDIR/incident.log")" "1"
fresh; boot foreground
printf 'pid: 1, tid: 1, name: x  >>> system_server <<<\nbacktrace:\n      #00 pc 0  /system/lib64/libc.so\n\nbacktrace:\n      #00 pc 0  [anon:dalvik-DEX data]\n' \
	> "$NM_TOMBSTONES/tombstone_00"
printf '#!/bin/sh\necho "E AndroidRuntime: java.lang.RuntimeException: boom"\n' > "$WORK/bin/logcat"
chmod +x "$WORK/bin/logcat"
PATH="$WORK/bin:$PATH" soft 4 >/dev/null
check "a frame from another thread, and a Java crash with no hook frame, give none" \
	"$(grep -c '^hint=' "$NMDIR/incident.log")" "0"
fresh; boot foreground; rm -f "$NM_TOMBSTONES/tombstone_00"
printf '#!/bin/sh\necho "E AndroidRuntime: *** FATAL EXCEPTION IN SYSTEM PROCESS: main"\necho "E AndroidRuntime: java.lang.NullPointerException"\necho "E AndroidRuntime: 	at LSPHooker_.getMember(Unknown Source:8)"\n' > "$WORK/bin/logcat"
PATH="$WORK/bin:$PATH" soft 4 >/dev/null
check "a Java crash through an Xposed hook gives the hint" "$(grep -c '^hint=system_server crashed' "$NMDIR/incident.log")" "1"
check "  and quotes the hook frame" "$(grep -c 'at LSPHooker_.getMember' "$NMDIR/incident.log")" "1"
fresh; boot foreground; boot foreground; boot foreground
check "a hard trip does not read this boot's crash buffer" "$(grep -c '^hint=' "$NMDIR/incident.log")" "0"
rm -f "$WORK/bin/logcat"
NM_MODULES=/data/adb/modules; NM_TOMBSTONES=/data/tombstones

echo
echo "a pass that left rules unserved"
out=$(printf 'nomount reload: +1 ~0 -0 rules\nnomount: failed /system/etc/a: module file missing: /m/a\nnomount: rule refused for /system/etc/b: EEXIST\nnomount: WARNING 2 rule(s) failed to apply - the injection set is incomplete\n')
fresh; nm_log_failures "$out"
check "every named failure reaches boot.log" "$(grep -cE '^.*  nomount: (failed|rule refused for) ' "$BOOTLOG")" "2"
check "the card's count is the pass's own" "$(nm_fail_count "$out")" "2"

echo
echo "a boot with no mount pass does not bury a guard record"
fresh; boot foreground; boot foreground; boot foreground
nm_incident_no_entry
check "a guard trip's incident survives" "$(grep -c '^bootcount=3' "$NMDIR/incident.log")" "1"
fresh; boot foreground; soft 4 >/dev/null
nm_incident_no_entry
check "  and so does a crash loop's" "$(grep -c '^reason=system_server' "$NMDIR/incident.log")" "1"
fresh; echo "reason=the installer's live load of the engine module never finished (x)" > "$NMDIR/incident.log"
nm_incident_no_entry
check "  and so does an installer park's" "$(grep -c "^reason=the installer's" "$NMDIR/incident.log")" "1"
fresh; nm_incident_no_entry
check "with no record, it writes its own" "$(grep -c '^reason=no boot entry point' "$NMDIR/incident.log")" "1"
echo "reason=engine did not run: x" > "$NMDIR/incident.log"; nm_incident_no_entry
check "  and replaces one that is not a guard record" "$(grep -c '^reason=no boot entry point' "$NMDIR/incident.log")" "1"

echo
echo "nmto"
timeout() { return 143; }
nmto 1 true; check "a busybox timeout's 143 reads as timed out" "$?" "124"
timeout() { return 3; }
nmto 1 true; check "  and any other status passes through" "$?" "3"
unset -f timeout
nmto 1 sleep 5; check "a real timeout says 124" "$?" "124"

echo
echo "a pause is not a guard trip"
fresh; boot clean; echo 'reason=old' > "$NMDIR/incident.log"; echo "paused boot=boot-1-$$" > "$NMDIR/disabled"
boot foreground; boot foreground; boot foreground; boot foreground
check "failed boots while paused record no incident" "$(cat "$NMDIR/incident.log")" "reason=old"
check "  keep the pause marker" "$(nm_paused && echo paused || echo tripped)" "paused"
check "  and the card says who did it" "$(nm_parked_card | cut -d' ' -f2-4)" "paused by you"
check "  and raise no boot counter" "$(cat "$NMDIR/bootcount" 2>/dev/null || echo none)" "none"
pending() { fresh; echo "boot-now-$$" > "$NM_BOOT_ID"; echo "paused boot=boot-now-$$" > "$NMDIR/pause-next"; }
left() { [ -e "$NMDIR/pause-next" ] && echo pending || echo gone; }
pending; nm_pause_take
check "a pause waits for the reboot" "$(tripped) $(left)" "armed pending"
echo "boot-next-$$" > "$NM_BOOT_ID"; nm_pause_take
check "  and the next boot takes it" "$(nm_paused && echo paused) $(left)" "paused gone"
nm_guard_bump test >/dev/null; rc=$?
check "  which stops the mount pass and counts nothing" "$rc $(cat "$NMDIR/bootcount" 2>/dev/null || echo none)" "1 none"
pending; echo 2 > "$NMDIR/bootcount"; echo "boot-next-$$" > "$NM_BOOT_ID"; nm_pause_take; nm_guard_bump test
check "a guard trip wins over it" "$(nm_paused && echo paused || tripped) $(left)" "tripped gone"
pending; : > "$NMDIR/.install-insmod"; echo "boot-next-$$" > "$NM_BOOT_ID"; nm_pause_take
check "  and so does an install that took the kernel down" "$(tripped) $(left)" "armed gone"
rm -f "$NMDIR/.install-insmod"
fresh
: > "$NMDIR/disabled"
check "an empty marker is the guard's" "$(nm_paused && echo paused || echo tripped)" "tripped"
check "  and its card says so" "$(nm_parked_card)" "⛔ disabled - bootloop guard tripped, see the WebUI"
fresh; cat "$NM_BOOT_ID" > "$NMDIR/probation"; echo 1 > "$NMDIR/bootcount"
nm_guard_fg_done; nm_guard_late_release
check "a resume during a paused boot keeps its probation for the next one" "$(on_probation) $(cat "$NMDIR/bootcount")" "on 1"
echo other-boot > "$NMDIR/probation"; nm_guard_late_release
check "  and that one ends it" "$(on_probation)" "off"

echo
echo "the guard's card on Magisk"
if command -v ksud >/dev/null 2>&1 || command -v apd >/dev/null 2>&1; then
	echo "  skip: a root manager's CLI is on this host's PATH"
else
	printf 'id=meta-nomount\ndescription=old\n' > "$MODDIR/module.prop"
	BIN=/data/adb/modules/meta-nomount/bin/arm64-v8a/nomount
	( APATCH=""; nm_card "⛔ disabled - bootloop guard tripped, see the WebUI" )
	check "points Magisk at the action button" \
		"$(sed -n 's/^description=//p' "$MODDIR/module.prop")" \
		"⛔ disabled - bootloop guard tripped, tap the action button"
	( APATCH=""; nm_card "ℹ️ 3 rules - late module content may not be served - tap Reload in the WebUI" )
	check "  and Reload at a command its root shell can run" \
		"$(sed -n 's/^description=//p' "$MODDIR/module.prop")" \
		"ℹ️ 3 rules - late module content may not be served - run $BIN reload"
	echo 'version=vtest' > "$MODDIR/module.prop"
fi

echo
echo "a ksud without module config"
mkdir -p "$WORK/kbin"; printf '#!/bin/sh\nexit 2\n' > "$WORK/kbin/ksud"; chmod +x "$WORK/kbin/ksud"
printf 'id=meta-nomount\ndescription=old\n' > "$MODDIR/module.prop"
( PATH="$WORK/kbin:$PATH"; APATCH=""; nm_card "ℹ️ 3 rules - tap Reload in the WebUI" )
check "falls back to module.prop, worded for a manager with a WebUI" \
	"$(sed -n 's/^description=//p' "$MODDIR/module.prop")" "ℹ️ 3 rules - tap Reload in the WebUI"
echo 'version=vtest' > "$MODDIR/module.prop"

echo
echo "a crash-loop park drops every engine table, not only the rules"
cat > "$WORK/fake-nm" <<'EOF'
#!/bin/sh
echo "$*" >> "$FAKE_NM_LOG"
[ "$*" = "l p" ] && printf '/data/x/\n/data/y z/\n'
exit 0
EOF
chmod +x "$WORK/fake-nm"
FAKE_NM_LOG="$WORK/nm.log"; export FAKE_NM_LOG
# The Magisk case above leaves BIN at the real binary path, and a park runs "$BIN" unbind.
unset BIN
fresh; boot foreground; : > "$FAKE_NM_LOG"
_ob=$NM_BIN; NM_BIN="$WORK/fake-nm"
check "a third restart parks it" "$(soft 4)" "parked"
NM_BIN=$_ob
check "  and empties all three ghost tables" "$(grep -cxE 'k g [puc]-' "$FAKE_NM_LOG")" "3"
check "  and clears the maps cloak in one call" "$(grep -cx 'k p -' "$FAKE_NM_LOG") $(grep -c '^k p ~' "$FAKE_NM_LOG")" "1 0"

echo
echo "an installer insmod that never returned, on a /data that refuses the park"
fresh; : > "$MODDIR/lkm-load.sh"
echo "build abc on 6.1.0" > "$NMDIR/.install-insmod"
mkdir -p "$WORK/notouch"; printf '#!/bin/sh\nexit 1\n' > "$WORK/notouch/touch"; chmod +x "$WORK/notouch/touch"
( PATH="$WORK/notouch:$PATH"; nm_lkm_boot_load >/dev/null 2>&1; nm_lkm_boot_load >/dev/null 2>&1; echo "$?" > "$WORK/ii.rc" )
check "keeps the marker, so a later entry this boot does not load the module" \
	"$(cat "$WORK/ii.rc") $([ -e "$NMDIR/.install-insmod" ] && echo left || echo gone) $(tripped)" "0 left armed"

echo
echo "an installer insmod that never returned"
fresh; : > "$MODDIR/lkm-load.sh"
echo "build abc on 6.1.0" > "$NMDIR/.install-insmod"
nm_lkm_boot_load >/dev/null 2>&1; rc=$?
check "parks the next boot instead of loading the module again" "$rc $(tripped)" "0 tripped"
check "  with an incident naming the installer" \
	"$(grep -c "^reason=the installer's live load of the engine module never finished (build abc on 6.1.0)" "$NMDIR/incident.log")" "1"
check "  and the marker is consumed" "$([ -e "$NMDIR/.install-insmod" ] && echo left || echo gone)" "gone"
rm -f "$MODDIR/lkm-load.sh"
echo
echo "what the mount pass reads from nomount's output"
mkdir -p "$WORK/mpbin"
cat > "$WORK/mpbin/nomount" <<'FAKE'
#!/bin/sh
[ "$1" = mount ] || exit 0
cat "$MP_OUT"
exit "$MP_RC"
FAKE
chmod 0755 "$WORK/mpbin/nomount"
_savebin=${BIN-}; BIN="$WORK/mpbin/nomount"; MP_OUT="$WORK/mp.out"; export MP_OUT MP_RC
mp() { printf '%s\n' "$2" > "$MP_OUT"; MP_RC=$1; : > "$BOOTLOG"; _driver_ok=1; touch "$NMDIR/disabled"; nm_mount_pass > /dev/null; rm -f "$NMDIR/disabled"; }
fresh
mp 1 "Error: hookless NoMount engine not responding - is the CONFIG_NOMOUNT kernel loaded?: nm v: no engine"
check "an engine that does not answer is noticed" "$_driver_ok" "0"
check "  and its reason reaches boot.log on one line" \
	"$(grep -c 'reason: Error: hookless NoMount engine not responding' "$BOOTLOG")" "1"
mp 3 "nomount: failed /system/etc/a: EINVAL
nomount: WARNING 1 rule(s) could not be applied
nomount(suite): 3 modules | 9 rules, 0 whiteouts, 0 my_* binds, 1 failed, 0 skipped | 0 hidden | mountless"
check "a partial pass logs how many and which" \
	"$(grep -c 'finished with 1 rule(s) unserved' "$BOOTLOG")$(grep -c 'failed /system/etc/a' "$BOOTLOG")" "11"
mp 0 "nomount: WARNING 2 rule(s) could not be applied
nomount(suite): 3 modules | 9 rules"
check "a WARNING on a clean exit still reaches boot.log" "$(grep -c 'nomount: WARNING 2 rule' "$BOOTLOG")" "1"
BIN=$_savebin; [ -n "$BIN" ] || unset BIN

echo
echo "the boot reason, set after post-fs-data on some ROMs"
mkdir -p "$WORK/gpbin"
cat > "$WORK/gpbin/getprop" <<'FAKE'
#!/bin/sh
[ "$1" = ro.boot.bootreason ] && cat "$GP_REASON" 2>/dev/null
exit 0
FAKE
chmod 0755 "$WORK/gpbin/getprop"
_savepath=$PATH; PATH="$WORK/gpbin:$PATH"; GP_REASON="$WORK/gp.reason"; export GP_REASON
fresh; : > "$GP_REASON"
boot clean
check "an unset reason is left open" "$(tail -n 1 "$NMDIR/guard.history" | grep -c 'bootreason=?;')" "1"
echo 'reboot,shell' > "$GP_REASON"
nm_history_reason
check "  and filled once the boot completes" "$(tail -n 1 "$NMDIR/guard.history" | grep -c 'bootreason=reboot,shell;')" "1"
check "  once" "$([ -e "$NMDIR/.history_reason" ] && echo left || echo gone)" "gone"
echo 'kernel_panic' > "$GP_REASON"
boot clean
check "a reason set early is written at once" "$(tail -n 1 "$NMDIR/guard.history" | grep -c 'bootreason=kernel_panic;')" "1"
nm_history_reason
check "  and an earlier line is not rewritten" "$(grep -c 'bootreason=reboot,shell;' "$NMDIR/guard.history")" "1"
PATH=$_savepath

echo
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
