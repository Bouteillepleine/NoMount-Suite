#!/system/bin/sh
# inotifyd handler: run `nomount check --write` HERE, on behalf of a caller that cannot.
#
# service.sh starts this watcher at boot_completed, so it is reparented to init and
# carries no seccomp filter. The manager's WebUI, by contrast, execs from a root shell
# spawned by an app and inherits that app's filter - which denies setgroups, so the four
# checks that have to take on an app's uid cannot run there at all. A tap used to replace
# a clean report with "not fully measured (4 checks)", one SIGSYS tombstone per probe.
# The WebUI now asks here instead, and reads the report this writes.
case "$3" in
    check|conceal) ;;
    *) exit 0 ;;
esac
# 'x' alone means the watch itself went away, not that anything was written.
[ -n "$(printf %s "$1" | tr -d x)" ] || exit 0

MODDIR=/data/adb/modules/meta-nomount
NMLOG_TAG=checkwatch
# shellcheck source=module/lib.sh
. "$MODDIR/lib.sh" 2>/dev/null || exit 1

# A changed hide list (`nomount uid ...`), for the same reason as a check.
if [ "$3" = conceal ]; then
    [ -e "$NMDIR/request/conceal" ] || exit 0
    rm -f "$NMDIR/request/conceal"
    [ -e "$NMDIR/disabled" ] && exit 0
    nm_set_bin
    nm_conceal_later "after a hide list change"
    exit 0
fi

REQ="$NMDIR/request/check"
[ -e "$REQ" ] || exit 0
# The request is gone once it is read, so a refusal has to say so: the page otherwise waits
# out the whole check budget for a report that is never coming. Its event names no `check`.
_decline() {
    printf '%s\n' "$1" > "$NMDIR/request/declined" 2>/dev/null
    exit 0
}
# $NMDIR is 0700 root:root so only root can have put it there, but a request is a command
# to run the engine binary: verify rather than assume.
_own=$(stat -c '%u:%g' "$REQ" 2>/dev/null)
# Another handler took it between the two looks.
[ -n "$_own" ] || [ -e "$REQ" ] || exit 0
rm -f "$REQ"
if [ "$_own" != "0:0" ]; then
    nmlog "⚠ check request was owned by $_own, not root - ignored"
    _decline "the request was not root's"
fi

nm_paused && _decline "you paused the Suite"
[ -e "$NMDIR/disabled" ] && _decline "the Suite is parked by the bootloop guard"
nm_set_bin
[ -x "$BIN" ] || _decline "the engine binary is missing or not executable"

LOCK=$NMDIR/.checkwatch.lock
RERUN=$NMDIR/.checkwatch.rerun
if [ -f "$LOCK" ]; then
    _lp=$(cat "$LOCK" 2>/dev/null)
    case "$_lp" in ''|*[!0-9]*) _lp=0 ;; esac
    { [ "$_lp" = 0 ] || ! kill -0 "$_lp" 2>/dev/null; } && rm -f "$LOCK"
fi
# One check at a time. The one in flight started before this request, so its report cannot
# answer it: a request that finds one running leaves a marker, and that run checks once more.
_lock() { ( set -o noclobber; echo $$ > "$LOCK" ) 2>/dev/null; }
if ! _lock; then
    : > "$RERUN" 2>/dev/null
    # The holder may have let go between the two steps without seeing the marker.
    _lock || exit 0
fi
trap '[ "$(cat "$LOCK" 2>/dev/null)" = "$$" ] && rm -f "$LOCK"' EXIT INT TERM

_runs=0
while :; do
    rm -f "$RERUN"
    # `check` takes the pass lock itself, so this cannot sample a half-applied mount pass.
    nmto 90 "$BIN" check --write >/dev/null 2>&1
    _rc=$?
    if [ "$_rc" -eq 124 ]; then
        nmlog "⚠ requested check timed out after 90s - the cached report was left as it was"
    elif [ "$_rc" -eq 4 ]; then
        nmlog "⚠ requested check could not save its report (is /data full?) - the WebUI keeps the last saved one"
    else
        nmlog "check on request: verdict=$(sed -n 's/^verdict=//p' "$NMDIR/health.txt" 2>/dev/null)"
    fi
    _runs=$((_runs + 1))
    [ "$_runs" -lt 3 ] || break
    [ -e "$RERUN" ] && continue
    rm -f "$LOCK"
    # A request between that look and the unlock left its marker for a lock it could not take.
    { [ -e "$RERUN" ] && _lock; } || break
done
exit 0
