#!/system/bin/sh
MODDIR="${0%/*}"
NMLOG_TAG=metamount

_nm_notified=0
nm_notify_mounted() {
    [ "$_nm_notified" = 1 ] && return 0
    _nm_notified=1
    ksud kernel notify-module-mounted 2>/dev/null
    return 0
}
trap nm_notify_mounted EXIT
# shellcheck source=module/lib.sh
. "$MODDIR/lib.sh" 2>/dev/null || {
    echo "nomount: lib.sh missing or unreadable at $MODDIR - nothing was injected this boot; re-flash the zip" > /dev/kmsg 2>/dev/null
    nm_notify_mounted
    exit 1
}
mkdir -p "$NMDIR" && chmod 0700 "$NMDIR"
nm_state_dir_repair

nm_boot_log_rotate

nm_watch_state_reset

cat /proc/sys/kernel/random/boot_id > "$NMDIR/mountpass.ts" 2>/dev/null \
    || nmlog "⚠ could not stamp mountpass.ts - service.sh will report that no boot entry point ran"
nm_ssc_base_record "$(getprop sys.system_server.start_count 2>/dev/null)"

LOCK="$NMDIR/.mount.lock"
if ! ( : >> "$LOCK" ) 2>/dev/null; then
    nmlog "⛔ cannot create $LOCK - $NMDIR is not writable, so the bootloop guard cannot arm; nothing was injected this boot"
    exit 1
fi
exec 8>&2
exec 9>"$LOCK" 2>/dev/null
exec 2>&8 8>&-
chmod 0600 "$LOCK" 2>/dev/null
if ! command -v flock >/dev/null 2>&1; then
    nmlog "flock unavailable - mount pass running without a single-run guard"
elif ! ls /proc/self/fd/9 >/dev/null 2>&1; then
    nmlog "fd 9 is close-on-exec in this shell, so flock cannot use it - mount pass running without a single-run guard"
else
    flock -n 9 || { _nm_notified=1; exit 0; }
fi

nm_set_bin
_pass_ran=0
_driver_ok=1

chmod 0755 "$BIN" "$NM_BIN" 2>/dev/null

# Also here, not only in post-fs-data.sh. That file loads the engine before its
# own KSU early-exit, which is the right place IF the manager runs module
# post-fs-data.sh scripts before handing the metamodule slot to this script. If
# it runs them after, the mount pass below goes ahead with no engine and the
# boot serves nothing until service.sh's post-boot reload. Costs one probe:
# nm_lkm_boot_load returns immediately when the engine already answers, and this
# is inside the flock guard so only one instance can reach it.
nm_pause_take
nm_lkm_boot_load

nm_delink_ksud "susfs-action guard"

if nm_guard_bump "ksu/apatch metamount path"; then
    nm_fix_shell_tmp

    if [ -x "$BIN" ]; then
        nm_mount_pass
    else
        nm_incident_missing_binary "ksu/apatch metamount path"
    fi
elif [ -s "$NMDIR/apkstate.list" ]; then
    # Stock APKs this boot, so Android's parses of the modules' ones go. Emptied, not removed:
    # the next pass then drops the stock ones.
    rm -rf /data/system/package_cache/*
    : > "$NMDIR/apkstate.list"
fi

# Tell ksud that mounting is finished HERE, as soon as it actually is. Everything below
# is cosmetic - counting modules and writing the description card - and it ends in a call
# back into the very daemon that is waiting for this signal. Leaving the notify to the
# EXIT trap put nm_rule_counts' 15s plus an UNTIMED ksud round trip between the mount
# pass and the handoff, on every boot, with a re-entrant call in the middle of it. The
# trap stays as the safety net for the paths that exit before reaching this.
nm_notify_mounted

# In the background: if ksud waits for this script to exit, the card is boot time spent on
# a line service.sh rewrites anyway. fd 9 is the mount lock: not this block's to hold.
{
    exec 9>&-
    _nmods=0
    if [ ! -e "$NMDIR/disabled" ]; then
    nm_rule_counts
    for d in /data/adb/modules/*/; do
        [ -d "$d" ] || continue
        d=${d%/}; mid=${d##*/}
        { [ "$mid" = "meta-nomount" ] || [ "$mid" = "kernelnosu" ]; } && continue
        { [ -f "$d/disable" ] || [ -f "$d/remove" ] || [ -f "$d/skip_mount" ]; } && continue
        _sum=$(NM_MID="$mid" awk -F'\t' '$1==ENVIRON["NM_MID"]{print;exit}' "$NMDIR/modules.tsv" 2>/dev/null)
        [ -z "$_sum" ] && continue
        _nmods=$((_nmods + 1))
    done
    fi

    _mods=${_nmods:-0}
    [ "${_wo:-0}" -gt 0 ] 2>/dev/null && _wof=" · $_wo hidden" || _wof=""
    if [ -e "$NMDIR/disabled" ]; then
        _desc=$(nm_parked_card)
    elif [ "${_driver_ok:-1}" = 0 ] && nm_lkm_zip; then
        _desc="⛔ engine module did not load on this kernel - see the WebUI"
    elif [ "${_driver_ok:-1}" = 0 ]; then
        _desc="⛔ no NoMount driver - flash a NoMount kernel and reboot"
    elif [ "$_pass_ran" = 0 ]; then
        _desc="⛔ could not start this boot - see the WebUI"
    elif [ "${_mrc:-0}" -eq 3 ]; then
        _desc="ℹ️ ${_rules:-?} rules · ${_mfail:-some} failed to apply - see the WebUI"
    elif [ "${_mrc:-0}" -ne 0 ]; then
        _desc="ℹ️ mount pass unfinished (exit $_mrc) - see the WebUI"
    elif [ "${_nmlrc:-0}" -ne 0 ]; then
        _desc="ℹ️ served, rule table unreadable"
    elif [ "${_rules:-0}" = 0 ]; then
        _desc="ℹ️ ran, no module had files to serve"
    else
        _desc="✅ $_rules rules · $_rro RRO$_wof · $_mods modules · mountless"
    fi
    nm_card "$_desc" || nmlog "⚠ could not write the module description card (manager slow or refused)"
} </dev/null >/dev/null 2>&1 &

exit 0
