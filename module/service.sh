#!/system/bin/sh
MODDIR="${0%/*}"
NMLOG_TAG=service
# shellcheck source=module/lib.sh
. "$MODDIR/lib.sh" 2>/dev/null || {
    echo "nomount: lib.sh missing or unreadable at $MODDIR - the post-boot pass did not run; re-flash the zip" > /dev/kmsg 2>/dev/null
    exit 1
}
nm_service_claim || exit 0
nm_set_bin
rm -f "$NMDIR/.card.done" 2>/dev/null

_now=$(date +%s 2>/dev/null || echo 0)
_up=$(cut -d. -f1 /proc/uptime 2>/dev/null || echo 0)
_epoch_known=1
case "$_now" in ''|*[!0-9]*) _now=0; _epoch_known=0 ;; esac
case "$_up"  in ''|*[!0-9]*) _up=0;  _epoch_known=0 ;; esac
_bootepoch=$((_now - _up))
[ "$_bootepoch" -ge 1000000000 ] 2>/dev/null || _epoch_known=0
_bootid=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
# boot_id first: a clock behind at service start let the previous boot's report pass ts.
_health_fresh() {
    _hb=$(sed -n 's/^boot=//p' "$NMDIR/health.txt" 2>/dev/null)
    if [ -n "$_hb" ] && [ -n "$_bootid" ]; then
        [ "$_hb" = "$_bootid" ]
        return
    fi
    [ "$_epoch_known" = 1 ] || return 1
    _hts=$(sed -n 's/^ts=//p' "$NMDIR/health.txt" 2>/dev/null)
    case "$_hts" in ''|*[!0-9]*) return 1 ;; esac
    [ "$_hts" -ge "$_bootepoch" ]
}
_health_get() {
    _health_fresh || return 0
    sed -n "s/^$1=//p" "$NMDIR/health.txt" 2>/dev/null
}

_hookran=1
if [ -n "$_bootid" ]; then
    [ "$(cat "$NMDIR/mountpass.ts" 2>/dev/null)" = "$_bootid" ] || _hookran=0
fi
_armed=1
nm_guard_armed || _armed=0

# Before boot_completed, where Morphe's own script starts looking for nm.
# Integrators that drive NoMount do not look here. Morphe, for one, probes
# exactly /data/adb/modules/nomount/bin/nm, /data/adb/ksu/bin/nm and
# /data/adb/ap/bin/nm, and gives up if none is executable -- which is why
# "NoMount only" reported NoMount unavailable on a device that was running it.
#
# A symlink refreshed at every boot rather than a copy dropped at install: those
# directories belong to the root manager and are rewritten when it updates, so a
# copy goes quiet the first time the manager is upgraded. Never create the
# directory (its absence means that manager is not installed) and never replace
# a real file, which would be somebody else's nm.
# nomount goes alongside, because the WebUI and README tell people to run it from su.
# A link that points somewhere other than this module is another tool's and stays.
for _nmd in /data/adb/ksu/bin /data/adb/ap/bin; do
    [ -d "$_nmd" ] || continue
    for _nml in "nm:$NM_BIN" "nomount:$BIN"; do
        _nmn=${_nml%%:*}; _nmt=${_nml#*:}
        [ -e "$_nmd/$_nmn" ] && [ ! -L "$_nmd/$_nmn" ] && continue
        _nmcur=$(readlink "$_nmd/$_nmn" 2>/dev/null)
        [ "$_nmcur" = "$_nmt" ] && continue
        case "$_nmcur" in
            ""|/data/adb/modules/meta-nomount/*|/data/adb/modules_update/meta-nomount/*) ;;
            *) [ -e "$_nmd/$_nmn" ] && continue ;;
        esac
        rm -f "$_nmd/$_nmn" 2>/dev/null
        if ln -s "$_nmt" "$_nmd/$_nmn" 2>/dev/null; then
            nmlog "linked $_nmd/$_nmn -> $_nmt"
        fi
    done
done
unset _nmd _nml _nmn _nmt _nmcur

# Only a boot that injected under an armed guard can own a crash loop before boot_completed.
_soft=0
[ "$_hookran" = 1 ] && [ "$_armed" = 1 ] && [ ! -e "$NMDIR/disabled" ] && _soft=1
_ssc_base=$(nm_ssc_base)
i=0
booted=0
_parked=""
nm_stage waiting-for-boot-completed
while [ "$i" -lt 450 ]; do
    if [ "$(getprop sys.boot_completed)" = "1" ]; then booted=1; nm_stage boot-completed; nm_history_reason; break; fi
    _ssc=$(getprop sys.system_server.start_count)
    if [ "$_soft" = 1 ] && nm_guard_soft_loop "$(nm_ssc_since "$_ssc" "$_ssc_base")"; then
        _soft=0
        _parked=$_ssc
    fi
    sleep 2
    i=$((i + 1))
done
# What happened once nothing was served: data for the reader, not a verdict, since the
# module behind a crash loop often has a crash guard of its own that stops at the same time.
if [ -n "$_parked" ]; then
    _ssc=$(getprop sys.system_server.start_count)
    case "$_ssc" in ''|*[!0-9]*) _ssc=$_parked ;; esac
    echo "after_park=system_server started $((_ssc - _parked)) more time(s) after the Suite parked; boot completed: $([ "$booted" = 1 ] && echo yes || echo no)" \
        >> "$NMDIR/incident.log" 2>/dev/null
fi
unset _soft _parked _ssc _ssc_base

sleep 10

if [ "$_hookran" = 0 ]; then
    _nec=$(nm_no_entry_cause)
    if [ "$_nec" != support ]; then
        nmlog "⛔ the mount pass never ran this boot - nothing was injected, and the post-boot reload, absorb and whiteouts are skipped too. $(nm_no_entry_note "$_nec")"
    else
        nmlog "⛔ the mount pass never ran this boot - nothing was injected, and the post-boot reload, absorb and whiteouts are skipped too: serving after zygote has preloaded the stock files is itself something an app can see. On KernelSU this means the manager has no metamodule support (metamount.sh is never invoked); on Magisk it means post-fs-data.sh did not run."
    fi
fi
[ "$_hookran" = 0 ] && nm_incident_no_entry

if [ ! -e "$NMDIR/disabled" ]; then
    nm_fix_shell_tmp
    nm_delink_ksud service
fi

_bh_dir=/data/adb/bindhosts
_bh_ovr="$_bh_dir/mode_override.sh"
if [ -d "$_bh_dir" ] && [ -d /data/adb/modules/bindhosts ] &&
   [ ! -f /data/adb/modules/bindhosts/remove ] && [ -L /data/adb/metamodule ]; then
    if [ ! -e "$_bh_ovr" ] || grep -q 'NoMount Suite' "$_bh_ovr" 2>/dev/null; then
        cat > "$_bh_ovr.nm_new" <<'BHEOF'
# Written by the NoMount Suite. Safe to delete.
_nm=$(readlink -f /data/adb/metamodule 2>/dev/null)
if [ -n "$_nm" ] && [ -d "$_nm" ] && [ -f "$_nm/nomount.sha256sums" ] &&
   [ ! -f "$_nm/disable" ] && [ ! -f "$_nm/remove" ] &&
   [ ! -e /data/adb/nomount/disabled ]; then
    mode=0
fi
unset _nm
BHEOF
        _bh_rc=$?
        if [ "$_bh_rc" -eq 0 ] && mv -f "$_bh_ovr.nm_new" "$_bh_ovr" 2>/dev/null; then
            chmod 0644 "$_bh_ovr" 2>/dev/null
            nmlog "bindhosts: wrote mode_override.sh - it will use its mountless mode 0 from the next boot"
        else
            rm -f "$_bh_ovr.nm_new"
            nmlog "⚠ bindhosts: could not write mode_override.sh (rc=$_bh_rc) - it keeps its own mount mode"
        fi
    fi
fi
unset _bh_dir _bh_ovr _bh_rc

if [ "$_armed" = 0 ] && [ ! -e "$NMDIR/disabled" ]; then
    nmlog "⛔ the bootloop guard did not arm this boot - the post-boot reload, absorb, whiteouts, hide list and ghost sync are skipped too, so nothing is injected without a counter to stop a panic loop"
fi

# The manager's module card. Called again by the late subshell once its passes have run:
# the first card was taken before they changed the rule table, and a failed first reload left
# "late module content may not be served" up for the whole boot. $1 labels the log line.
nm_svc_card() {
    if [ -e "$NMDIR/disabled" ]; then
        nm_card "$(nm_parked_card)" \
            || nmlog "⚠ could not write the module description card (manager slow or refused)"
    elif [ -x "$BIN" ]; then
        nm_rule_counts
        _mnt=$(awk '$4 ~ "/adb/modules/" {n++} END{print n+0}' /proc/self/mountinfo 2>/dev/null); _mnt=${_mnt:-0}
        _sum_get() {
            printf '%s' "$2" | sed -n 's/.*"summary":{\([^}]*\)}.*/\1/p' \
                | tr ',' '\n' | sed -n "s/^\"$1\"://p" | head -1
        }
        _doc=$(nmto 30 "$BIN" check --plan --json 2>/dev/null)
        # init restarts adbd while the USB gadget settles, and /dev/socket/adbd is the ghost
        # sample's only path no rule covers: a pass in that gap has nothing to test. Re-ask.
        _try=0
        while [ "$_try" -lt 3 ]; do
            case "$(_sum_get unmeasured "$_doc")" in ''|*[!0-9]*|0) break ;; esac
            _try=$((_try + 1))
            sleep 10
            _doc=$(nmto 30 "$BIN" check --plan --json 2>/dev/null)
        done
        _err=$(_sum_get fail "$_doc")
        _wrn=$(_sum_get warn "$_doc")
        _unm=$(_sum_get unmeasured "$_doc")
        if [ "$_try" -gt 0 ]; then
            case "$_unm" in '') _say="no answer" ;; *) _say="$_unm unmeasured" ;; esac
            nmlog "card: plan check had an unmeasured row, re-asked $_try time(s), now $_say"
        fi
        unset _try _say
        case "$_unm" in ''|*[!0-9]*) _unm=0 ;; esac
        case "$_err$_wrn" in
            ''|*[!0-9]*) _docok=0; _err=0; _wrn=0 ;;
            *) _docok=1 ;;
        esac
        unset _doc
        _health_fresh && _hfresh=1 || _hfresh=0
        # A checkwatch run (the WebUI) can have written a fresh health.txt since _hv was read.
        [ "$_hfresh" = 1 ] && _hv=$(_health_get verdict)
        _cons=$(_health_get consistency)
        case "$_cons" in
            ok|ok:*|unchecked*|"") _consbad=0 ;;
            *) _consbad=1 ;;
        esac
        if [ "${_nec:-}" = folk ]; then
            _health="⛔ FinaSU did not call NoMount - set Folk Mount to Automatic, then reboot"
        elif [ "${_nec:-}" = engine ]; then
            _health=$(nm_engine_card)
        elif [ "${_hookran:-1}" = 0 ] || [ "$_armed" = 0 ]; then
            _health="⛔ mount pass never ran - see the WebUI"
        elif [ "$(_health_get engine)" = "down" ] && nm_lkm_zip; then
            _health=$(nm_engine_card)
        elif [ "$(_health_get engine)" = "down" ]; then
            _health="⛔ your kernel has no NoMount driver - flash a NoMount kernel, then reboot"
        elif [ "${_rl_rc:-0}" -eq 3 ]; then
            _health="ℹ️ ${_rlfail:-some} rule(s) failed to apply - see the WebUI"
        elif [ "${_rl_rc:-0}" -ne 0 ]; then
            _health="ℹ️ late module content may not be served - tap Reload in the WebUI"
        elif [ "$_consbad" = 1 ]; then
            _health="ℹ️ per-UID inconsistency - see the WebUI"
        elif [ "${_err:-0}" -gt 0 ]; then
            _health="ℹ️ $_err finding(s) - see the WebUI"
        elif [ -n "$_hv" ] && [ "${_hv%%,*}" != "clean" ]; then
            _health="ℹ️ $_hv - see the WebUI"
        elif [ "${_wrn:-0}" -gt 0 ]; then
            _health="ℹ️ $_wrn finding(s) - see the WebUI"
        elif [ "${_unm:-0}" -gt 0 ]; then
            _health="not fully measured - see the WebUI"
        elif [ "${_nmlrc:-0}" -ne 0 ]; then
            _health="serving, rule count unreadable"
        elif [ "${_docok:-0}" = 1 ] && [ "${_hfresh:-0}" = 1 ]; then
            _health="healthy${_hv#clean}"
        elif [ "${_docok:-0}" = 1 ]; then
            _health="health unknown (no record)"
        else
            _health="health unknown (check incomplete)"
        fi
        _fgn=$(_health_get mounts_foreign)
        case "$_fgn" in
            ''|*[!0-9]*)
                _fgn=""
                ;;
        esac
        if [ -z "$_fgn" ]; then
            if [ "${_mnt:-0}" -gt 0 ]; then
                _mstate="$_mnt mount(s), origin unknown"
            else
                _mstate="0 mounts"
            fi
        elif [ "$_fgn" -gt 0 ]; then
            _mstate="ℹ $_fgn foreign mount(s)"
        elif [ "${_mnt:-0}" -gt 0 ]; then
            _mstate="$_mnt mount by design"
        else
            _mstate="0 mounts"
        fi
        _mu=$(_health_get manager_umount | head -1)
        if [ "$_mu" = "on" ]; then
            # shellcheck disable=SC1111  # typographic quotes on purpose: this names
            if [ "${_mnt:-0}" -gt 0 ]; then
                _muc=" · “kernel umount” ON (hides our $_mnt bind(s))"
                _mul=", manager kernel_umount is ON (hides our $_mnt bind(s))"
            else
                _muc=" · “kernel umount” ON (nothing to unmount)"
                _mul=", manager kernel_umount is ON (nothing here to unmount)"
            fi
        else
            _muc=""
            _mul=""
        fi
        if [ "${_hookran:-1}" = 0 ] || [ "$_armed" = 0 ] || [ "$(_health_get engine)" = "down" ]; then _mark="⛔"
        elif [ "${_health%%,*}" = healthy ] && [ "${_nmlrc:-0}" -eq 0 ] && [ "${_rules:-0}" -gt 0 ] 2>/dev/null; then _mark="✅"
        else _mark="ℹ️"; _health=${_health#ℹ️ }; fi
        [ "${_wo:-0}" -gt 0 ] 2>/dev/null && _wof=" · $_wo hidden" || _wof=""
        if [ "${_nmlrc:-0}" -ne 0 ]; then
            _rphr="rule count unavailable"
        else
            _rphr="$_rules rules · $_rro RRO$_wof"
        fi
        if nm_card "$_mark $_rphr · $_mstate - $_health$_muc"; then
            nmlog "card refreshed${1:+ $1} ($_rphr, $_mstate, $_health$_mul)"
        else
            nmlog "⚠ could not write the module description card (manager slow or refused)"
        fi
    fi
}

if [ -x "$BIN" ] && [ ! -e "$NMDIR/disabled" ] && [ "$_armed" = 1 ] && [ "$_hookran" = 1 ]; then
    nm_stage reload
    _rl_all=$(nmto 60 "$BIN" reload 2>&1)
    _rl_rc=$?
    _rl=$(_rl_summary "$_rl_all")
    if [ "$_rl_rc" -eq 124 ]; then
        nmlog "post-boot reload timed out after 60s - late module content may be unserved"
    elif [ "$_rl_rc" -eq 3 ]; then
        nmlog "⚠ post-boot reload left rules unserved: $_rl"
        nm_log_failures "$_rl_all"
        _rlfail=$(nm_fail_count "$_rl_all")
    elif [ "$_rl_rc" -ne 0 ]; then
        nmlog "⚠ post-boot reload FAILED (exit $_rl_rc) - content written by module service.sh is not served: $_rl"
    else
        nmlog "post-boot reload: $_rl"
    fi
fi

if [ -x "$BIN" ] && [ ! -e "$NMDIR/disabled" ] && [ "$_armed" = 1 ] && [ "$_hookran" = 1 ]; then
    nm_stage absorb
    _ab_all=$(nmto 90 "$BIN" absorb --auto 2>&1)
    _ab_rc=$?
    nmlog_absorb_notes "$_ab_all"
    _ab=$(printf '%s\n' "$_ab_all" | tail -1)
    if [ "$_ab_rc" -eq 124 ]; then
        nmlog "absorb timed out after 90s - continuing boot"
    elif [ "$_ab_rc" -ne 0 ]; then
        nmlog "⚠ absorb FAILED (exit $_ab_rc) - foreign mounts may still be visible: $_ab"
    else
        nmlog "$_ab"
    fi
    _guard_count=$(cat "$NMDIR/bootcount" 2>/dev/null)
    rm -f "$NMDIR/.guard_fg"
    # rvb-style modules bind once shared storage is up, which waits for the first unlock.
    _unlocked=0
    [ -d /sdcard/Android ] && _unlocked=1
    _late_absorb() {
        _abw=$1; shift
        _ab2_all=$(nmto 90 "$BIN" absorb --auto "$@" 2>&1)
        _ab2_rc=$?
        nmlog_absorb_notes "$_ab2_all"
        _ab2=$(printf '%s\n' "$_ab2_all" | tail -1)
        if [ "$_ab2_rc" -eq 124 ]; then
            nmlog "$_abw absorb pass timed out after 90s"
        elif [ "$_ab2_rc" -ne 0 ]; then
            nmlog "⚠ $_abw absorb pass FAILED (exit $_ab2_rc): $_ab2"
        else
            nmlog "$_abw absorb pass: $_ab2"
        fi
        # By line start: a LEAK line can quote "nothing to absorb".
        if printf '%s\n' "$_ab2_all" | grep -q -e '^released ' -e '^dropped ' -e '^re-served ' \
            -e '^nomount absorb: [0-9]* ROM director' ||
            ! printf '%s\n' "$_ab2_all" | grep -q -e '^nomount absorb: nothing ' -e '^nomount absorb: off '; then
            _recheck=1
        fi
    }
    # The saved check ran before the late passes, so it can name what they have changed.
    _late_check() {
        for _lc_try in 1 2; do
            [ "$_recheck" = 1 ] && [ ! -e "$NMDIR/disabled" ] || return 0
            [ "$_lc_try" = 1 ] || sleep 20
            nmto 60 "$BIN" check --write >/dev/null 2>&1
            _lc_rc=$?
            nmlog "check run again after the $1 (exit $_lc_rc)"
            case $_lc_rc in 4|124) ;; *) _recheck=0 ;; esac
        done
    }
    _recheck=0
    (
        sleep 45
        nm_guard_late_hold "$_guard_count" "$$"
        _guard_count=$(cat "$NMDIR/bootcount" 2>/dev/null)
        nm_stage late
        # This subshell owns the counter reset, because it outlives the foreground script
        # by ~40s and installs rules the whole way: resetting downstream of boot_completed
        # but upstream of THIS pass left every crash in it happening at count 1, and the
        # count back at 0 from the moment the crash became possible.
        _late_reset() {
            [ "$booted" = "1" ] || return 0
            nm_guard_late_release
            nmlog "boot completed and the late passes returned, guard counter reset"
        }
        [ -e "$NMDIR/disabled" ] && { _late_reset; exit 0; }
        _rl2_all=$(nmto 60 "$BIN" reload 2>&1)
        _rl2_rc=$?
        if [ "$_rl2_rc" -eq 124 ]; then
            nmlog "late reload pass timed out after 60s"
        elif [ "$_rl2_rc" -eq 3 ]; then
            nmlog "⚠ late reload pass left rules unserved: $(_rl_summary "$_rl2_all")"
            nm_log_failures "$_rl2_all"
            _rlfail=$(nm_fail_count "$_rl2_all")
        elif [ "$_rl2_rc" -ne 0 ]; then
            nmlog "⚠ late reload pass FAILED (exit $_rl2_rc): $(_rl_summary "$_rl2_all")"
        else
            nmlog "late reload pass: $(_rl_summary "$_rl2_all")"
        fi
        # --late counts a bind it does not see as gone, so not before the unlock.
        if [ "$_unlocked" = 1 ]; then _late_absorb late --late; else _late_absorb late; fi
        # HMA may not have been up for the first one.
        if _has_entries "$NMDIR/uidhide" || _follow_ksu || _has_entries "$NMDIR/uidhide.cache"; then
            nm_conceal_sync "late"
        fi
        _late_reset
        # After the foreground's card, so this one, from the late reload's answer, is the one
        # left standing.
        _cw=0
        while [ ! -e "$NMDIR/.card.done" ] && [ "$_cw" -lt 450 ]; do
            sleep 2
            _cw=$((_cw + 1))
        done
        _rl_rc=$_rl2_rc
        case $(_rl_summary "$_rl2_all") in *"+0 ~0 -0 rules"*) ;; *) _recheck=1 ;; esac
        _late_check "late passes"
        nm_svc_card "after the late passes"
        [ "$_unlocked" = 1 ] && exit 0
        # Never completed: the late hold stays, so this boot still counts.
        [ "$booted" = 1 ] || _guard_count=
        while [ ! -d /sdcard/Android ]; do sleep 10; done
        for _uw in 15 45; do
            sleep "$_uw"
            [ -e "$NMDIR/disabled" ] && exit 0
            if [ "$_uw" = 45 ]; then nm_guard_pass "$_guard_count" _late_absorb after-unlock --late
            else nm_guard_pass "$_guard_count" _late_absorb after-unlock; fi
            _late_check "after-unlock pass"
        done
    ) &
    _late_owns_reset=1
fi

if [ "$booted" != "1" ]; then
    nmlog "boot_completed never set - leaving guard counter armed"
fi

if [ "$_armed" = 1 ] && [ "$_hookran" = 1 ]; then
if [ -x "$BIN" ] && [ ! -e "$NMDIR/disabled" ] && _has_entries "$NMDIR/whiteouts.txt"; then
    _wo_all=$(nmto 30 "$BIN" whiteout apply 2>&1)
    _wo_rc=$?
    _wo_last=$(printf '%s\n' "$_wo_all" | tail -1)
    if [ "$_wo_rc" -ne 0 ]; then
        nmlog "⚠ whiteout apply FAILED (exit $_wo_rc) - hidden paths are still visible: $_wo_last"
    else
        nmlog "$_wo_last"
    fi
    unset _wo_all _wo_rc _wo_last
fi
fi

if [ -x "$BIN" ] && [ ! -e "$NMDIR/disabled" ] && [ "$_armed" = 1 ] \
   && { _has_entries "$NMDIR/uidhide" || _follow_ksu || _has_entries "$NMDIR/uidhide.cache"; }; then
    # The ghost sync below runs either way; a second one here only spends nm spawns.
    _bl=$(export NM_REDACT_HIDE_LIST=1 NM_NO_GHOST_RESYNC=1; nmto 60 "$BIN" uid apply 2>&1)
    _bl_rc=$?
    if [ "$_bl_rc" -eq 0 ]; then
        nmlog "hide list re-applied ($_bl)"
    elif [ "$_bl_rc" -eq 124 ]; then
        nmlog "⚠ hide list apply timed out after 60s - apps you believe are hidden are not"
    else
        nmlog "⚠ hide list apply FAILED (exit $_bl_rc): $_bl"
    fi
    unset _bl _bl_rc
fi

if [ -x "$BIN" ] && [ ! -e "$NMDIR/disabled" ] && [ "$_armed" = 1 ]; then
    nm_stage ghost
    _gh=$(nmto 60 "$BIN" ghost sync 2>&1)
    _gh_rc=$?
    if [ "$_gh_rc" -eq 124 ]; then
        nmlog "⚠ ghost sync timed out after 60s - the existence oracles stay open this boot"
    elif [ "$_gh_rc" -ne 0 ]; then
        nmlog "⚠ ghost sync FAILED (rc=$_gh_rc): $(printf '%s\n' "$_gh" | tail -1)"
    else
        printf '%s\n' "$_gh" | while IFS= read -r _gl; do
            [ -n "$_gl" ] && nmlog "$_gl"
        done
    fi
    unset _gh _gh_rc
fi

# The maps cloak. Separate from ghost on purpose: ghost covers paths the Suite
# itself injects, this covers what a Zygisk implementation dlopen()s into an app
# (/data/adb/modules/<mod>/...), which shows up in that app's OWN mapping list.
# A kernel without the pathhide knob answers "unknown knob" and the sync reports
# the cloak as unavailable rather than failing the boot.
# The mount pass already armed it before zygote; this re-sync logs only a failure.
if [ -x "$BIN" ] && [ ! -e "$NMDIR/disabled" ] && [ "$_armed" = 1 ]; then
    nm_pathhide_sync 60 quiet
fi

# Reset the bootloop counter HERE, not at boot_completed.
#
# It used to clear as soon as sys.boot_completed went to 1, which is before whiteout
# apply, uid apply, ghost sync and pathhide sync have run -- the four passes that install
# rules in the kernel, and so the four most likely to panic. A panic in any of them
# produced a reboot cycle that reached boot_completed every time, cleared the counter
# every time, and therefore never reached GUARD_MAX: the guard could not park the Suite,
# and the only way out was recovery. The passes above have all returned by this line.
#
# The 45s late reload/absorb has NOT: it is still queued when this line is reached, and it
# writes the rule table too. So this boot stops counting here, and that subshell counts it
# again only while its own passes run (nm_guard_late_hold), then clears it. Holding the
# count from boot to the end of the late pass parked a healthy Suite after two reboots.
if [ "$booted" = "1" ] && [ "${_late_owns_reset:-0}" != 1 ]; then
    nm_guard_count_clear
    nm_probation_end
    nm_stage finished
    nm_lastgood_write
    nmlog "boot completed and the late passes returned, guard counter reset"
elif [ "$booted" = "1" ]; then
    nm_guard_fg_done
    nmlog "foreground passes returned, guard counter cleared (the late pass holds it while it runs)"
fi

# inotifyd EXECS its handler, so the handler carries the exec bit -- and the installer's
# modes do not reliably survive it. checkwatch.sh shipped 0644: inotifyd started, stayed
# resident, wrote its pid, and then failed to exec the handler on every single event, in
# silence, because the spawn itself had succeeded. Re-assert the bit here the way
# post-fs-data.sh and metamount.sh already re-assert $BIN's, so a device already in that
# state heals on its next boot instead of waiting for a reflash.
#
# Note what this does NOT do: a liveness check on the spawned pid cannot see that bug,
# because inotifyd is the process that lives and the handler is what fails later. The
# -x test is the one that catches it, and it is deterministic.
nm_watch() {
    _w_h="$1"; _w_dir="$2"; _w_mask="$3"; _w_label="$4"
    NM_WATCH_PID=""
    if [ ! -f "$_w_h" ]; then
        nmlog "⛔ $_w_label watcher NOT started: $_w_h is missing"
        return 1
    fi
    [ -x "$_w_h" ] || chmod 0755 "$_w_h" 2>/dev/null
    if [ ! -x "$_w_h" ]; then
        nmlog "⛔ $_w_label watcher NOT started: $_w_h is not executable and chmod failed"
        return 1
    fi
    inotifyd "$_w_h" "$_w_dir:$_w_mask" >/dev/null 2>&1 &
    NM_WATCH_PID=$!
    nmlog "$_w_label watcher started (pid $NM_WATCH_PID)"
    return 0
}

# The shared gate carries no uidwatch.sh test. The two handlers are independent --
# uidwatch.sh re-applies the hide list on package changes, checkwatch.sh exists only so the
# WebUI can run a check outside its own seccomp context -- and gating the whole block on
# uidwatch.sh meant a build shipping only checkwatch.sh silently started no watcher at all,
# past its own `[ -f ]` test. Each spawn tests for its own handler.
if [ -x "$BIN" ] && [ ! -e "$NMDIR/disabled" ] && [ "$_armed" = 1 ] \
   && command -v inotifyd >/dev/null 2>&1; then
    nm_watchers_stop
    _watchers=""
    if [ -f "$MODDIR/uidwatch.sh" ]; then
        nm_watch "$MODDIR/uidwatch.sh" /data/system wDMmynd "hide-list-package" \
            && _watchers="$_watchers $NM_WATCH_PID=hide-list-package"
        # Started regardless of the knob: uidwatch.sh drops .allowlist events while it is
        # off, so turning it on takes effect without a reboot.
        if [ -d /data/adb/ksu ]; then
            nm_watch "$MODDIR/uidwatch.sh" /data/adb/ksu wDMmynd "KernelSU-DenyList" \
                && _watchers="$_watchers $NM_WATCH_PID=KernelSU-DenyList"
        fi
        # HMA's folder ends in random letters. No folder, no HMA.
        for _hma in /data/misc/hide_my_applist*; do
            [ -d "$_hma" ] || continue
            nm_watch "$MODDIR/uidwatch.sh" "$_hma" wy "HMA-settings" \
                && _watchers="$_watchers $NM_WATCH_PID=HMA-settings"
        done
    fi
    # Lets the WebUI have a check run OUTSIDE its own context. Its exec inherits the
    # manager app's seccomp filter, which denies setgroups, so four device checks cannot
    # run there at all; this watcher is reparented to init and carries no filter. Its own
    # directory, not $NMDIR, so the Suite's own writes do not spawn a handler per event.
    if [ -f "$MODDIR/checkwatch.sh" ]; then
        mkdir -p "$NMDIR/request" 2>/dev/null
        chmod 700 "$NMDIR/request" 2>/dev/null
        # Also clears a request left behind by a watcher that could not exec its handler:
        # the handler is what deletes it, so a stale one sits there and, because `touch`
        # on an existing file raises only IN_ATTRIB, no later request matches the cn mask.
        rm -f "$NMDIR/request"/* 2>/dev/null
        rm -f "$NMDIR/.checkwatch.pid" 2>/dev/null
        if nm_watch "$MODDIR/checkwatch.sh" "$NMDIR/request" cn "check-on-request"; then
            echo "$NM_WATCH_PID" > "$NMDIR/.checkwatch.pid" 2>/dev/null
            _watchers="$_watchers $NM_WATCH_PID=check-on-request"
        fi
    fi

    # The fork always succeeds, so inotifyd failing to exec shows only as the child
    # already being gone. Swept here rather than at each spawn so the intervening work
    # gives a doomed exec time to land; still a race, so silence here is weaker evidence
    # than the -x test above, and a complaint is worth believing.
    _wpids=""
    for _w in $_watchers; do
        kill -0 "${_w%%=*}" 2>/dev/null \
            || nmlog "⛔ ${_w#*=} watcher died immediately after starting (pid ${_w%%=*})"
        _wpids="$_wpids ${_w%%=*}"
    done
    echo "$_bootid$_wpids" > "$NMDIR/.watchers" 2>/dev/null
    unset _w _watchers _wpids NM_WATCH_PID
fi

if [ ! -x "$BIN" ]; then
    nmlog "⛔ engine binary is missing or not executable ($BIN) - absorb, whiteouts, per-app hiding and the health canary were all skipped this boot"
fi

if [ -x "$BIN" ] && [ ! -e "$NMDIR/disabled" ]; then
    _try=0
    _arc=0
    while [ "$_try" -lt 6 ]; do
        nmto 60 "$BIN" check --write >/dev/null 2>&1
        _arc=$?
        [ "$_arc" -eq 124 ] && break
        _cons=$(_health_get consistency)
        if ! _health_fresh; then
            break
        fi
        case "$_cons" in
            # probe-unavailable is the one unchecked value a retry can clear: it means the
            # probe machinery itself did not answer, not that there was nothing to sample.
            # Treating it as settled is why every boot logged "settle tries=0".
            unchecked:probe-unavailable) ;;
            ok|ok:*|unchecked*|"") break ;;
        esac
        _try=$((_try + 1))
        [ "$_try" -lt 6 ] || break
        sleep 15
    done
    if _health_fresh; then
        _hv=$(_health_get verdict)
        nmlog "check verdict=${_hv:-unknown} consistency=${_cons:-unknown} (settle tries=$_try)"
    else
        nmlog "⚠ check wrote no health record this boot - health is unknown, not healthy"
    fi
    if [ "$_arc" -eq 0 ]; then
        # rc 0 covers a WARN and a run that was not fully measured, so quote the verdict.
        nmlog "check cached - ${_hv:-verdict unknown}"
    elif [ "$_arc" -eq 124 ]; then
        # By boot id, not file time: the clock can read 1970 this early.
        _arb=$(sed -n 's/.*"boot":"\([^"]*\)".*/\1/p' "$NMDIR/audit.json" 2>/dev/null)
        if [ -n "$_bootid" ] && [ "$_arb" = "$_bootid" ]; then
            nmlog "⚠ check timed out after 60s - the WebUI shows the one saved since this boot"
        else
            rm -f "$NMDIR/audit.json"
            nmlog "⚠ check timed out after 60s - dropped the stale cache; the WebUI will show no verdict"
        fi
    elif [ "$_arc" -eq 4 ]; then
        nmlog "⚠ check ran but could not save its report (is /data full?) - the WebUI shows the last saved one"
    elif [ -s "$NMDIR/audit.json" ]; then
        nmlog "check cached - one or more findings are open (see the Diagnostics card)"
    else
        rm -f "$NMDIR/audit.json"
        nmlog "⚠ check did not complete - the WebUI will show no cached verdict"
    fi
    unset _arc _arb
fi

nm_svc_card
: > "$NMDIR/.card.done" 2>/dev/null
exit 0
