#!/system/bin/sh

umask 077

NMDIR=/data/adb/nomount
BOOTLOG="$NMDIR/boot.log"
: "${NM_BOOT_ID:=/proc/sys/kernel/random/boot_id}"

# The boot log always; /dev/kmsg only if asked for.
#
# The kernel ring buffer is the one place the Suite was still writing its own
# name on every boot. The engine goes to some trouble to avoid that - a built-in
# engine is no discrete object at all, and the LKM unlinks itself from
# /proc/modules, /sys/module and /proc/kallsyms - and then this put
# "nomount: ..." into dmesg regardless, on both builds. dmesg_restrict keeps
# apps out, so it is a thin surface rather than an open one, but it is one, and
# $BOOTLOG already carries the same lines with timestamps and a tag.
#
# Opt back in with:  touch /data/adb/nomount/kmsg
nmlog() {
    if [ -e "$NMDIR/kmsg" ]; then
        echo "nomount: $*" > /dev/kmsg 2>/dev/null
    fi
    echo "$(date '+%Y-%m-%d %H:%M:%S') [${NMLOG_TAG:-nomount}] $*" >> "$BOOTLOG" 2>/dev/null
}

nmlog_absorb_notes() {
    printf '%s\n' "$1" | grep -i -e 'uninstalled module' -e 'released [0-9]* absorbed rule' -e 'absorbed row(s) whose' -e 'held [0-9]* absorbed rule' -e '^unused /' | while IFS= read -r _l; do
        [ -n "$_l" ] && nmlog "$_l"
    done
}

# Every caller reads 124 as "timed out". toybox says 124, but the busybox applet that
# ASH_STANDALONE finds first says 143 (the child's SIGTERM), so prefer toybox by path.
if [ -x /system/bin/timeout ]; then
    nmto() { /system/bin/timeout "$@"; }
elif command -v timeout >/dev/null 2>&1; then
    nmto() {
        timeout "$@"
        _nmto_r=$?
        [ "$_nmto_r" -eq 143 ] && return 124
        return "$_nmto_r"
    }
else
    nmto() {
        _nmto_s=$1
        shift
        "$@" &
        _nmto_p=$!
        _nmto_n=0
        while [ "$_nmto_n" -lt "$_nmto_s" ]; do
            kill -0 "$_nmto_p" 2>/dev/null || break
            sleep 1
            _nmto_n=$((_nmto_n + 1))
        done
        if kill -0 "$_nmto_p" 2>/dev/null; then
            kill -TERM "$_nmto_p" 2>/dev/null
            sleep 1
            kill -KILL "$_nmto_p" 2>/dev/null
            wait "$_nmto_p" 2>/dev/null
            return 124
        fi
        wait "$_nmto_p"
    }
fi

# The manager's module card. ksud keeps a per-boot override; APatch and Magisk read
# module.prop, and Magisk has no WebUI to point at.
nm_card() {
    # A ksud without `module config` (older KernelSU, some forks) falls back to module.prop,
    # once per script: retrying a call that cannot work on every card costs a spawn each.
    if [ "${_nm_card_prop:-}" != 1 ] && command -v ksud >/dev/null 2>&1; then
        nmto 10 env KSU_MODULE=meta-nomount ksud module config set --temp \
            override.description "$1" >/dev/null 2>&1 && return 0
        _nm_card_prop=1
    fi
    _cd=$1
    # Magisk: no WebUI, and service.sh links nomount onto PATH only for KernelSU and APatch.
    if [ -z "$APATCH" ] && ! command -v apd >/dev/null 2>&1 && ! command -v ksud >/dev/null 2>&1; then
        _cd=$(printf '%s' "$_cd" | sed "s|tap Reload in the WebUI|run ${BIN:-nomount} reload|; s|see the WebUI|tap the action button|; s|resume in the WebUI, or run nomount guard resume|tap the action button twice to resume|")
    fi
    _cp="$MODDIR/module.prop"
    [ -f "$_cp" ] || return 1
    [ "$(sed -n 's/^description=//p' "$_cp" | head -1)" = "$_cd" ] && return 0
    _cx=$(stat -c %C "$_cp" 2>/dev/null)
    case "$_cx" in u:*) ;; *) _cx="" ;; esac
    if NM_DESC="$_cd" awk '/^description=/ { print "description=" ENVIRON["NM_DESC"]; next } { print }' \
            "$_cp" > "$_cp.nm$$" 2>/dev/null \
        && chmod 0644 "$_cp.nm$$" && { [ -z "$_cx" ] || chcon "$_cx" "$_cp.nm$$"; } 2>/dev/null \
        && mv -f "$_cp.nm$$" "$_cp" 2>/dev/null; then
        return 0
    fi
    rm -f "$_cp.nm$$" 2>/dev/null
    return 1
}

# Whether this install carries engine modules: only a --lite build has no lkm/. The WebUI and nomount ask the same way.
nm_lkm_zip() { [ -d "$MODDIR/lkm" ]; }

nm_state_dir_repair() {
    find "$NMDIR" -maxdepth 1 -type f -exec chmod 0600 {} + 2>/dev/null
    find "$NMDIR" -maxdepth 1 -mindepth 1 -type d -exec chmod 0700 {} + 2>/dev/null
    chcon -R u:object_r:adb_data_file:s0 "$NMDIR" 2>/dev/null
    return 0
}

# How many rules a partial pass (exit 3) says it could not apply.
nm_fail_count() {
    printf '%s\n' "$1" | sed -n 's/^nomount: WARNING \([0-9]*\) rule.*/\1/p' | head -1
}

# The rules a pass named as failed (exit 3, a partial pass), each into boot.log.
nm_log_failures() {
    printf '%s\n' "$1" | grep -E '^nomount: (failed|rule refused for) ' | head -25 \
        | while IFS= read -r _l; do nmlog "  $_l"; done
}

_rl_summary() {
    _rls=$(printf '%s\n' "$1" | grep -m1 '^nomount reload:')
    [ -n "$_rls" ] || _rls=$(printf '%s\n' "$1" | tail -1)
    printf '%s' "$_rls"
    unset _rls
}

_has_entries() { [ -s "$1" ] && grep -qE '^[[:space:]]*[^[:space:]#]' "$1" 2>/dev/null; }

_follow_ksu() { grep -qiE '^[[:space:]]*follow_ksu_denylist[[:space:]]*=[[:space:]]*(1|true|yes|on)[[:space:]]*$' "$NMDIR/uidhide.conf" 2>/dev/null; }

nm_boot_log_rotate() {
    [ -e "$BOOTLOG" ] && [ ! -f "$BOOTLOG" ] && rm -rf "$BOOTLOG" 2>/dev/null
    # Only swap in a rotation that wrote something. On a full /data `tail` can
    # leave an empty file behind, and moving that over the log threw away the one
    # record that says why the previous boot went wrong - at exactly the moment
    # someone needs it. A short write still swaps; an empty one no longer does.
    if [ -s "$BOOTLOG" ]; then
        if tail -n 400 "$BOOTLOG" > "$BOOTLOG.tmp" 2>/dev/null && [ -s "$BOOTLOG.tmp" ]; then
            mv -f "$BOOTLOG.tmp" "$BOOTLOG" 2>/dev/null
        else
            rm -f "$BOOTLOG.tmp" 2>/dev/null
        fi
    fi
    touch "$BOOTLOG" 2>/dev/null || return 0
    chmod 0600 "$BOOTLOG" 2>/dev/null
    return 0
}

# The newest tombstone written since the first boot of this guard streak, which
# guard.since lists by name and mtime; an older one belongs to some other crash. Not by
# timestamp: early boot can run on a 1970 clock. Without the list, the newest at all.
NM_TOMBSTONES=${NM_TOMBSTONES:-/data/tombstones}
NM_MODULES=${NM_MODULES:-/data/adb/modules}

nm_incident_newest_tombstone() {
    _since="$NMDIR/guard.since"
    # shellcheck disable=SC2010  # `ls -t` is the point: we want the newest
    ls -t "$NM_TOMBSTONES"/tombstone_* 2>/dev/null | grep -v '\.pb$' | while read -r _f; do
        [ -f "$_since" ] && grep -qxF "$_f $(stat -c %Y "$_f" 2>/dev/null)" "$_since" && continue
        echo "$_f"
    done | head -1
    unset _since
}

nm_incident_tombstone() {
    _t=$(nm_incident_newest_tombstone)
    if [ -z "$_t" ]; then
        [ -f "$NMDIR/guard.since" ] && echo "tombstone=none since the first failed boot"
        return 0
    fi
    echo "tombstone=$_t"
    echo "  $(grep -m1 '>>> ' "$_t" 2>/dev/null)"
    echo "  $(grep -m1 'Abort message' "$_t" 2>/dev/null)"
    unset _t
    return 0
}

# Where this boot got to, for the next boot to read if this one never finishes. The first
# stage of a boot moves the last boot's record aside: the engine module loads before the
# guard counts the boot, and a panic there is exactly the stage worth keeping.
nm_stage() {
    _st_cur=$(cat "$NM_BOOT_ID" 2>/dev/null)
    _st_b=""
    [ -f "$NMDIR/stage" ] && read -r _st_b _st_s < "$NMDIR/stage"
    [ -n "$_st_b" ] && [ "$_st_b" != "$_st_cur" ] && mv -f "$NMDIR/stage" "$NMDIR/stage.prev" 2>/dev/null
    echo "$_st_cur $1" > "$NMDIR/stage" 2>/dev/null
    unset _st_cur _st_b _st_s
}

# The last stage of the boot before this one, whether or not this one wrote its own yet.
nm_stage_last() {
    _sl_boot=""; _sl_stage=""
    [ -f "$NMDIR/stage" ] && read -r _sl_boot _sl_stage < "$NMDIR/stage"
    if [ "$_sl_boot" = "$(cat "$NM_BOOT_ID" 2>/dev/null)" ]; then
        _sl_boot=""; _sl_stage=""
        [ -f "$NMDIR/stage.prev" ] && read -r _sl_boot _sl_stage < "$NMDIR/stage.prev"
    fi
}

# Called once per boot when the guard counts it: the previous boot's last stage and why
# the device restarted, capped at five lines, so a park shows a pattern rather than a count.
nm_stage_history() {
    nm_stage_last
    _sh_panic=no
    grep -qsE 'Kernel panic|Internal error|BUG:|watchdog' /sys/fs/pstore/console-ramoops* \
        /sys/fs/pstore/dmesg-ramoops* 2>/dev/null && _sh_panic=yes
    _sh_why=$(getprop ro.boot.bootreason 2>/dev/null)
    [ -n "$_sh_why" ] || cat "$NM_BOOT_ID" > "$NMDIR/.history_reason" 2>/dev/null
    {
        tail -n 4 "$NMDIR/guard.history" 2>/dev/null
        echo "boot $1: the boot before reached ${_sl_stage:-no recorded stage}; bootreason=${_sh_why:-?}; kernel panic in pstore: $_sh_panic"
    } > "$NMDIR/guard.history.nm$$" 2>/dev/null && mv -f "$NMDIR/guard.history.nm$$" "$NMDIR/guard.history"
    unset _sl_boot _sl_stage _sh_panic _sh_why
}

# The OP11 sets ro.boot.bootreason only after post-fs-data, so this boot's history line
# gets it once the boot completes.
nm_history_reason() {
    [ -f "$NMDIR/.history_reason" ] || return 0
    [ "$(cat "$NMDIR/.history_reason")" = "$(cat "$NM_BOOT_ID" 2>/dev/null)" ] || { rm -f "$NMDIR/.history_reason"; return 0; }
    _hr=$(getprop ro.boot.bootreason 2>/dev/null | tr -cd 'A-Za-z0-9,._:-')
    [ -n "$_hr" ] || _hr=$(getprop sys.boot.reason 2>/dev/null | tr -cd 'A-Za-z0-9,._:-')
    [ -n "$_hr" ] || { unset _hr; return 0; }
    rm -f "$NMDIR/.history_reason"
    awk -v r="$_hr" '{ l[NR] = $0 } END { if (NR) sub(/bootreason=\?;/, "bootreason=" r ";", l[NR]); for (i = 1; i <= NR; i++) print l[i] }' \
        "$NMDIR/guard.history" > "$NMDIR/guard.history.nm$$" 2>/dev/null && mv -f "$NMDIR/guard.history.nm$$" "$NMDIR/guard.history"
    unset _hr
}

# What a good boot ran on, one key=value per line. An empty value means "could not read".
nm_boot_snapshot() {
    echo "suite=$(sed -n 's/^version=//p' "$MODDIR/module.prop" 2>/dev/null | head -1)"
    echo "kernel=$(uname -r)"
    echo "fingerprint=$(getprop ro.build.fingerprint 2>/dev/null)"
    echo "art=$(sed -n '/moduleName="com.android.art"/{/isActive="true"/s/.*versionCode="\([0-9]*\)".*/\1/p}' /apex/apex-info-list.xml 2>/dev/null | head -1)"
    for _bs in "$NM_MODULES"/*/module.prop; do
        [ -f "$_bs" ] || continue
        _bd=${_bs%/module.prop}
        { [ -f "$_bd/disable" ] || [ -f "$_bd/remove" ]; } && continue
        echo "module.${_bd##*/}=$(sed -n 's/^versionCode=//p' "$_bs" | head -1)"
    done
    unset _bs _bd
}

# Only a boot that served counts as good: a parked one says nothing about the Suite.
nm_lastgood_write() {
    [ -e "$NMDIR/disabled" ] && return 0
    nm_boot_snapshot > "$NMDIR/lastgood.nm$$" 2>/dev/null && mv -f "$NMDIR/lastgood.nm$$" "$NMDIR/lastgood"
}

# The incident lines for a park: what changed since the last boot that finished, and the
# boot history. Unreadable values are not counted as changes.
nm_incident_since_good() {
    if [ -s "$NMDIR/lastgood" ]; then
        _sg=$(nm_boot_snapshot | awk -F= -v OFS== '
            NR == FNR { k = $1; sub(/^[^=]*=/, ""); old[k] = $0; next }
            { k = $1; sub(/^[^=]*=/, ""); seen[k] = 1
              if (!(k in old)) { out = out sep k " new"; sep = "; "; if (k !~ /^module\./) core = 1 }
              else if ($0 != "" && old[k] != "" && $0 != old[k]) { out = out sep k " " old[k] " -> " $0; sep = "; "; if (k == "suite" || k == "kernel") us = 1 } }
            END { for (k in old) if (!(k in seen) && k ~ /^module\./) { out = out sep k " gone"; sep = "; " }
                  if (out == "") print "none"
                  else print out (us ? "" : "; the Suite and kernel are unchanged, so probably not the Suite") }
        ' "$NMDIR/lastgood" -)
        echo "since_last_good=$_sg"
        unset _sg
    fi
    if [ -s "$NMDIR/guard.history" ]; then
        echo "previous_boots:"
        sed 's/^/  /' "$NMDIR/guard.history"
    fi
}

# A kernel panic or watchdog from the boot that died, if the kernel kept one in pstore.
nm_incident_pstore() {
    _pd=${NM_PSTORE:-/sys/fs/pstore}
    _ps=$(grep -hsE 'Kernel panic|Internal error|BUG:|watchdog|nomount' "$_pd"/console-ramoops* \
        "$_pd"/dmesg-ramoops* 2>/dev/null | head -n 20)
    # A backtrace line of ours. The log lines and module list name nomount on every boot.
    grep -qsE 'Kernel panic|Internal error|BUG:' "$_pd"/console-ramoops* "$_pd"/dmesg-ramoops* 2>/dev/null \
        && grep -qsE '(^|[^a-z0-9_])_*(nm|nomount)_[A-Za-z0-9_.$]*\+0x|\+0x.*\[nomount\]' \
            "$_pd"/console-ramoops* "$_pd"/dmesg-ramoops* 2>/dev/null \
        && echo "crash_in_nomount=yes"
    if [ -n "$_ps" ]; then
        echo "pstore:"
        printf '%s\n' "$_ps" | sed 's/^/  /'
    fi
    unset _ps _pd
}

# Keeps the last three records, so a recurring cause shows as a pattern.
nm_incident_rotate() {
    [ -s "$NMDIR/incident.log" ] || return 0
    mv -f "$NMDIR/incident.2" "$NMDIR/incident.3" 2>/dev/null
    mv -f "$NMDIR/incident.1" "$NMDIR/incident.2" 2>/dev/null
    mv -f "$NMDIR/incident.log" "$NMDIR/incident.1" 2>/dev/null
}

# Enabled modules that load code into apps or system_server.
nm_incident_zygisk() {
    for m in "$NM_MODULES"/*/; do
        [ -d "$m/zygisk" ] || continue
        { [ -f "$m/disable" ] || [ -f "$m/remove" ]; } && continue
        basename "$m"
    done | tr '\n' ' '
}

# The first frame of the crashing thread that runs code the Suite never puts there: dex
# loaded from memory (how Zygisk modules load Java), anything under /data/adb, or code no
# file backs at all (<unknown>, <anonymous:...>), which is where an injector's own code runs.
nm_crash_injected_frame() {
    awk '/^backtrace:/ { b = 1; next }
         b && /^[[:space:]]*$/ { exit }
         b && /\[anon:dalvik-DEX data\]|\/data\/adb\/|<unknown>|<anonymous:/ { sub(/^[[:space:]]+/, ""); print; exit }' "$1" 2>/dev/null
}

# Same question for a Java crash of system_server, which leaves no tombstone.
nm_crash_injected_java() {
    nmto 5 logcat -b crash -d 2>/dev/null \
        | awk '/FATAL EXCEPTION IN SYSTEM PROCESS/ { blk = "" } { blk = blk "\n" $0 } END { print blk }' \
        | grep -m1 -E 'LSPHooker|XposedBridge|de\.robv\.android\.xposed|EdHooker' \
        | sed 's/^.*AndroidRuntime: *//'
}

# $1 = 1 to also read this boot's crash buffer (a crash loop inside the boot that parks).
nm_incident_evidence() {
    nm_incident_tombstone
    _z=$(nm_incident_zygisk)
    echo "zygisk_modules=$_z"
    _f=""
    _t=$(nm_incident_newest_tombstone)
    [ -n "$_t" ] && _f=$(nm_crash_injected_frame "$_t")
    [ -z "$_f" ] && [ "${1:-0}" = 1 ] && _f=$(nm_crash_injected_java)
    if [ -n "$_f" ]; then
        _p=$([ -n "$_t" ] && sed -n 's/.*>>> \(.*\) <<<.*/\1/p' "$_t" 2>/dev/null | head -1)
        case "$_f" in
            *'<unknown>'*|*'<anonymous:'*)
                echo "hint=${_p:-system_server} crashed in code no file backs (code injected into it, or a corrupt stack), not in a file the Suite serves (the Suite loads no code)${_z:+. Likely cause, one of: $_z}" ;;
            *)
                echo "hint=${_p:-system_server} crashed in code another module loaded, not in a file the Suite serves (the Suite loads no code)${_z:+. Likely cause, one of: $_z}" ;;
        esac
        echo "  $_f"
    fi
    unset _z _f _t _p
}

nm_set_bin() {
    ABI=$(getprop ro.product.cpu.abi)
    [ -n "$ABI" ] || ABI=$(getprop ro.product.cpu.abilist 2>/dev/null | cut -d, -f1)
    [ -n "$ABI" ] || ABI=arm64-v8a
    # shellcheck disable=SC2034  # read by the sourcing script, which shellcheck
    BIN="$MODDIR/bin/$ABI/nomount"
    NM_BIN="$MODDIR/bin/$ABI/nm"
    export NM_BIN
}

# Load the engine module on a kernel that does not carry NoMount built in.
# This is called from post-fs-data.sh BEFORE the metamodule early-exit, because
# post-fs-data.sh runs for every enabled module while metamount.sh only runs if
# we own the metamodule slot - loading there would leave the engine down
# whenever something else owns it. Safe to call twice: it probes first.
# The boot id, then each guard line the kernel logged; `nomount check` reads it for this boot.
nm_lkm_save_guards() {
    { cat "$NM_BOOT_ID" 2>/dev/null; nm_lkm_guard_lines; } > "$NMDIR/lkm-guards" 2>/dev/null
    _lg=$(sed 1d "$NMDIR/lkm-guards" 2>/dev/null | grep -c .)
    if sed 1d "$NMDIR/lkm-guards" 2>/dev/null | grep -qE ' OFF \(|NO guard armed| guards armed| off: '; then
        nmlog "⚠ engine module loaded with a guard off: $(sed 1d "$NMDIR/lkm-guards" | grep -m 1 -E ' OFF \(|NO guard armed| guards armed| off: ')"
    elif [ "${_lg:-0}" -gt 0 ]; then
        nmlog "engine module: $_lg surface(s) out of the guards' reach on this kernel, first: $(sed -n 2p "$NMDIR/lkm-guards")"
    fi
    unset _lg
}

# FinaSU leaves the modules to a metamodule that has bin/nm, so the link is there only while
# our engine can run: without one, FinaSU's own NoMount has to be free to take over.
nm_fina_link() {
    if [ "$1" = on ]; then
        [ -x "$NM_BIN" ] && [ ! -e "$MODDIR/bin/nm" ] && ln -sf "${NM_BIN#"$MODDIR/bin/"}" "$MODDIR/bin/nm" 2>/dev/null
    elif [ -L "$MODDIR/bin/nm" ]; then
        rm -f "$MODDIR/bin/nm" && [ -f "$NM_FOLK/mount_mode" ] &&
            nmlog "the Suite has no engine for this kernel: FinaSU may serve the modules with its own"
    fi
    return 0
}

# Why no engine answers this boot, in .lkm.why as "<boot id> <word>": builtin (another NoMount
# in the kernel), pruned (reinstall the zip), generation (update the Suite), nomodule (the zip
# has none for this kernel) or refused (it has one and the kernel took none).
nm_engine_why() {
    _eb=""; _ew=""
    [ -f "$NMDIR/.lkm.why" ] && read -r _eb _ew < "$NMDIR/.lkm.why"
    [ -n "$_eb" ] && [ "$_eb" = "$(cat "$NM_BOOT_ID" 2>/dev/null)" ] && echo "$_ew"
    unset _eb _ew
}

nm_engine_fix() {
    case "$1" in
        builtin) echo "use a kernel without the other NoMount" ;;
        pruned) echo "reinstall the Suite zip, then reboot" ;;
        generation) echo "update the Suite" ;;
        nomodule) echo "use a kernel with NoMount built in" ;;
    esac
}

nm_engine_card() {
    _ec=$(nm_engine_why)
    case "$_ec" in
        builtin) echo "⛔ another NoMount is built into this kernel - $(nm_engine_fix "$_ec")" ;;
        pruned|generation|nomodule) echo "⛔ no engine module for this kernel - $(nm_engine_fix "$_ec")" ;;
        *) echo "⛔ engine module did not load on this kernel - see the WebUI" ;;
    esac
    unset _ec
}

nm_lkm_boot_load() {
    [ -f "$MODDIR/lkm-load.sh" ] || return 0
    nm_stage lkm-load
    # customize.sh writes this before its live insmod and removes it after. Still here means
    # the kernel went down loading the module: park now, rather than crash two more boots
    # before the counter trips with a reason that says nothing about the installer.
    if [ -f "$NMDIR/.install-insmod" ]; then
        _ii=$(cat "$NMDIR/.install-insmod" 2>/dev/null)
        [ -e "$NMDIR/disabled" ] && rm -f "$NMDIR/.install-insmod"
        if [ ! -e "$NMDIR/disabled" ]; then
            touch "$NMDIR/disabled" 2>/dev/null && rm -f "$NMDIR/.install-insmod"
            {
                echo "when=$(date '+%Y-%m-%d %H:%M:%S') epoch=$(date +%s)"
                echo "reason=the installer's live load of the engine module never finished ($_ii) - the kernel most likely crashed loading it"
                echo "hint=Re-arm to try it once more at boot (echo 0 > /data/adb/nomount/lkm-bl first to load it with kprobes only, no patched call sites), or use a kernel with NoMount built in"
                echo "kernel=$(uname -r)"
                echo "suite=$(sed -n 's/^version=//p' "$MODDIR/module.prop" 2>/dev/null | head -1)"
                nm_incident_pstore
            } > "$NMDIR/incident.nm$$" 2>/dev/null
            nm_incident_rotate
            mv -f "$NMDIR/incident.nm$$" "$NMDIR/incident.log" 2>/dev/null
            nmlog "⛔ the installer's live load of the engine module never finished ($_ii) - parked instead of loading it again"
        fi
        unset _ii
        return 0
    fi
    # The guard's own self-disable has to stop the insmod too: this ran four calls before
    # the first `disabled` test, so a parked Suite still inserted the engine module.
    [ -e "$NMDIR/disabled" ] && return 0
    nm_set_bin
    # Count and trip before inserting kernel code: an insmod that panics never reaches a later bump.
    nm_guard_bump "engine module load" || return 0
    # Every candidate tried and the loader's own answer. With nothing logged here a module that
    # would not load left one line, and the reason lived only in dmesg.
    NM_LKM_SAY=nmlog
    NM_LKM_NM="$NM_BIN"
    NM_LKM_LOADER="$MODDIR/loader"
    export NM_LKM_SAY NM_LKM_NM NM_LKM_LOADER
    chmod 0755 "$NM_LKM_NM" "$NM_LKM_LOADER" 2>/dev/null
    # shellcheck source=module/lkm-load.sh
    . "$MODDIR/lkm-load.sh" 2>/dev/null || return 0

    if nm_lkm_probe; then
        nm_fina_link on
        rm -f "$NMDIR/.lkm.why"
        # One caller of a boot says it, and not over a module metamount.sh loaded first.
        [ "${NMLOG_TAG:-}" = post-fs-data ] &&
            [ "$(cat "$NMDIR/.lkm.boot" 2>/dev/null)" != "$(cat "$NM_BOOT_ID" 2>/dev/null)" ] &&
            nmlog "engine: built into this kernel ($("$NM_BIN" v 2>/dev/null | head -n 1)), this zip's engine modules stay unused, no reinstall needed"
        return 0
    fi
    # metamount.sh calls this again after post-fs-data.sh. When the module went in but nm
    # cannot answer (rc 2) the probe fails there too, and every loader would run a second init.
    _lgid=$(cat "$NM_BOOT_ID" 2>/dev/null)
    if [ -n "$_lgid" ] && [ "$(cat "$NMDIR/.lkm.boot" 2>/dev/null)" = "$_lgid" ]; then
        unset _lgid
        return 0
    fi
    nm_lkm_load_best "$MODDIR/lkm"
    _lrc=$?
    case "$_lrc" in
        0|2)
            if [ -n "$_lgid" ]; then
                echo "$_lgid" > "$NMDIR/.lkm.boot" 2>/dev/null
                echo "$_lgid $(sed -n 's/^engineBuild=//p' "$MODDIR/module.prop" 2>/dev/null)" > "$NMDIR/.lkm.build" 2>/dev/null
            fi
            nm_lkm_save_guards
            nm_fina_link on
            rm -f "$NMDIR/.lkm.why" ;;
        *)
            # A refused socket is not a missing engine, and one may be live behind it.
            case "$("$NM_BIN" v 2>&1)" in
                *"socket was denied"*) ;;
                *)
                    _lwhy=${NM_LKM_NOMATCH:-refused}
                    [ "$_lwhy" = 1 ] && _lwhy=nomodule
                    echo "$_lgid $_lwhy" > "$NMDIR/.lkm.why" 2>/dev/null
                    [ "$_lwhy" = refused ] || nm_fina_link off
                    unset _lwhy ;;
            esac ;;
    esac
    if [ "$_lrc" = 0 ] && [ "${NM_LKM_SOURCE:-}" = previous ]; then
        # The copy kept from before this update is another engine build than this zip's.
        for _zk in "$MODDIR"/lkm/nomount-*.ko; do break; done
        nmlog "⚠ engine module loaded from the copy kept before this update (engine $("$NM_BIN" v 2>/dev/null | head -n 1)), not this zip's ($(nm_lkm_build_of "$_zk")): none of its modules loads on $(uname -r)"
        unset _zk
        nm_lkm_prune "$MODDIR/lkm"
    elif [ "$_lrc" = 0 ]; then
        nmlog "engine module loaded from ${NM_LKM_SOURCE:-?} ($(uname -r))"
        nm_lkm_prune "$MODDIR/lkm"
    elif [ "$_lrc" = 2 ]; then
        nmlog "⚠ engine module loaded from ${NM_LKM_SOURCE:-?} but $NM_BIN did not answer - the ENGINE IS UP; the probe binary is missing, built for another ABI, or not executable. Do not reflash the kernel."
        nm_lkm_prune "$MODDIR/lkm"
    elif [ "${NM_LKM_NOMATCH:-}" = builtin ]; then
        nmlog "⛔ another NoMount engine is built into this kernel, the Suite's engine can't load beside it - nothing will be injected this boot. Use a kernel built without it."
    elif [ "${NM_LKM_NOMATCH:-}" = generation ]; then
        nmlog "⛔ this zip has no engine module for this kernel's KMI generation ($(uname -r)) - nothing will be injected this boot. Update the Suite, or use a kernel with NoMount built in."
    elif [ "${NM_LKM_NOMATCH:-}" = pruned ]; then
        nmlog "⛔ no engine module for $(uname -r) - nothing will be injected this boot. This zip shipped one, but kept only the module that loaded on an earlier kernel: reinstall the Suite zip, then reboot."
    elif [ "${NM_LKM_NOMATCH:-}" = 1 ] && [ ! -f "${NM_LKM_DEVICE_KO:-/data/adb/nomount/nomount.ko}" ]; then
        nmlog "⛔ this zip has no engine module for $(uname -r) - nothing will be injected this boot. Use a kernel with NoMount built in."
    elif [ -d "$MODDIR/lkm" ] || [ -f "${NM_LKM_DEVICE_KO:-/data/adb/nomount/nomount.ko}" ]; then
        nmlog "⛔ no engine module loads on $(uname -r) - nothing will be injected this boot"
        nm_lkm_kernel_reason | while IFS= read -r _l; do nmlog "  kernel: $_l"; done
    fi
    unset _lrc _lgid
}

nm_fix_shell_tmp() {
    _fst=$(grep "^[ 	]*fix_shell_tmp[ 	]*=" "$NMDIR/spoof.conf" 2>/dev/null \
           | tail -n 1 | tr -d '\r' | sed "s/^[^=]*=//; s/[ 	]#.*//; s/[\"' 	]//g")
    [ "${_fst:-1}" = "1" ] || return 0
    [ -d /data/local/tmp ] || mkdir -p /data/local/tmp 2>/dev/null
    if [ ! -d /data/local/tmp ]; then
        nmlog "shell-tmp: /data/local/tmp absent and not creatable"
        return 0
    fi
    _stm=$(stat -c %a /data/local/tmp 2>/dev/null)
    _sto=$(stat -c %u:%g /data/local/tmp 2>/dev/null)
    _stc=$(stat -c %C /data/local/tmp 2>/dev/null)
    # shellcheck disable=SC2012  # `ls -Zd` on one known directory: there is no
    case "$_stc" in *:*:*) ;; *) _stc=$(ls -Zd /data/local/tmp 2>/dev/null | awk '{print $1}') ;; esac
    case "$_stc" in *:*:*) ;; *) _stc="" ;; esac
    _stw=""
    [ "$_stm" = "771" ] || { chmod 0771 /data/local/tmp 2>/dev/null && _stw="$_stw mode:${_stm:-?}->771"; }
    [ "$_sto" = "2000:2000" ] || { chown 2000:2000 /data/local/tmp 2>/dev/null && _stw="$_stw owner:${_sto:-?}->2000:2000"; }
    if [ -n "$_stc" ] && [ "$_stc" != "u:object_r:shell_data_file:s0" ]; then
        chcon u:object_r:shell_data_file:s0 /data/local/tmp 2>/dev/null \
            && _stw="$_stw ctx:$_stc->shell_data_file"
    fi
    [ -n "$_stw" ] && nmlog "shell-tmp:$_stw"
    return 0
}

nm_delink_ksud() {
    [ -e "$NMDIR/disabled" ] && return 0
    _kd=/data/adb/ksud
    _ks=/data/adb/ksu/bin/ksu_susfs
    [ -f "$_kd" ] && [ -f "$_ks" ] || return 0
    [ "$(stat -c %s "$_kd" 2>/dev/null)" -gt 1000000 ] 2>/dev/null || return 0
    [ "$(stat -c %i "$_kd" 2>/dev/null)" = "$(stat -c %i "$_ks" 2>/dev/null)" ] || return 0
    _kimm=0
    lsattr -d "$_kd" 2>/dev/null | cut -d' ' -f1 | grep -q 'i' && _kimm=1
    chattr -i "$_kd" 2>/dev/null
    if cp "$_kd" "$_ks.nm_new" 2>/dev/null; then
        chmod 0755 "$_ks.nm_new" 2>/dev/null
        chcon u:object_r:adb_data_file:s0 "$_ks.nm_new" 2>/dev/null
        mv -f "$_ks.nm_new" "$_ks" 2>/dev/null \
            && nmlog "de-linked ksu_susfs from ksud multicall (${1:-susfs-action guard})"
    else
        rm -f "$_ks.nm_new" 2>/dev/null
    fi
    [ "$_kimm" = 1 ] && chattr +i "$_kd" 2>/dev/null
    return 0
}

nm_mount_pass() {
    nm_stage mount-pass
    _mout="$(nmto 60 "$BIN" mount 2>&1)"
    _mrc=$?
    _pass_ran=1
    [ -n "$_mout" ] && printf '%s\n' "$_mout"
    _mfail=$(nm_fail_count "$_mout")
    if [ "$_mrc" -eq 3 ]; then
        _msum=$(printf '%s\n' "$_mout" | grep -m1 '^nomount(suite):')
        nmlog "⚠ mount pass finished with ${_mfail:-some} rule(s) unserved: $_msum"
        nm_log_failures "$_mout"
        unset _msum
    elif [ "$_mrc" -ne 0 ]; then
        nmlog "⚠ mount pass exited $_mrc ($([ "$_mrc" -eq 124 ] && echo "TIMED OUT after 60s" || echo "failed")) - the injection set may be incomplete"
        _mwhy=$(printf '%s\n' "$_mout" | grep -m1 -iE 'not responding|Caused by|^Error')
        [ -n "$_mwhy" ] && nmlog "  reason: $_mwhy"
        unset _mwhy
    else
        _msum=$(printf '%s\n' "$_mout" | grep -m1 '^nomount(suite):')
        [ -n "$_msum" ] && nmlog "$_msum"
        unset _msum
    fi
    case "$_mrc:$_mout" in
        3:*) ;;
        *"nomount: WARNING"*)
            nmlog "$(printf '%s\n' "$_mout" | grep "nomount: WARNING" | head -1)"
            ;;
    esac
    case "$_mout" in *"engine not responding"*) _driver_ok=0 ;; esac
    unset _mout
    if _has_entries "$NMDIR/whiteouts.txt"; then
        _wout=$(nmto 30 "$BIN" whiteout apply --early 2>&1)
        _wrc=$?
        [ "$_wrc" -ne 0 ] && nmlog "⚠ whiteout apply exited $_wrc - hidden paths are still visible this boot: $(printf '%s\n' "$_wout" | tail -1)"
        printf '%s\n' "$_wout" | grep '^nomount: not hiding ' | while IFS= read -r _l; do nmlog "⚠ $_l"; done
        unset _wout _wrc
    fi
    # The maps cloak, armed before zygote so no app starts with an unfiltered map.
    [ -e "$NMDIR/disabled" ] || nm_pathhide_sync 15
    return "$_mrc"
}

# $1 = timeout in seconds, $2 = quiet to log only a failure.
nm_pathhide_sync() {
    _ph=$(nmto "$1" "$BIN" pathhide sync 2>&1)
    _ph_rc=$?
    if [ "$_ph_rc" -eq 124 ]; then
        nmlog "⚠ pathhide sync timed out after $1s - the root stack stays visible in app mapping lists until it runs again"
    elif [ "$_ph_rc" -ne 0 ]; then
        nmlog "⚠ pathhide sync FAILED (rc=$_ph_rc): $(printf '%s\n' "$_ph" | tail -1)"
    elif [ -n "$_ph" ] && [ "${2:-}" != quiet ]; then
        nmlog "$(printf '%s\n' "$_ph" | tail -1)"
    fi
    unset _ph _ph_rc
    return 0
}

nm_rule_counts() {
    _NMLIST=$(nmto 15 "$NM_BIN" list 2>/dev/null)
    _nmlrc=$?
    _nmcount() { [ -z "$_NMLIST" ] && { echo 0; return; }; printf '%s\n' "$_NMLIST" | grep -c "$@"; }
    _rules=$(_nmcount -v -c -E '\(virtual dir\)|\(whiteout\)')
    _wo=$(_nmcount -c '(whiteout)')
    _rro=$(printf '%s\n' "$_NMLIST" | awk '
        /\(whiteout\)|\(virtual dir\)/ { next }
        {
            t = $0
            sub(/ -> .*$/, "", t)
            if (t ~ /\/overlay\/[^ ]*\.apk$/) n++
        }
        END { print n+0 }')
    return 0
}

# This boot's mount pass ran: metamount.sh, or post-fs-data.sh on Magisk, stamped
# mountpass.ts. Absorb serves and unmounts too, and on a boot whose pass never ran (another
# metamodule holds the slot) that is serving after zygote with nothing else served. An
# unreadable boot id counts as ran, as service.sh reads it.
nm_pass_ran() {
    _pr=$(cat "$NM_BOOT_ID" 2>/dev/null)
    if [ -n "$_pr" ] && [ "$(cat "$NMDIR/mountpass.ts" 2>/dev/null)" != "$_pr" ]; then
        unset _pr
        return 1
    fi
    unset _pr
    return 0
}

nm_early_absorb() {
    [ -e "$NMDIR/disabled" ] && return 0
    nm_guard_armed || return 0
    nm_pass_ran || return 0
    [ -x "$BIN" ] || return 0
    [ -f "$NMDIR/my_hookless" ] || return 0
    _ea=$(nmto 60 "$BIN" absorb --early --auto 2>&1)
    _ea_rc=$?
    nmlog_absorb_notes "$_ea"
    if [ "$_ea_rc" -eq 124 ]; then
        nmlog "⚠ early absorb timed out after 60s - continuing boot"
    elif [ "$_ea_rc" -ne 0 ]; then
        nmlog "⚠ early absorb FAILED (rc=$_ea_rc): $(printf '%s\n' "$_ea" | tail -1)"
    else
        nmlog "early absorb: $(printf '%s\n' "$_ea" | tail -1)"
    fi
}

# post-fs-data.sh and metamount.sh can arm at the same moment once ksud's post-fs-data
# deadline has passed, and two read-modify-writes of bootcount counted one boot twice. The
# lock makes the guard.ts test below see the other caller's stamp. Held past ~10 s, it is
# ignored rather than waited on: metamount.sh runs with no timeout of its own.
nm_guard_arm() {
    if command -v flock >/dev/null 2>&1 && ( : >> "$NMDIR/.arm.lock" ) 2>/dev/null; then
        (
            _gw=0
            while ! flock -n 7 2>/dev/null; do
                [ "$_gw" -ge 50 ] && break
                sleep 0.2
                _gw=$((_gw + 1))
            done
            nm_guard_arm_now
        ) 7>>"$NMDIR/.arm.lock"
        return $?
    fi
    nm_guard_arm_now
}

# A boot that ran without us (the manager's safe mode, or NoMount turned off) and finished ends
# the streak: Android stamps the end of every boot, and the last boot we counted never got
# there. Once per streak, or a phone that dies right at boot_completed would never park.
nm_guard_other_boot() {
    _gd=$(stat -c %Y "${NM_BOOTSTAT:-/data/misc/bootstat/last_boot_time_utc}" 2>/dev/null)
    _go=$(cat "$NMDIR/guard.done" 2>/dev/null)
    if [ "$COUNT" -gt 0 ] && [ "$_go" = used ]; then
        _gd=used
    elif [ "$COUNT" -gt 0 ] && [ -n "$_gd" ] && [ -n "$_go" ] && [ "$_gd" != "$_go" ]; then
        nm_stage_last
        case "$_sl_stage" in
            lkm-load|mount-pass|early-absorb|waiting-for-boot-completed)
                nmlog "a boot without NoMount finished since the last failed one: the guard counts again from the start"
                COUNT=0; [ -e "$NMDIR/probation" ] && COUNT=1
                _gd=used ;;
        esac
    fi
    echo "$_gd" > "$NMDIR/guard.done" 2>/dev/null
    unset _gd _go _sl_boot _sl_stage
}

# The counter half of the guard. Idempotent for the boot: guard.ts holds this boot's
# boot_id once armed, so a second nm_guard_bump in the same boot does not count twice.
# If boot_id cannot be read every call counts, so one boot reaches GUARD_MAX and trips it.
nm_guard_arm_now() {
    for _f in bootcount disabled; do
        if [ -e "$NMDIR/$_f" ] && [ ! -f "$NMDIR/$_f" ]; then
            rm -rf "${NMDIR:?}/$_f" 2>/dev/null
            nmlog "⚠ $NMDIR/$_f was not a regular file (the guard cannot use it) - removed"
        fi
    done
    unset _f
    _gid=$(cat "$NM_BOOT_ID" 2>/dev/null)
    if [ -n "$_gid" ] && [ "$(cat "$NMDIR/guard.ts" 2>/dev/null)" = "$_gid" ]; then
        unset _gid
        return 0
    fi
    # A paused boot serves nothing, so it says nothing about the Suite.
    if nm_paused; then
        cat "$NM_BOOT_ID" > "$NMDIR/guard.ts" 2>/dev/null
        unset _gid
        return 0
    fi
    COUNT=$(cat "$NMDIR/bootcount" 2>/dev/null || echo 0)
    case "$COUNT" in ''|*[!0-9]*) COUNT=0 ;; esac
    nm_guard_other_boot
    COUNT=$((COUNT + 1))
    nm_stage_history "$COUNT"
    echo "$COUNT" > "$NMDIR/bootcount"
    # A probation boot starts at 2 but is the first of its streak too.
    if [ "$COUNT" = 1 ] || { [ "$COUNT" = 2 ] && [ -e "$NMDIR/probation" ]; }; then
        stat -c '%n %Y' "$NM_TOMBSTONES"/tombstone_* > "$NMDIR/guard.since" 2>/dev/null
    fi
    if [ "$(cat "$NMDIR/bootcount" 2>/dev/null)" != "$COUNT" ]; then
        nmlog "⛔ cannot write $NMDIR/bootcount - the bootloop guard cannot arm, so nothing is being injected this boot. /data being full is the usual cause; free space and reboot."
        unset _gid
        return 3
    fi
    if [ -n "$_gid" ]; then
        echo "$_gid" > "$NMDIR/guard.ts" 2>/dev/null
    else
        cat "$NM_BOOT_ID" > "$NMDIR/guard.ts" 2>/dev/null
    fi
    unset _gid
    sync 2>/dev/null
    return 0
}

nm_guard_bump() {
    nm_guard_arm || return $?
    GUARD_MAX=3
    COUNT=$(cat "$NMDIR/bootcount" 2>/dev/null || echo 0)
    case "$COUNT" in ''|*[!0-9]*) COUNT=0 ;; esac

    if [ -e "$NMDIR/disabled" ]; then
        nmlog "disabled, skipping the mount pass"
        return 1
    fi
    [ "$COUNT" -lt "$GUARD_MAX" ] && return 0

    _gprob=0
    [ -e "$NMDIR/probation" ] && _gprob=1
    rm -f "$NMDIR/probation"
    nmlog "bootloop guard tripped (count=$COUNT, seen at $1) -> self-disabling"
    touch "$NMDIR/disabled" 2>/dev/null \
        || nmlog "⚠ could not create $NMDIR/disabled - the guard tripped but cannot self-disable"
    sync 2>/dev/null
    # The first bump of a boot trips, before any rule exists, so neither the stage nor a rule
    # count says anything about the boots that failed.
    {
        echo "when=$(date '+%Y-%m-%d %H:%M:%S') epoch=$(date +%s)"
        if [ "$_gprob" = 1 ]; then
            echo "reason=the boot after a re-arm or an install did not finish (on probation, one failed boot parks it)"
            echo "probation=1"
        else
            echo "reason=the last $((COUNT - 1)) boots did not finish (boot counter $COUNT, parks at $GUARD_MAX)"
        fi
        echo "bootcount=$COUNT guard_max=$GUARD_MAX"
        echo "kernel=$(uname -r)"
        echo "suite=$(sed -n 's/^version=//p' "$MODDIR/module.prop" 2>/dev/null | head -1)"
        echo "modules_enabled=$(nm_incident_modules)"
        nm_incident_since_good
        nm_incident_pstore
        nm_incident_evidence 0
    } > "$NMDIR/incident.nm$$" 2>/dev/null
    nm_incident_rotate
    mv -f "$NMDIR/incident.nm$$" "$NMDIR/incident.log" 2>/dev/null
    unset _gprob
    return 2
}

nm_incident_modules() {
    for m in "$NM_MODULES"/*/; do
        [ -f "$m/disable" ] || [ -f "$m/remove" ] || [ -f "$m/skip_mount" ] && continue
        basename "$m"
    done | tr '\n' ' '
}

# A system_server crash loop restarts zygote and system_server inside one kernel boot, so
# post-fs-data never runs again and the boot count above stays at 1 while Android's own
# rescue escalates towards a factory-reset prompt. $1 = sys.system_server.start_count, 1 on
# the first start; NM_SOFT_LOOP_MAX starts before boot_completed park the Suite, fewer never
# do. Parking here also clears the rule table, so the next start reads stock files.
nm_guard_soft_loop() {
    case "$1" in ''|*[!0-9]*) return 1 ;; esac
    [ "$1" -ge "${NM_SOFT_LOOP_MAX:-4}" ] || return 1
    [ -e "$NMDIR/disabled" ] && return 1
    nm_guard_armed || return 1
    nmlog "⛔ system_server started $1 times before boot completed - parking the Suite and clearing its rules so the next start reads stock files"
    touch "$NMDIR/disabled" 2>/dev/null \
        || nmlog "⚠ could not create $NMDIR/disabled - the crash loop was seen but the Suite cannot park itself"
    sync 2>/dev/null
    {
        echo "when=$(date '+%Y-%m-%d %H:%M:%S') epoch=$(date +%s)"
        echo "reason=system_server restarted $(($1 - 1)) times before boot completed (start_count=$1, parks at ${NM_SOFT_LOOP_MAX:-4})"
        echo "kernel=$(uname -r)"
        echo "suite=$(sed -n 's/^version=//p' "$MODDIR/module.prop" 2>/dev/null | head -1)"
        echo "rules_at_trip=$(nmto 15 "$NM_BIN" list 2>/dev/null | wc -l)"
        echo "modules_enabled=$(nm_incident_modules)"
        nm_incident_since_good
        nm_incident_evidence 1
    } > "$NMDIR/incident.nm$$" 2>/dev/null
    nm_incident_rotate
    mv -f "$NMDIR/incident.nm$$" "$NMDIR/incident.log" 2>/dev/null
    nmto 15 "$NM_BIN" clear >/dev/null 2>&1 \
        || nmlog "⚠ could not clear the engine's rules - they stay served until the next boot, which comes up parked"
    # clear drops the rules and hidden uids only. The ghost tables and the maps cloak are
    # separate, and left alone they keep acting on every restart for the rest of the boot,
    # so a loop that continues after the park cannot be told apart from one we caused.
    for _gk in p u c; do
        nmto 5 "$NM_BIN" k g "${_gk}-" >/dev/null 2>&1
    done
    nmto 5 "$NM_BIN" k p - >/dev/null 2>&1
    unset _gk
    # A bind-served file is a real mount, not a rule, so clear leaves it in place.
    if [ -x "${BIN:-}" ]; then
        nmto 30 "$BIN" unbind >/dev/null 2>&1 \
            || nmlog "⚠ could not umount every recorded bind - they stay until the next boot, which comes up parked"
    fi
    return 0
}

# The foreground passes returned: this boot stops counting. The late reload/absorb at +45 s
# installs rules too, so it holds the count again while it runs, and only after this
# marker - a slow foreground would otherwise clear the hold it had just taken.
# Probation ends here too; the marker says so, for the late hold.
nm_guard_fg_done() {
    nm_stage foreground-done
    _gfp=""
    [ -e "$NMDIR/probation" ] && _gfp=probation
    nm_guard_count_clear
    echo "$_gfp" > "$NMDIR/.guard_fg.nm$$" && mv -f "$NMDIR/.guard_fg.nm$$" "$NMDIR/.guard_fg" &&
        nm_probation_end
    unset _gfp
}

# $1 = this boot's count, read before the late pass was forked; $2 = the foreground's pid,
# waited on rather than a fixed time so a slow foreground's fg_done cannot delete the hold.
nm_guard_late_hold() {
    _gw=0
    while [ ! -e "$NMDIR/.guard_fg" ]; do
        if [ -n "${2:-}" ]; then
            kill -0 "$2" 2>/dev/null || break
            [ "$_gw" -lt 300 ] || break
        elif [ "$_gw" -ge "${NM_GUARD_FG_WAIT:-60}" ]; then
            break
        fi
        sleep 2
        _gw=$((_gw + 1))
    done
    unset _gw
    case "$1" in ''|*[!0-9]*|0) return 0 ;; esac
    _gc=$1
    # A probation boot whose foreground returned counts as an ordinary one. Without that
    # signal (boot never completed) it keeps the probation count.
    [ "$(cat "$NMDIR/.guard_fg" 2>/dev/null)" = probation ] && [ "$_gc" -gt 1 ] && _gc=$((_gc - 1))
    echo "$_gc" > "$NMDIR/bootcount"
    unset _gc
    sync 2>/dev/null
}

nm_guard_late_release() {
    nm_guard_count_clear
    rm -f "$NMDIR/.guard_fg"
    nm_probation_end
    nm_stage finished
    nm_lastgood_write
}

# A pass after the unlock comes after the release: it counts the boot again while it runs.
# $1 = this boot's count, empty to leave the count alone; the rest is the pass.
nm_guard_pass() {
    _gpc=$1; shift
    case "$_gpc" in
        ''|*[!0-9]*|0) unset _gpc; "$@"; return ;;
    esac
    echo "$_gpc" > "$NMDIR/bootcount"; nm_stage after-unlock; sync 2>/dev/null
    "$@"
    nm_guard_count_clear
    nm_stage finished
    unset _gpc
}

# sys.system_server.start_count counts every start since the KERNEL booted, and a manager
# "soft reboot" (ksud soft-reboot: stop, the boot scripts, start) keeps it, so three of them
# read as a crash loop. Recorded before zygote; $1 = the start count read then.
nm_ssc_base_record() {
    _sb=$1
    case "$_sb" in ''|*[!0-9]*) _sb=0 ;; esac
    # A late-loaded root mounts after Android is up, so its first pass of a kernel boot finds
    # starts too. That one loaded the engine module itself: it is marked, and counts as cold.
    _sf=""
    if [ -n "${KSU_LATE_LOAD:-}${APATCH_LATE_LOAD:-}" ]; then
        _sp=""
        [ -f "$NMDIR/.ssc_base" ] && read -r _sp _ < "$NMDIR/.ssc_base"
        [ "$_sp" = "$(cat "$NM_BOOT_ID" 2>/dev/null)" ] || _sf=" first"
    fi
    echo "$(cat "$NM_BOOT_ID" 2>/dev/null) $_sb$_sf" > "$NMDIR/.ssc_base.nm$$" 2>/dev/null &&
        mv -f "$NMDIR/.ssc_base.nm$$" "$NMDIR/.ssc_base" 2>/dev/null
    unset _sb _sf _sp
}

# APatch starts the metamodule's service.sh twice per session. mkdir picks one; the boot
# scripts that run before either clear it for the next session. No boot id, no guard.
nm_service_claim() {
    [ "${APATCH:-}" = true ] || return 0
    _sc=$(cat "$NM_BOOT_ID" 2>/dev/null)
    [ -n "$_sc" ] || return 0
    mkdir "$NMDIR/.service.$_sc" 2>/dev/null || [ ! -d "$NMDIR/.service.$_sc" ]
}

# Starts before this session, as recorded in this kernel boot; 0 on a cold boot.
nm_ssc_base() {
    _sbb=""; _sbn=0
    [ -f "$NMDIR/.ssc_base" ] && read -r _sbb _sbn _ < "$NMDIR/.ssc_base"
    case "$_sbn" in ''|*[!0-9]*) _sbn=0 ;; esac
    { [ -n "$_sbb" ] && [ "$_sbb" = "$(cat "$NM_BOOT_ID" 2>/dev/null)" ]; } || _sbn=0
    echo "$_sbn"
    unset _sbb _sbn
}

# A start count as this session's starts; anything unreadable passes through unchanged.
nm_ssc_since() {
    case "$1" in ''|*[!0-9]*) echo "$1"; return 0 ;; esac
    echo $(($1 - ${2:-0}))
}

nm_soft_session() {
    case "$(cat "$NMDIR/.ssc_base" 2>/dev/null)" in *" first") return 1 ;; esac
    [ "$(nm_ssc_base)" -gt 0 ]
}

# A resume, re-arm or install in this very boot: the probation is for the next one.
nm_probation_waits() {
    [ -e "$NMDIR/probation" ] && [ -d "${NM_MODULES}_update/meta-nomount" ] && return 0
    [ -s "$NMDIR/probation" ] && [ "$(cat "$NMDIR/probation")" = "$(cat "$NM_BOOT_ID" 2>/dev/null)" ]
}

# A soft-reboot session runs the new scripts over the LKM the cold boot loaded, so it proves
# nothing about new engine code: the install or re-arm probation waits for a cold boot.
nm_probation_end() {
    nm_soft_session && return 0
    nm_probation_waits && return 0
    rm -f "$NMDIR/probation"
}

# Probation parks on one failed boot because its counter starts at 1, so a soft session that
# keeps the probation keeps that 1 too.
nm_guard_count_clear() {
    if [ -e "$NMDIR/probation" ] && { nm_soft_session || nm_probation_waits; }; then
        echo 1 > "$NMDIR/bootcount"
    else
        rm -f "$NMDIR/bootcount"
    fi
}

# Watcher state from this kernel boot may belong to watchers still running, since a soft
# reboot re-runs the boot scripts without a new kernel boot. Only an earlier boot's is stale.
nm_watch_state_reset() {
    rm -rf "$NMDIR"/.service.* 2>/dev/null
    _wb=""
    [ -f "$NMDIR/.watchers" ] && read -r _wb _wrest < "$NMDIR/.watchers"
    if [ -z "$_wb" ] || [ "$_wb" != "$(cat "$NM_BOOT_ID" 2>/dev/null)" ]; then
        rm -f "$NMDIR/.uidwatch.lock" "$NMDIR/.uidwatch.digest" "$NMDIR/.checkwatch.lock" "$NMDIR"/.conceal.next* \
            "$NMDIR/.checkwatch.pid" "$NMDIR/.checkwatch.rerun" "$NMDIR/.watchers" 2>/dev/null
    fi
    unset _wb _wrest
}

# `nomount ghost sync` also asks what other modules hide from the hide-listed apps, and
# conceals that. $1 says for the log why it runs. An app that suddenly sees nothing hidden is
# asked again a minute later, before its list goes: up to $2 times, and not when a newer
# question is waiting, which does the same.
nm_conceal_sync() {
    _cs=$(nmto 90 "$BIN" ghost sync 2>&1)
    _cs_rc=$?
    if [ "$_cs_rc" -ne 0 ]; then
        nmlog "⚠ ghost sync $1 failed (exit $_cs_rc) - the kernel keeps the list it has"
    else
        printf '%s\n' "$_cs" | grep 'hide-listed app' | while IFS= read -r _cl; do nmlog "$_cl ($1)"; done
        case "$_cs" in
            *"to be asked again"*)
                [ "${2:-3}" -gt 0 ] \
                    && ( set -o noclobber; echo "$$" > "$NMDIR/.conceal.next" ) 2>/dev/null \
                    && _conceal_wait "${NM_CONCEAL_AGAIN:-60}" "$1" "$(( ${2:-3} - 1 ))" ;;
        esac
    fi
    unset _cs _cs_rc
}

# The same a moment later: HMA takes in a new app or setting just after the event. Once for a
# burst, the last one asks.
nm_conceal_later() {
    [ -x "$BIN" ] || return 0
    echo "$$" > "$NMDIR/.conceal.next" 2>/dev/null
    _conceal_wait "${NM_CONCEAL_WAIT:-5}" "$1"
}

# In the background, since inotifyd runs one handler at a time. .conceal.next names the one
# that is waiting, and is gone once it asks.
_conceal_wait() {
    (
        sleep "$1"
        _ct=$NMDIR/.conceal.next
        [ "$(cat "$_ct" 2>/dev/null)" = "$$" ] || exit 0
        mv -f "$_ct" "$_ct.$$" 2>/dev/null || exit 0
        # A newer one that came in just now gets its place back.
        _cw=$(cat "$_ct.$$" 2>/dev/null)
        [ "$_cw" = "$$" ] || mv -n "$_ct.$$" "$_ct" 2>/dev/null
        rm -f "$_ct.$$"
        [ "$_cw" = "$$" ] || exit 0
        [ -e "$NMDIR/disabled" ] || nm_conceal_sync "$2" "${3:-3}"
    ) >/dev/null 2>&1 &
}

# Stop the watchers an earlier session of this kernel boot started, so a soft reboot replaces
# them rather than adding a second set. Only pids recorded this boot that are still inotifyd
# running this module's own handlers.
nm_watchers_stop() {
    _wb=""; _wp=""
    [ -f "$NMDIR/.watchers" ] && read -r _wb _wp < "$NMDIR/.watchers"
    if [ -n "$_wb" ] && [ "$_wb" = "$(cat "$NM_BOOT_ID" 2>/dev/null)" ]; then
        for _w in $_wp; do
            case "$_w" in ''|*[!0-9]*) continue ;; esac
            _wc=$(tr '\0' ' ' 2>/dev/null < "/proc/$_w/cmdline")
            case "$_wc" in inotifyd\ *|*/inotifyd\ *) ;; *) continue ;; esac
            case "${_wc#*inotifyd }" in
                "$MODDIR/uidwatch.sh "*|"$MODDIR/checkwatch.sh "*)
                    kill "$_w" 2>/dev/null && nmlog "stopped watcher pid $_w, started earlier in this boot" ;;
            esac
        done
    fi
    rm -f "$NMDIR/.watchers" 2>/dev/null
    unset _wb _wp _w _wc
}

# `nomount guard pause` leaves pause-next; the first boot script turns it into `disabled`
# before anything loads. A park the guard is about to make, or made, wins and drops it. The
# boot id keeps a script that runs again in the boot it was tapped in from taking it early.
nm_pause_take() {
    [ -e "$NMDIR/pause-next" ] || return 0
    _pb=$(cat "$NM_BOOT_ID" 2>/dev/null)
    if [ -n "$_pb" ] && grep -q "boot=$_pb" "$NMDIR/pause-next" 2>/dev/null; then
        unset _pb
        return 0
    fi
    unset _pb
    _pc=$(cat "$NMDIR/bootcount" 2>/dev/null)
    case "$_pc" in ''|*[!0-9]*) _pc=0 ;; esac
    if [ -e "$NMDIR/disabled" ] || [ -f "$NMDIR/.install-insmod" ] || [ "$_pc" -ge 2 ]; then
        rm -rf "${NMDIR:?}/pause-next" 2>/dev/null
    elif mv -f "$NMDIR/pause-next" "$NMDIR/disabled" 2>/dev/null; then
        nmlog "paused by you - nothing is served or hidden until you resume"
    fi
    unset _pc
    return 0
}

# `nomount guard pause` writes the word; the guard's own marker is empty.
nm_paused() { grep -q '^paused' "$NMDIR/disabled" 2>/dev/null; }

# The manager's card for a boot that serves nothing because of the marker.
nm_parked_card() {
    if nm_paused; then echo "⏸ paused by you - resume in the WebUI, or run nomount guard resume"
    else echo "⛔ disabled - bootloop guard tripped, see the WebUI"; fi
}

nm_guard_armed() {
    _gab=$(cat "$NM_BOOT_ID" 2>/dev/null)
    [ -n "$_gab" ] || return 0
    [ "$(cat "$NMDIR/guard.ts" 2>/dev/null)" = "$_gab" ]
}

# The id of another metamodule that holds the manager's metamodule slot, or nothing.
# ksud points /data/adb/metamodule at whichever was flashed last and never calls the
# other's metamount.sh, which looks exactly like a manager without metamodule support.
nm_metamodule_holder() {
    [ -L /data/adb/metamodule ] || return 0
    _mmh=$(readlink -f /data/adb/metamodule 2>/dev/null)
    _mmh=${_mmh##*/}
    [ -n "$_mmh" ] && [ "$_mmh" != meta-nomount ] && echo "$_mmh"
    unset _mmh
}

# FinaSU's mount setting (Folk Mount), or nothing under another manager: its mount_runtime
# names the boot it ran in. Only `auto` and `metamodule` call a metamodule.
NM_FOLK=${NM_FOLK:-/data/adb/ksu}
nm_folk_mode() {
    _fb=$(cat "$NM_BOOT_ID" 2>/dev/null)
    [ -n "$_fb" ] && grep -qsxF "boot_id=$_fb" "$NM_FOLK/mount_runtime" &&
        head -n 1 "$NM_FOLK/mount_mode" 2>/dev/null
    unset _fb
}

# The name its settings page shows for a mode that leaves NoMount out.
nm_folk_name() {
    case "$1" in
        builtin) echo "Built-in (Magic Mount)" ;;
        nomount) echo "Built-in (VFS)" ;;
        off) echo "Mounting off" ;;
    esac
}

# Why the manager ran no boot entry point, one word: other (another metamodule has the slot),
# folk (FinaSU is set to mount without us), engine (so it is, and we have no engine here),
# script (the slot is ours and the script still did not run) or support.
nm_no_entry_cause() {
    if [ -n "$(nm_metamodule_holder)" ]; then echo other
    elif [ -n "$(nm_folk_name "$(nm_folk_mode)")" ]; then
        case "$(nm_folk_mode):$(nm_engine_why)" in
            nomount:?*) echo engine ;;
            *) echo folk ;;
        esac
    elif [ -L /data/adb/metamodule ]; then echo script
    else echo support; fi
}

# The same as a sentence with what to do, for the incident and boot.log.
nm_no_entry_note() {
    case "$1" in
        other) _nn=$(nm_metamodule_holder)
            echo "Another metamodule ($_nn) holds the metamodule slot, so the manager never calls NoMount's metamount.sh. Remove it, or reinstall NoMount." ;;
        folk) echo "FinaSU did not call NoMount: Folk Mount is set to $(nm_folk_name "$(nm_folk_mode)"). Set Folk Mount to Automatic, then reboot." ;;
        engine) _nn=$(nm_engine_fix "$(nm_engine_why)")
            echo "FinaSU serves the modules itself (Folk Mount: Built-in (VFS)), because the Suite has no engine for this kernel.${_nn:+ To use the Suite: $_nn.}" ;;
        script) echo "The manager supports metamodules but did not run NoMount's metamount.sh this boot. Reboot. If it happens again, send a report." ;;
        *) echo "NoMount is a metamodule. It needs a KernelSU/SukiSU/APatch build that supports metamodules, or Magisk. Update the manager." ;;
    esac
    unset _nn
}

# Never over a record of the guard firing: that one names what crashed, and this says only
# that the manager ran no boot entry point.
nm_incident_no_entry() {
    grep -qE "^(bootcount=|reason=system_server|reason=the installer's)" "$NMDIR/incident.log" 2>/dev/null && return 0
    grep -q '^reason=no boot entry point' "$NMDIR/incident.log" 2>/dev/null || nm_incident_rotate
    _ne=$(nm_no_entry_cause)
    {
        echo "when=$(date '+%Y-%m-%d %H:%M:%S') epoch=$(date +%s)"
        echo "reason=no boot entry point ran: $NMDIR/mountpass.ts is absent or stale"
        echo "ksu_env_seen_by_post_fs_data=see boot.log [post-fs-data] lines"
        echo "manager=$(ksud -V 2>/dev/null | head -1)"
        echo "kernel=$(uname -r)"
        echo "suite=$(sed -n 's/^version=//p' "$MODDIR/module.prop" 2>/dev/null | head -1)"
        echo "cause=$_ne"
        case "$_ne" in
            other) echo "metamodule=$(nm_metamodule_holder)" ;;
            folk|engine) echo "folk_mount=$(nm_folk_mode)" ;;
        esac
        echo "note=$(nm_no_entry_note "$_ne")"
    } > "$NMDIR/incident.log" 2>/dev/null
    unset _ne
}

nm_incident_missing_binary() {
    nmlog "⛔ engine binary is missing or not executable ($BIN) - nothing was injected this boot"
    {
        echo "when=$(date '+%Y-%m-%d %H:%M:%S') epoch=$(date +%s)"
        echo "reason=engine did not run: no executable at $BIN ($1)"
        echo "abi=$ABI (ro.product.cpu.abi=$(getprop ro.product.cpu.abi 2>/dev/null))"
        # shellcheck disable=SC2010,SC2012  # listing the ABI directories the ZIP shipped, by
        echo "shipped_abis=$(ls "$MODDIR/bin" 2>/dev/null | grep -vx nm | tr '\n' ' ')"
        echo "kernel=$(uname -r)"
        echo "suite=$(sed -n 's/^version=//p' "$MODDIR/module.prop" 2>/dev/null | head -1)"
        echo "note=reinstall the module zip; a partial/permission-stripped extraction is the usual cause"
    } > "$NMDIR/incident.nm$$" 2>/dev/null
    nm_incident_rotate
    mv -f "$NMDIR/incident.nm$$" "$NMDIR/incident.log" 2>/dev/null
}
