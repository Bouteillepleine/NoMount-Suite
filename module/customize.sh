#!/system/bin/sh
ui_print "- Installing NoMount metamodule"
ui_print "- version $(grep_prop version "$MODPATH/module.prop")"

# 0 when dotted version $1 is older than $2.
_nm_older() {
    awk -v a="$1" -v b="$2" 'BEGIN {
        n = split(a, x, "."); m = split(b, y, "."); k = n > m ? n : m
        for (i = 1; i <= k; i++) { if (x[i] + 0 < y[i] + 0) exit 0; if (x[i] + 0 > y[i] + 0) exit 1 }
        exit 1 }'
}
_zeng=$(grep_prop engineBuild "$MODPATH/module.prop")
[ -d "$MODPATH/lkm" ] || ui_print "- --lite build: no engine modules, the kernel needs NoMount built in"
_live=/data/adb/modules/meta-nomount/module.prop
if [ -f "$_live" ]; then
    _lv=$(grep_prop version "$_live")
    ui_print "- Updating from ${_lv:-an unknown version}"
    _lc=$(grep_prop versionCode "$_live")
    _nc=$(grep_prop versionCode "$MODPATH/module.prop")
    case "$_lc:$_nc" in
        *[!0-9:]*|:*|*:) ;;
        *) [ "$_nc" -lt "$_lc" ] && ui_print "! This is OLDER than the installed ${_lv:-version} (a downgrade)" ;;
    esac
    _bootcode=${_lc:-0}
    unset _lv _lc _nc
fi
unset _live

SUMS="$MODPATH/nomount.sha256sums"
if [ -f "$SUMS" ]; then
    if command -v sha256sum >/dev/null 2>&1; then
        _sumout=$(cd "$MODPATH" && sha256sum -c "$SUMS" 2>&1)
        if [ $? -eq 0 ]; then
            ui_print "- Payload intact - $(wc -l < "$SUMS") files match the manifest"
        else
            ui_print "*********************************************************"
            ui_print "! Integrity check FAILED - a file does not match its hash."
            ui_print "! This zip is damaged or was repacked. Re-download it from"
            ui_print "! the official release page."
            ui_print "! What sha256sum -c reported:"
            printf '%s\n' "$_sumout" | grep -v ': OK$' | head -n 8 | while IFS= read -r _l; do
                ui_print "!   $_l"
            done
            ui_print "*********************************************************"
            abort "- Aborting install: integrity check failed"
        fi
        unset _sumout
    else
        ui_print "! sha256sum is missing from this recovery - the payload was NOT verified."
        ui_print "! Installing unverified. If this zip came from anywhere but the official"
        ui_print "! release page, cancel and re-flash from a full Android boot instead."
    fi
else
    ui_print "*********************************************************"
    ui_print "! No sha256 manifest in this zip - it cannot be verified."
    ui_print "! Every official build ships one, so this zip is corrupt,"
    ui_print "! truncated, or was repacked. Re-download it."
    ui_print "*********************************************************"
    abort "- Aborting install: no integrity manifest"
fi

for mp in /data/adb/modules/*/module.prop; do
    [ -f "$mp" ] || continue
    mdir="${mp%/module.prop}"
    id="${mdir##*/}"
    [ "$id" = "meta-nomount" ] && continue
    [ -f "$mdir/remove" ] && continue
    [ -f "$mdir/disable" ] && continue
    # Mirror ksud's is_metamodule() (trim, then "1" or a case-insensitive
    # "true") rather than prefix-matching "metamodule=1". maxsteeel/nomount
    # writes metamodule=true, so the one metamodule likely to sit beside ours
    # was the one this guard could not see - and two installed at once is
    # silent: ksud points /data/adb/metamodule at whichever was flashed last
    # and never calls the loser's metamount.sh. The old pattern also tripped
    # on metamodule=10, which ksud does not count as one.
    if grep -qiE '^metamodule[[:space:]]*=[[:space:]]*(1|true)[[:space:]]*$' "$mp"; then
        other="$(grep '^name=' "$mp" | head -n1 | cut -d= -f2-)"
        ui_print "*********************************************************"
        ui_print "! Another metamodule is already installed:"
        ui_print "!   $id${other:+  ($other)}"
        ui_print "! KernelSU/APatch allow only one metamodule."
        ui_print "! Remove or disable it first, then flash NoMount."
        ui_print "*********************************************************"
        abort "- Aborting install: metamodule conflict"
    fi
done

for abi in arm64-v8a armeabi-v7a x86_64 x86; do
    for b in nomount nm; do
        if [ -f "$MODPATH/bin/$abi/$b" ]; then
            set_perm "$MODPATH/bin/$abi/$b" 0 0 0755
        fi
    done
done

_abi=$(getprop ro.product.cpu.abi 2>/dev/null)
[ -n "$_abi" ] || _abi=$(getprop ro.product.cpu.abilist 2>/dev/null | cut -d, -f1)
[ -n "$_abi" ] || _abi=arm64-v8a
_nm="$MODPATH/bin/${_abi}/nm"
if [ ! -d "$MODPATH/bin/${_abi}" ]; then
    ui_print "*********************************************************"
    ui_print "! This zip has no binaries for this device's ABI."
    ui_print "!   device ABI: ${_abi}"
    # shellcheck disable=SC2012  # listing the ABI directories the ZIP shipped, by
    ui_print "!   shipped:    $(ls "$MODPATH/bin" 2>/dev/null | tr '\n' ' ')"
    ui_print "! The module will install and then inject nothing, on every"
    ui_print "! boot, silently. NoMount is arm64-v8a only."
    ui_print "*********************************************************"
fi
# FinaSU leaves NoMount to an installed module that has bin/nm. Taken away below, and by the
# boot, on a kernel where our engine cannot run.
[ -f "$_nm" ] && ln -sf "${_abi}/nm" "$MODPATH/bin/nm"
NM_LKM_SAY=ui_print
NM_LKM_NM="$_nm"
NM_LKM_LOADER="$MODPATH/loader"
export NM_LKM_SAY NM_LKM_NM NM_LKM_LOADER
# shellcheck source=module/lkm-load.sh
[ -f "$MODPATH/lkm-load.sh" ] && . "$MODPATH/lkm-load.sh"
# A --lite build still loads a kept engine module, but nothing refreshes it after a kernel update.
if [ -n "${_bootcode:-}" ] && [ ! -d "$MODPATH/lkm" ] && [ -e "${NM_LKM_DEVICE_KO:=/data/adb/nomount/nomount.ko}.bundled" ]; then
    ui_print "! This --lite build has no engine modules: the one kept at"
    if ! command -v nm_lkm_gen_ok >/dev/null 2>&1 || (NM_LKM_SAY=:; nm_lkm_gen_ok "$NM_LKM_DEVICE_KO"); then
        ui_print "! $NM_LKM_DEVICE_KO still loads, but nothing"
        ui_print "! updates it any more."
    else
        ui_print "! $NM_LKM_DEVICE_KO was not built for this"
        ui_print "! kernel's KMI generation and will not load. Install"
        ui_print "! the full zip."
    fi
fi
[ -f "$NM_LKM_LOADER" ] && chmod 0755 "$NM_LKM_LOADER" 2>/dev/null

# Read before the probe, not after: from recovery there is no running engine to
# answer, so "no answer" means something different there, and both the block
# below and the next step at the end of the file have to say so.
_booted=$(getprop sys.boot_completed 2>/dev/null)

# Whether this zip carries an engine module at all. A --lite build ships none by
# design, so "nothing loaded" there is not a fact about the kernel - it used to
# be printed as one, which reads as "your kernel is incompatible" and sends
# people to reflash a kernel instead of to the release zip.
_bundled=0
for _k in "$MODPATH"/lkm/nomount-*.ko; do
    [ -f "$_k" ] && { _bundled=1; break; }
done
unset _k

# _eng, not _ev: the engine can be up while its version is unreadable, and the
# messages at the end of this file are about whether anything will be injected,
# not about whether we could read a number.
_eng=0
_lrc=1
_denied=0
# 1 when the next boot loads the engine, 2 when it tries: nothing is wrong, so no "!" box.
_later=0
# No live insmod from recovery (wrong kernel), while the Suite is parked, or under the
# manager app's seccomp filter, which blocks init_module and finit_module; boot loads it.
_lskip=""
if [ "$_booted" != "1" ]; then
    _lskip=recovery
elif [ -e /data/adb/nomount/disabled ]; then
    _lskip=disabled
elif [ "$(sed -n 's/^Seccomp:[[:space:]]*//p' /proc/self/status 2>/dev/null)" != 0 ] &&
     grep -q '^Seccomp:' /proc/self/status 2>/dev/null; then
    _lskip=filtered
fi
[ "$_bundled" = 1 ] && command -v nm_lkm_retire_kept >/dev/null 2>&1 && nm_lkm_retire_kept "$_lskip"
# A marker left by an earlier install whose live load never returned. This install decides
# afresh, and one it does not load live must not park the next boot over the old one.
rm -f /data/adb/nomount/.install-insmod 2>/dev/null
if [ -x "$_nm" ]; then
    _evl=$("$_nm" v 2>/dev/null | head -n 1)
    _ev=$(printf '%s' "${_evl%% *}" | tr -dc '0-9')
    _eb=""
    case "$_evl" in *" "*) _eb=${_evl#* }; _eb=${_eb%% *} ;; esac
    if [ -z "$_ev" ] && [ -z "$_lskip" ] && command -v nm_lkm_load_best >/dev/null 2>&1; then
        for _zk in "$MODPATH"/lkm/nomount-*.ko; do break; done
        _zb=$(nm_lkm_build_of "$_zk")
        # Kernel code outside the guard: if the insmod takes the kernel down, the next boot
        # finds this marker and parks (lib.sh nm_lkm_boot_load).
        mkdir -p /data/adb/nomount
        if echo "build ${_zb:-unknown} on $(uname -r)" > /data/adb/nomount/.install-insmod 2>/dev/null; then
            sync 2>/dev/null
            nm_lkm_load_best "$MODPATH/lkm"; _lrc=$?
        else
            _lskip=nowrite
        fi
        rm -f /data/adb/nomount/.install-insmod 2>/dev/null
        if [ "$_lrc" = 0 ] || [ "$_lrc" = 2 ]; then
            nm_lkm_prune "$MODPATH/lkm"
            # What the boot path records, so this boot's check sees a guard that did not arm.
            mkdir -p /data/adb/nomount
            (umask 077; { cat /proc/sys/kernel/random/boot_id 2>/dev/null; nm_lkm_guard_lines; } \
                > /data/adb/nomount/lkm-guards 2>/dev/null)
            cat /proc/sys/kernel/random/boot_id > /data/adb/nomount/.lkm.boot 2>/dev/null
            echo "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null) $_zeng" > /data/adb/nomount/.lkm.build 2>/dev/null
            _evl=$("$_nm" v 2>/dev/null | head -n 1)
            _ev=$(printf '%s' "${_evl%% *}" | tr -dc '0-9')
        fi
    fi
    if [ -n "$_ev" ]; then
        _eng=1
        if [ "$_lrc" = 0 ]; then
            ui_print "- Prism engine: v${_ev} (the module loads on this kernel; reboot to start serving)"
            if [ "${NM_LKM_SOURCE:-}" = previous ]; then
                _pb=${_evl#* }; [ "$_pb" = "$_evl" ] && _pb=unknown
                ui_print "! It is the module kept from before this update, build ${_pb%% *}:"
                ui_print "! none of this zip's (build ${_zb:-unknown}) loads on this kernel, so its fixes are not running."
            fi
        else
            ui_print "- Prism engine: v${_ev} (${_eb:+build $_eb, }responding)"
            _esrc=unknown
            command -v nm_lkm_engine_source >/dev/null 2>&1 && _esrc=$(nm_lkm_engine_source "${_bootcode:-}")
            [ "$_esrc" = builtin ] && [ "$_bundled" = 1 ] &&
                ui_print "- It is built into this kernel: the zip's engine modules stay unused"
            if [ -n "$_eb" ] && [ -n "$_zeng" ] && _nm_older "$_eb" "$_zeng"; then
                case "$_esrc" in
                    builtin)
                        ui_print "! The kernel's engine is older than this release's ($_zeng)."
                        ui_print "! Hiding still works. Flash a newer NoMount kernel to get"
                        ui_print "! the engine fixes."
                        ;;
                    module)
                        ui_print "- ℹ️  This release's engine is build $_zeng: it replaces"
                        ui_print "   the running module at the next boot."
                        ;;
                    *)
                        ui_print "- ℹ️  This release's engine is build $_zeng. An engine module is"
                        ui_print "   replaced at the next boot; one built into the kernel needs"
                        ui_print "   a newer NoMount kernel."
                        ;;
                esac
            fi
            unset _esrc
        fi
        # The bundled modules are NOT dropped here any more. That used to happen
        # whenever lsmod showed no nomount line, read as "the engine is built
        # into the kernel" - but the module takes itself OUT of /proc/modules by
        # default, so a device already running the LKM looked built-in and had
        # its only fallback deleted. There is no sound lsmod test while the
        # module hides itself, and a few MB left in place costs nothing.
    elif [ "$_lrc" = 2 ]; then
        _eng=1
        ui_print "*********************************************************"
        ui_print "! The engine module LOADED (from ${NM_LKM_SOURCE:-?}) but the"
        ui_print "! probe did not answer, so its version is unknown."
        ui_print "! Your KERNEL is not the problem. bin/${_abi}/nm is missing,"
        ui_print "! built for another ABI, or lost its executable bit."
        ui_print "! Re-flash this zip; do not reflash the kernel."
        ui_print "*********************************************************"
    else
        # nm already tells the two failures apart (userspace/src/nm.c: errno
        # 1/13 = the socket was denied, so the engine may well be loaded; 93/97
        # = no such protocol = no engine). The probe above discards stderr, so
        # re-run it on this path only to read the errno back - telling someone
        # to reflash their kernel over an SELinux denial is the worst advice
        # this script can give.
        _nmerr=$("$_nm" v 2>&1 >/dev/null)
        _nmerrno=$(printf '%s' "$_nmerr" | sed -n 's/.*(errno \([0-9]*\)).*/\1/p' | head -n 1)
        case "$_nmerrno" in 1|13) _denied=1 ;; esac

        # Nothing was tried now, so say what the boot will find: a module for this kernel, or
        # none. The recovery kernel may be another one, so from there it stays open.
        case "$_lskip" in
            disabled|filtered|nowrite)
                command -v nm_lkm_fits >/dev/null 2>&1 && ! nm_lkm_fits "$MODPATH/lkm" && _lskip=nomatch ;;
        esac
        if [ "$_denied" = 0 ] && { [ "$_lskip" = nomatch ] || { [ -z "$_lskip" ] && [ -n "${NM_LKM_NOMATCH:-}" ]; }; }; then
            rm -f "$MODPATH/bin/nm"
        fi
        case "$_denied$_bundled:$_lskip" in
            0?:filtered|01:recovery) _later=1 ;;
        esac
    fi
    if [ "$_later" = 1 ]; then
        _kmi=$(nm_lkm_kmi)
        if [ "$_lskip" = recovery ]; then
            _later=2
            ui_print "- Engine: tried at the next normal boot, not in recovery."
        elif [ -f "$MODPATH/lkm/nomount-$_kmi.ko" ]; then
            ui_print "- Engine: this zip has the module for your kernel ($_kmi)."
            ui_print "  It loads at the next boot."
        else
            _later=2
            ui_print "- Engine: the next boot tries to load a module on this kernel."
        fi
        unset _kmi
    elif [ "$_eng" != 1 ]; then
        ui_print "*********************************************************"
        if [ "$_denied" = 1 ]; then
            ui_print "! The netlink socket was DENIED, not missing - this kernel"
            ui_print "! may well have NoMount. Do NOT reflash it. Look for a"
            ui_print "! denied netlink_socket create on the domain running nm,"
            ui_print "! then reinstall."
        elif [ "$_lskip" = disabled ] && [ "$_bundled" = 1 ]; then
            ui_print "! The Suite is parked (/data/adb/nomount/disabled), so the"
            ui_print "! engine module was NOT loaded now. Clear the flag, then"
            ui_print "! reboot: the boot loads it, with the bootloop guard armed."
        elif [ "$_lskip" = nowrite ] && [ "$_bundled" = 1 ]; then
            ui_print "! /data/adb/nomount cannot be written (storage full?), so the"
            ui_print "! engine module was NOT tried now. The kernel is not"
            ui_print "! implicated."
        elif [ "$_bundled" = 0 ] && [ "${NM_LKM_NOMATCH:-}" != builtin ]; then
            ui_print "! This --lite build bundles NO engine module, for a kernel"
            ui_print "! that already has NoMount built in. Nothing here can load"
            ui_print "! one, so this says nothing about whether your kernel is"
            ui_print "! capable. Flash the release zip - it carries a module per"
            ui_print "! KMI - or drop a matching one at /data/adb/nomount/nomount.ko."
        elif [ "${NM_LKM_NOMATCH:-}" = builtin ]; then
            ui_print "! Another NoMount engine is built into this kernel, the"
            ui_print "! Suite's engine can't load beside it. Use a kernel"
            ui_print "! built without it."
        elif [ "${NM_LKM_NOMATCH:-}" = generation ]; then
            ui_print "! This zip has no engine module for this kernel's KMI"
            ui_print "! generation, and another one's could crash it. Update"
            ui_print "! the Suite, or use a kernel with NoMount built in."
        elif [ "${NM_LKM_NOMATCH:-}" = 1 ]; then
            ui_print "! This zip carries no engine module for this kernel's"
            ui_print "! KMI. Use a kernel with NoMount built in."
        else
            ui_print "! The kernel's NoMount engine did not answer, and no"
            ui_print "! bundled module loads on it either."
            ui_print "! Flash a NoMount-enabled kernel, or drop a matching"
            ui_print "! nomount.ko at /data/adb/nomount/nomount.ko."
            command -v nm_lkm_kernel_reason >/dev/null 2>&1 &&
                nm_lkm_kernel_reason | while IFS= read -r _l; do ui_print "!   kernel: $_l"; done
        fi
        ui_print "!   kernel: $(uname -r)"
        ui_print "!   nm: netlink proto 29, errno ${_nmerrno:-unknown}"
        if [ "$_booted" != "1" ] && [ "$_denied" != 1 ] && [ "$_bundled" = 0 ]; then
            ui_print "! From recovery the engine cannot answer at all - reboot,"
            ui_print "! then reinstall to find out."
        fi
        ui_print "*********************************************************"
    fi
else
    ui_print "*********************************************************"
    ui_print "! Could not run the engine probe: no executable at"
    ui_print "!   bin/${_abi}/nm"
    ui_print "! The engine state is unknown and the module may inject"
    ui_print "! nothing. Re-flash the zip; a partial extraction or an"
    ui_print "! unsupported ABI is the usual cause."
    ui_print "*********************************************************"
fi

NMDIR=/data/adb/nomount
mkdir -p "$NMDIR"
set_perm "$NMDIR" 0 0 0700 u:object_r:adb_data_file:s0

# Settings live here, outside the module, so an update keeps them as they are. A stash only
# an old uninstall.sh made is left for the user to look at.
[ -d /data/adb/nomount.bak ] && ui_print "- ℹ️  Settings kept by an older install are in /data/adb/nomount.bak"
CONF="$NMDIR/spoof.conf"
[ -f "$CONF" ] && set_perm "$CONF" 0 0 0600 u:object_r:adb_data_file:s0

# Both inotifyd handlers need the exec bit: inotifyd execs them directly, and the
# manager's own set_permissions pass leaves every file 0644 regardless of the mode
# stored in the zip. Without this, inotifyd stays resident and silently fails to exec
# its handler on every event -- checkwatch.sh shipped that way and the WebUI's
# check-on-request never answered.
[ -f "$MODPATH/uidwatch.sh" ] && set_perm "$MODPATH/uidwatch.sh" 0 0 0755
[ -f "$MODPATH/checkwatch.sh" ] && set_perm "$MODPATH/checkwatch.sh" 0 0 0755

[ -f "$MODPATH/lib.sh" ] && set_perm "$MODPATH/lib.sh" 0 0 0644
[ -d "$MODPATH/webroot" ] && set_perm_recursive "$MODPATH/webroot" 0 0 0755 0644

[ -f "$MODPATH/uninstall.sh" ] && set_perm "$MODPATH/uninstall.sh" 0 0 0755
[ -f "$MODPATH/action.sh" ] && set_perm "$MODPATH/action.sh" 0 0 0755

[ -f "$NMDIR/absorb-skip" ] && [ ! -f "$NMDIR/absorb-skip.txt" ] && \
    cp -f "$NMDIR/absorb-skip" "$NMDIR/absorb-skip.txt"
if [ ! -f "$NMDIR/absorb-skip.txt" ]; then
    {
        echo "# One per line: an absolute target path prefix, or a module id."
        echo "#"
        echo "# You rarely need to add a hook framework here: absorb already leaves"
        echo "# alone everything mounted by a module that ships zygisk/<abi>.so (any"
        echo "# Zygisk module, LSPosed and its forks included) or bin/zygisk* (the"
        echo "# providers - Zygisk Next, ReZygisk, NeoZygisk). This file is for"
        echo "# anything that marker does not cover."
        echo "#"
        echo "# Prefer a path: a hook framework's module id differs between forks"
        echo "# (zygisk_lsposed, zygisk_lsposed_next, lsposed, ...) so an id list"
        echo "# silently misses every fork it does not name, while the path being"
        echo "# hooked is the same for all of them."
        echo "#"
        echo "# Why these are skipped: the bind is installed by native daemon code"
        echo "# and the failure mode is silent and delayed - dex2oat runs during"
        echo "# dexopt on app install, not at boot, so a broken hook shows up hours"
        echo "# later as \"modules stopped applying to new apps\"."
        echo "#"
        echo "# How matching works:"
        echo "#  - A path is a plain string prefix, not a path-component match. That"
        echo "#    is deliberate: /apex/com.android.art/bin/dex2oat also covers"
        echo "#    dex2oat64. It also means /product/app/Foo covers FooBar - use the"
        echo "#    longest path that is unambiguous."
        echo "#  - If any one mount of a module matches a path here, ALL of that"
        echo "#    module's mounts are left alone, not just that one."
        echo "#  - A module id does NOT apply to a tmpfs mounted over the ROM: a"
        echo "#    tmpfs has no module source in the mount table, so use a path for"
        echo "#    those."
        echo "#"
        echo "# The four paths below are ALSO built into the binary. Deleting them"
        echo "# here does nothing; they stay skipped either way. Lines you add"
        echo "# yourself can be deleted normally."
        echo "/apex/com.android.art/bin/dex2oat"
        echo "/apex/com.android.runtime/bin/dex2oat"
        echo "/system/bin/dex2oat"
        echo "/system/bin/app_process"
        echo "zygisksu"
    } > "$NMDIR/absorb-skip.txt"
fi
set_perm "$NMDIR/absorb-skip.txt" 0 0 0600 u:object_r:adb_data_file:s0
# New code is on probation: one failed boot parks it, instead of the two a fresh counter
# allows. A clean boot clears both.
echo 1 > "$NMDIR/bootcount"
: > "$NMDIR/probation"
rm -f "$NMDIR/guard.done"
set_perm "$NMDIR/bootcount" 0 0 0600 u:object_r:adb_data_file:s0
set_perm "$NMDIR/probation" 0 0 0600 u:object_r:adb_data_file:s0

if [ -e "$NMDIR/disabled" ]; then
    ui_print "- ℹ️  The Suite is disabled on this device - it will inject nothing at boot."
    ui_print "     Clear it in the WebUI, or: rm $NMDIR/disabled"
fi

# A metamodule is only served if the MANAGER knows what one is: ksud is what invokes
# metamount.sh, and a build without that support never calls it. Until now the install
# probed only the ENGINE, so on such a build the Suite reported "Prism engine responding,
# next step: reboot" and then injected nothing -- the user learned otherwise from
# incident.log after a boot, which service.sh:47 names as a top failure mode. Say it here,
# while they are still looking at the installer.
# `ksud module metamodule` exits 1 when none is installed yet (this install makes one) and
# 2 when the subcommand does not exist.
_mmrc=0
if command -v ksud >/dev/null 2>&1; then
    ksud module metamodule >/dev/null 2>&1
    _mmrc=$?
    [ "$_mmrc" = 2 ] && grep -q metamount.sh "$(command -v ksud)" 2>/dev/null && _mmrc=0
elif [ -n "${APATCH:-}" ] || command -v apd >/dev/null 2>&1; then
    # The same string test as ksud's fallback above: a manager that can call metamount.sh names it.
    _apd=$(command -v apd 2>/dev/null)
    [ -z "$_apd" ] && [ -x /data/adb/apd ] && _apd=/data/adb/apd
    { [ -n "$_apd" ] && grep -q metamount.sh "$_apd" 2>/dev/null; } || _mmrc=3
    unset _apd
fi
if [ "$_mmrc" = 2 ]; then
    ui_print "*********************************************************"
    ui_print "! This manager does not support metamodules."
    ui_print "! NoMount will install and then inject NOTHING: metamount.sh"
    ui_print "! is never invoked, so no module is ever served."
    ui_print "! Update to a KernelSU/SukiSU/APatch build that supports"
    ui_print "! them. The engine being present does not help on its own."
    ui_print "*********************************************************"
elif [ "$_mmrc" = 3 ]; then
    ui_print "*********************************************************"
    ui_print "! Could not confirm that this APatch supports metamodules."
    ui_print "! If it does not, NoMount installs and then injects NOTHING."
    ui_print "! After the reboot, the WebUI says whether the mount pass ran."
    ui_print "*********************************************************"
fi

# On two of FinaSU's own mount settings it never calls NoMount.
_do=reboot
_folk=$(sh -c '. "$1/lib.sh"; m=$(nm_folk_mode); [ "$m" = nomount ] || nm_folk_name "$m"' sh "$MODPATH" 2>/dev/null)
if [ -n "$_folk" ]; then
    _do="set Folk Mount to Automatic in FinaSU, then reboot"
    ui_print "*********************************************************"
    ui_print "! FinaSU will not call NoMount: Folk Mount is set to"
    ui_print "! $_folk. Set it to Automatic."
    ui_print "*********************************************************"
fi
unset _folk

if [ "$_eng" = 1 ] && [ ! -e "$NMDIR/disabled" ]; then
    ui_print "- Modules under /data/adb/modules are injected mountlessly at boot."
    if [ -f /data/adb/modules/meta-nomount/module.prop ] && [ ! -e /data/adb/modules/meta-nomount/disable ]; then
        ui_print "- next step: $_do. The new version takes over then; until then the"
        ui_print "  current one keeps serving."
    else
        ui_print "- next step: $_do. Nothing is served until you do."
    fi
elif [ ! -d "$MODPATH/bin/${_abi}" ]; then
    ui_print "- next step: none - this zip is arm64-v8a only and this device is ${_abi}."
    ui_print "  Re-flashing cannot help. Remove it from your manager."
elif [ ! -x "$_nm" ]; then
    ui_print "- next step: re-flash this zip. The engine could not be probed (see above),"
    ui_print "  so we cannot tell you whether your kernel has NoMount."
elif [ "$_denied" = 1 ]; then
    ui_print "- next step: clear the SELinux denial above, then reinstall. Reflashing"
    ui_print "  the kernel is the wrong move - the socket was refused, not absent."
elif [ "$_later" != 0 ] && [ ! -e "$NMDIR/disabled" ]; then
    if [ "$_later" = 1 ]; then ui_print "- next step: $_do."
    else ui_print "- next step: $_do, then open the WebUI: it says whether the engine loaded."; fi
elif [ "$_later" != 0 ] || [ "$_lskip" = disabled ]; then
    ui_print "- next step: clear the disable flag (see above), then reboot."
elif [ "$_eng" != 1 ] && [ "$_lskip" = nowrite ] && [ "$_bundled" = 1 ]; then
    ui_print "- next step: free some storage, then reboot. The boot tries the engine module."
elif [ "$_eng" != 1 ] && [ "$_booted" != "1" ]; then
    ui_print "- Installed from recovery, where the engine cannot answer."
    ui_print "- next step: reboot, then open the WebUI - it says whether your kernel has it."
elif [ "$_eng" != 1 ] && [ "$_bundled" = 0 ] && [ "${NM_LKM_NOMATCH:-}" != builtin ]; then
    ui_print "- next step: flash the release zip - this --lite build carries no"
    ui_print "  engine module - or a kernel built with CONFIG_NOMOUNT."
    ui_print "  OnePlus prebuilts: github.com/Bouteillepleine/OnePlus-BakaSu_NMS/releases"
    ui_print "  Until you do, this module is installed and doing nothing."
elif [ "$_eng" != 1 ]; then
    case "${NM_LKM_NOMATCH:-}" in
        builtin) ui_print "- next step: use a kernel without the other NoMount, then reboot." ;;
        generation) ui_print "- next step: update the Suite, or flash a kernel built with CONFIG_NOMOUNT." ;;
        *) ui_print "- next step: flash a kernel built with CONFIG_NOMOUNT, then reboot." ;;
    esac
    ui_print "  OnePlus prebuilts: github.com/Bouteillepleine/OnePlus-BakaSu_NMS/releases"
    ui_print "  Until you do, this module is installed and doing nothing."
else
    ui_print "- next step: clear the disable flag (see above), then reboot."
fi

# True because of the probation above: one failed boot parks it.
if { [ "$_eng" = 1 ] || [ "$_later" != 0 ]; } && [ ! -e "$NMDIR/disabled" ] && [ -s "$NMDIR/bootcount" ]; then
    ui_print "- If the phone does not start, restart it: NoMount is then off until you turn it"
    ui_print "  back on."
fi

# The manager prints "Module installed successfully!" after this, which is true of
# the files and says nothing about the engine. A reader who sees that under a green
# "Flash success" reasonably concludes NoMount is working. Make the real state the
# last thing we print, so the two cannot be read as agreeing.
if [ "$_eng" != 1 ] && [ "$_later" = 0 ]; then
    ui_print "*********************************************************"
    if [ "$_denied" = 1 ]; then
        ui_print "! INSTALLED BUT INACTIVE - the engine could not be reached."
        ui_print "! The kernel is not implicated. See the next step above."
    elif [ "$_lskip" = disabled ]; then
        ui_print "! INSTALLED BUT PARKED - nothing is injected until the"
        ui_print "! disable flag is cleared and the phone rebooted."
    elif [ "$_booted" != "1" ]; then
        ui_print "! INSTALLED - engine state UNKNOWN (no running kernel to"
        ui_print "! ask). Reboot and re-check before relying on it."
    elif [ "$_lskip" = nowrite ] && [ "$_bundled" = 1 ]; then
        ui_print "! INSTALLED - the engine module was not tried: /data could"
        ui_print "! not be written. See the next step above."
    else
        ui_print "! INSTALLED BUT INACTIVE - nothing will be injected on"
        ui_print "! this kernel. See the next step above."
    fi
    ui_print "! Any success line below refers to the files, not the engine."
    ui_print "*********************************************************"
fi
unset _booted _eng _lrc _bundled _denied _nmerr _nmerrno _lskip _later _do
