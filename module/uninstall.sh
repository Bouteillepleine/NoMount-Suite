#!/system/bin/sh
case "$0" in
    */*) MODDIR="${0%/*}" ;;
    *)   MODDIR=/data/adb/modules/meta-nomount ;;
esac
# An upgrade, not a removal: the incoming copy waits in modules_update. No supported manager
# runs this on an upgrade, and one that did must not tear down a running Suite. The state
# directory lives outside the module, so an update carries it without help.
if [ ! -f "$MODDIR/remove" ] && [ -d /data/adb/modules_update/meta-nomount ]; then
    exit 0
fi

_ovr=/data/adb/bindhosts/mode_override.sh
if [ -f "$_ovr" ] && grep -q 'NoMount Suite' "$_ovr" 2>/dev/null; then
    rm -f "$_ovr"
fi
unset _ovr
# service.sh links /data/adb/{ksu,ap}/bin/nm -> $MODDIR/bin/$ABI/nm on every boot so
# NoMount-aware installers can find the CLI. Nothing removed them, so an uninstall left two
# dangling symlinks in the manager's own bin directory: a path that exists, resolves to
# nothing, and cannot be executed. Only the ones pointing into this module - a link to
# something else was not ours to delete.
for _nmd in /data/adb/ksu/bin /data/adb/ap/bin; do
    for _nmn in nm nomount; do
        [ -L "$_nmd/$_nmn" ] || continue
        case "$(readlink "$_nmd/$_nmn" 2>/dev/null)" in
            /data/adb/modules/meta-nomount/* | /data/adb/modules_update/meta-nomount/* | "$MODDIR"/*)
                rm -f "$_nmd/$_nmn" 2>/dev/null
                ;;
        esac
    done
done
unset _nmd _nmn

# Same gate as lib.sh's nmlog: the boot log always, /dev/kmsg only on request.
_nmlog() {
    if [ -e /data/adb/nomount/kmsg ]; then
        echo "nomount: $*" > /dev/kmsg 2>/dev/null
    fi
    echo "$(date '+%Y-%m-%d %H:%M:%S') [uninstall] $*" >> /data/adb/nomount/boot.log 2>/dev/null
}
# This runs inside the boot sequence when a `remove` flag is set. An engine that blocks on the netlink socket
# (proto 29 is SELinux-gated, so a denial can read as a stall rather than an error) hangs
# that stage with nothing on the console to say why. lib.sh is deliberately not sourced
# here -- this has to work when the module tree is half-gone -- so nmto's shape is
# reproduced locally.
_nmto() {
    _t=$1
    shift
    if command -v timeout >/dev/null 2>&1; then
        timeout "$_t" "$@"
        return $?
    fi
    "$@" &
    _p=$!
    _n=0
    while [ "$_n" -lt "$_t" ]; do
        kill -0 "$_p" 2>/dev/null || break
        sleep 1
        _n=$((_n + 1))
    done
    if kill -0 "$_p" 2>/dev/null; then
        kill -TERM "$_p" 2>/dev/null
        sleep 1
        kill -KILL "$_p" 2>/dev/null
        wait "$_p" 2>/dev/null
        return 124
    fi
    wait "$_p"
}

_ran=0
for _abi in arm64-v8a armeabi-v7a x86_64 x86; do
    _nmbin="$MODDIR/bin/$_abi/nomount"
    _nmcli="$MODDIR/bin/$_abi/nm"
    [ -x "$_nmbin" ] || continue
    _ran=1
    _nmto 30 "$_nmbin" unbind >/dev/null 2>&1
    _urc=$?
    if [ "$_urc" -eq 0 ]; then
        _nmlog "recorded binds umounted and source labels restored"
    else
        _wipe_ok=0
        _keep_why="unbind did not finish, and binds.list is the only record of which source files still carry a ROM label - the next boot retries it"
        _nmlog "⚠ could not umount every recorded bind"
    fi
    # unbind takes down the real binds. The injections are rules inside the
    # kernel, and each holds a reference on the module tree that is about to be
    # unlinked - so without this a ROM path goes on serving a deleted file until
    # the next reboot, and any mapping of it reads "(deleted)". Clearing the
    # table makes the uninstall take effect now.
    if [ -x "$_nmcli" ]; then
        if _nmto 15 "$_nmcli" clear >/dev/null 2>&1; then
            _nmlog "engine rule table cleared"
        else
            _nmlog "⚠ could not clear the engine rule table - injected paths keep being served until the next reboot"
        fi
        # clear drops the rules and hidden uids only. Run in a soft reboot, with the engine
        # still loaded, this leaves the ghost and maps cloaks acting with no Suite to manage
        # them until the next cold boot.
        for _gk in p u c; do
            _nmto 5 "$_nmcli" k g "${_gk}-" >/dev/null 2>&1
        done
        _nmto 5 "$_nmcli" k p - >/dev/null 2>&1
        unset _gk
    else
        _nmlog "⚠ no nm client at bin/$_abi/nm - injected paths keep being served until the next reboot"
    fi
    break
done
if [ "$_ran" = 0 ]; then
    # The loop never ran a binary, so nothing was unbound and nothing cleared.
    # Wiping binds.list here would leave a real bind mounted with a ROM label on
    # its source and no record anywhere of which file that was.
    _wipe_ok=0
    _keep_why="no executable engine binary was found, so no recorded bind was taken down and binds.list is the only record of which source files still carry a ROM label"
    _nmlog "⛔ no executable nomount under $MODDIR/bin - recorded binds were NOT umounted"
fi
unset _abi _nmbin _nmcli _urc _ran

# Android keeps its parse of a system app's APK. Those of the modules' APKs have to go with
# them: nothing is left after this that would drop them.
if [ -s /data/adb/nomount/apkstate.list ]; then
    rm -rf /data/system/package_cache/*
fi

_nmlog "removal - dropping the state directory"
rm -rf /data/adb/nomount.bak
# There is no next boot to retry anything, so keep the one thing binds.list is for where an
# uninstalled module cannot reach it, then wipe. Under /data/adb, not /data/local/tmp, where
# any app can stat a file named nomount. The header carries the reason, since boot.log goes
# with the directory below.
_ub=/data/adb/nomount-unfinished-binds.list
if [ "${_wipe_ok:-1}" = 0 ] && [ -s /data/adb/nomount/binds.list ]; then
    if { echo "# NoMount uninstall could not undo these binds ($_keep_why); the source files may still carry a ROM SELinux label"
         cat /data/adb/nomount/binds.list; } > "$_ub" 2>/dev/null; then
        chmod 0600 "$_ub" 2>/dev/null
        _nmlog "⚠ $_keep_why; uninstalling anyway, and binds.list is at $_ub - those source files may still carry a ROM SELinux label"
    else
        _nmlog "⚠ $_keep_why; uninstalling anyway, and binds.list could NOT be copied out - so it stays in /data/adb/nomount"
        _keep_list=1
    fi
fi
if [ "${_keep_list:-0}" = 1 ]; then
    for _f in /data/adb/nomount/* /data/adb/nomount/.[!.]*; do
        [ "$_f" = /data/adb/nomount/binds.list ] || rm -rf "$_f"
    done
else
    rm -rf /data/adb/nomount
fi
