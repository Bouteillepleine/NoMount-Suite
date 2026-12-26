#!/system/bin/sh
MODDIR="${0%/*}"
NMLOG_TAG=uidscan
# shellcheck source=module/lib.sh
. "$MODDIR/lib.sh" 2>/dev/null || {
    echo "nomount: lib.sh missing or unreadable at $MODDIR - the hide-list scan cannot run; re-flash the zip" > /dev/kmsg 2>/dev/null
    exit 1
}
CACHE="$NMDIR/uidscan_cache"
mkdir -p "$NMDIR" && chmod 0700 "$NMDIR"

nm_set_bin

if [ -x "$BIN" ]; then
    INV=$("$BIN" uid preset --dry-run detectors 2>/dev/null | grep -v '^$' | grep -v 'entr(ies)')
else
    INV=""
fi
if [ -z "$INV" ]; then
    echo "nomount scan: no detector inventory (no executable at $BIN) - name matching is OFF, manifest signals only" >&2
    nmlog "⚠ scan ran with NO detector inventory (no executable at $BIN) - name matching was off"
fi

if command -v timeout >/dev/null 2>&1; then NM_TO="timeout 2"; else NM_TO=""; fi
export NM_TO

_J=$(nproc 2>/dev/null)
case "$_J" in ''|*[!0-9]*) _J=4 ;; esac
J=$((_J * 2))
unset _J
# Clamp HERE, before XARGS_P is built from it. The two lines used to sit after that, so
# nothing read J again and the parallelism actually used was always the unclamped
# nproc * 2 -- the clamp was dead.
[ "$J" -gt 24 ] && J=24
[ "$J" -lt 4 ] && J=4

# -P is not in POSIX xargs: toybox has never had it and busybox only since 1.31 with
# FEATURE_XARGS_SUPPORT_PARALLEL. Where it is missing the usage error failed the whole
# scan, which falls back to the previous cache and reports success -- so the WebUI's Scan
# button showed permanently stale results, or nothing at all on a first run. Probe once.
# shellcheck disable=SC2089
XARGS_P="-P $J"
if ! printf 'x\0' | xargs -0 -P 2 -n1 true >/dev/null 2>&1; then
    XARGS_P=""
    nmlog "xargs has no -P here; scanning serially (slower, same result)"
fi
export INV
PKGS=$(pm list packages -3 -f 2>/dev/null | sed 's/^package://')
if [ -z "$PKGS" ]; then
    echo "nomount scan: pm listed no packages; keeping the previous cache" >&2
    nmlog "scan: pm listed no packages - kept the previous cache rather than publishing an empty one"
    cat "$CACHE" 2>/dev/null
    exit 0
fi

# shellcheck disable=SC2016  # single quotes are the point: this is the body of
# shellcheck disable=SC2086,SC2090  # XARGS_P is "-P <n>" or empty, built just above
printf '%s\n' "$PKGS" | tr '\n' '\0' | xargs -0 $XARGS_P -n1 sh -c '
    apk="${1%=*}"; pkg="${1##*=}"
    [ -n "$pkg" ] || exit 0
    reasons=""

    set -f
    for rule in $INV; do
        case "$pkg" in
            $rule) reasons="detector"; break ;;
        esac
    done
    set +f

    if [ -f "$apk" ]; then
        # shellcheck disable=SC2086  # $NM_TO is a command prefix ("timeout 2" or
        man=$($NM_TO unzip -p "$apk" AndroidManifest.xml 2>/dev/null | tr -d "\000")
        case "$man" in
            *topjohnwu.magisk*|*me.weishu.kernelsu*|*eu.chainfire.supersu*|\
            *com.topjohnwu.*|*io.github.huskydg.magisk*|*me.bmax.apatch*|\
            *com.rifsxd.ksunext*|*zako.zako.zako*)
                reasons="${reasons:+$reasons,}queries-root" ;;
        esac
        case "$man" in
            *ACCESS_SUPERUSER*) reasons="${reasons:+$reasons,}su-perm" ;;
        esac
        if [ -n "$reasons" ]; then
            case "$man" in
                *QUERY_ALL_PACKAGES*) reasons="$reasons,queries-all" ;;
            esac
        fi
    fi

    [ -n "$reasons" ] && printf "%s\t%s\n" "$pkg" "$reasons"
    exit 0
' _ > "$CACHE.raw" 2>/dev/null
_xrc=$?
sort -u "$CACHE.raw" > "$CACHE.tmp" 2>/dev/null || [ "$_xrc" -ne 0 ] || _xrc=1
rm -f "$CACHE.raw"

# The status of a pipeline is its LAST stage, and `sort` succeeds on a truncated
# file - so gating the publish on the pipeline meant an xargs that died mid-scan
# overwrote a good cache with a short one. The child body now ends in `exit 0`
# so a non-matching package is not itself a failure, and the scan's own status
# decides whether the result is publishable.
if [ "$_xrc" -ne 0 ]; then
    rm -f "$CACHE.tmp"
    echo "nomount scan: the scan exited $_xrc; keeping the previous cache" >&2
    nmlog "scan: exited $_xrc - kept the previous cache rather than publishing a partial one"
    cat "$CACHE" 2>/dev/null
    exit 0
fi
mv -f "$CACHE.tmp" "$CACHE" || rm -f "$CACHE.tmp"

cat "$CACHE"
