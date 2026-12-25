#!/system/bin/sh
# The manager's action button. Armed: status and a fresh check. Parked: the incident, and a
# second tap within 15 s re-arms, so Magisk users need no terminal.
MODDIR="${0%/*}"
# shellcheck source=module/lib.sh
. "$MODDIR/lib.sh" 2>/dev/null || { echo "lib.sh missing at $MODDIR - re-flash the zip"; exit 1; }
nm_set_bin
TAP="$NMDIR/.action_tap"

if [ -e "$NMDIR/disabled" ]; then
    _now=$(date +%s)
    _last=$(cat "$TAP" 2>/dev/null)
    case "$_last" in ''|*[!0-9]*) _last=0 ;; esac
    if [ "$_now" -ge "$_last" ] && [ $((_now - _last)) -le 15 ]; then
        rm -f "$TAP"
        "$BIN" guard rearm
        exit
    fi
    "$BIN" guard status
    echo "$_now" > "$TAP"
    echo
    if nm_paused; then echo "Tap the action button again within 15 s to resume."
    else echo "Tap the action button again within 15 s to re-arm."; fi
    exit 0
fi

rm -f "$TAP" 2>/dev/null
_card=
command -v ksud >/dev/null 2>&1 \
    && _card=$(KSU_MODULE=meta-nomount ksud module config get override.description 2>/dev/null)
[ -n "$_card" ] || _card=$(sed -n 's/^description=//p' "$MODDIR/module.prop" | head -1)
echo "$_card"
echo
"$BIN" guard status
echo
echo "Health check:"
"$BIN" check 2>&1 | grep -E '^\[(FAIL|WARN)\]|^(summary|verdict):'
echo
echo "Full report: the WebUI, or $BIN check"
