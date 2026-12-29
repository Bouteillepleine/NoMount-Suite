#!/bin/sh
# When the Suite asks what is hidden from the hide-listed apps: uidwatch.sh and checkwatch.sh
# against copies whose MODDIR and NMDIR point into a scratch dir, with a stub engine binary.
set -u
HERE=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
pass=0; fail=0
check() {
	if [ "$2" = "$3" ]; then pass=$((pass + 1)); printf '  ok   %s\n' "$1"
	else fail=$((fail + 1)); printf '  FAIL %s\n       want=%s got=%s\n' "$1" "$3" "$2"; fi
}
NM="$WORK/nm"; MOD="$WORK/mod"; HMA="$WORK/hide_my_applist_x"
mkdir -p "$MOD/bin/arm64-v8a" "$HMA"
sed "s|^NMDIR=/data/adb/nomount$|NMDIR=$NM|" "$HERE/module/lib.sh" > "$MOD/lib.sh"
grep -q "^NMDIR=$NM$" "$MOD/lib.sh" || { echo "lib.sh no longer sets NMDIR on one line"; exit 1; }
for h in uidwatch checkwatch; do
	sed "s|^MODDIR=/data/adb/modules/meta-nomount$|MODDIR=$MOD|" "$HERE/module/$h.sh" > "$MOD/$h.sh"
	grep -q "^MODDIR=$MOD$" "$MOD/$h.sh" || { echo "$h.sh no longer sets MODDIR on one line"; exit 1; }
done
export NM_CONCEAL_WAIT=0.3 NM_CONCEAL_AGAIN=0.3
stub() {
	printf '#!/bin/sh\necho "$*${NM_NO_CONCEAL_ASK:+ unasked}" >> "%s/calls"\necho "nomount ghost: 3 uid(s) concealed"\necho "nomount ghost: %s"\nexit %s\n' \
		"$NM" "$1" "$2" > "$MOD/bin/arm64-v8a/nomount"
	chmod 755 "$MOD/bin/arm64-v8a/nomount"
}
NOTE='asked 1 hide-listed app(s) what is hidden from them: 2 app(s), concealed too'
fresh() { rm -rf "$NM"; mkdir -p "$NM/request"; echo com.example.detector > "$NM/uidhide"; stub "$NOTE" 0; }
hma() { sh "$MOD/uidwatch.sh" "${2:-y}" "$HMA" "${1:-config.json}" >/dev/null 2>&1; }
# How often it asked, once it did or had the time to. A second ask would follow at once.
asked() {
	i=0; while [ ! -e "$NM/calls" ] && [ $i -lt "${1:-50}" ]; do sleep 0.1; i=$((i + 1)); done
	sleep 0.4; grep -c '^ghost sync$' "$NM/calls" 2>/dev/null || true
}
never() { asked 6; }

echo "a change in HMA"
fresh; hma
check "asks" "$(asked)" "1"
check "  and logs the counts" "$(grep -c "$NOTE (after a change in HMA)" "$NM/boot.log")" "1"
check "  not the rest of the sync" "$(grep -c 'uid(s) concealed' "$NM/boot.log")" "0"
fresh; ( NM_CONCEAL_WAIT=2; hma; hma; hma )
check "a burst asks once" "$(asked)" "1"
fresh; hma filter_count.json; hma config.json.tmp; hma log
check "HMA's other files do not" "$(never)" ""
fresh; hma config.json x
check "nor does the folder going away" "$(never)" ""
fresh; : > "$NM/uidhide"; hma
check "an empty hide list has nobody to ask" "$(never)" ""
fresh; : > "$NM/disabled"; hma
check "a parked Suite does not ask" "$(never)" ""
fresh; hma; : > "$NM/disabled"
check "  nor one parked while it waits" "$(never)" ""
fresh; stub x 1; hma
check "a failed sync is logged" "$(asked >/dev/null; grep -c 'ghost sync after a change in HMA failed (exit 1)' "$NM/boot.log")" "1"
AGAIN="$NOTE; 1 now see(s) nothing hidden, to be asked again"
fresh; stub "$AGAIN" 0; hma; sleep 2.5
check "an app that sees nothing hidden any more is asked again, not forever" "$(asked)" "4"
check "  and nothing is left waiting" "$([ -e "$NM/.conceal.next" ] && echo waiting || echo none)" "none"

# The first question holds until released, so the second change lands while it runs.
fresh
printf '#!/bin/sh\necho "$*" >> "%s/calls"\ni=0\nwhile [ ! -e "%s/release" ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i + 1)); done\necho "%s"\n' \
	"$NM" "$NM" "$AGAIN" > "$MOD/bin/arm64-v8a/nomount"
( NM_CONCEAL_AGAIN=30; hma; asked >/dev/null; NM_CONCEAL_WAIT=1; hma; : > "$NM/release" )
check "a second change while the first one asks" "$(sleep 1.2; asked)" "2"
check "  leaves its own repeat waiting" "$([ -e "$NM/.conceal.next" ] && echo waiting || echo none)" "waiting"
rm -f "$NM/.conceal.next"

fresh; stub "$AGAIN" 0
( NM_CONCEAL_AGAIN=0.3; NM_CONCEAL_WAIT=1; MODDIR=$MOD; . "$MOD/lib.sh"; BIN="$MOD/bin/arm64-v8a/nomount"
	echo 1 > "$NM/.conceal.next"; nm_conceal_sync late )
check "the late pass leaves a waiting question alone" "$(cat "$NM/.conceal.next" 2>/dev/null) $(asked)" "1 1"
fresh
( MODDIR=$MOD; . "$MOD/lib.sh"; BIN="$MOD/bin/arm64-v8a/nomount"
	cat() { command cat "$@"; case "$1" in *.next) echo 1 > "$1" ;; esac; }
	nm_conceal_later older )
check "a newer question that comes in as the older one starts keeps its place" \
	"asked $(never), waiting $(cat "$NM"/.conceal.next* 2>/dev/null)" "asked , waiting 1"

echo
echo "a root grant"
fresh; sh "$MOD/uidwatch.sh" w /data/adb/ksu .allowlist >/dev/null 2>&1
check "syncs at once and asks nothing" "$(cat "$NM/calls" 2>/dev/null)" "ghost sync unasked"

echo
echo "a changed hide list"
request() { : > "$NM/request/conceal"; sh "$MOD/checkwatch.sh" n "$NM/request" conceal >/dev/null 2>&1; }
fresh; request
check "is asked about" "$(asked)" "1"
check "  once its request is taken" "$([ -e "$NM/request/conceal" ] && echo left || echo taken)" "taken"
fresh; sh "$MOD/checkwatch.sh" c "$NM/request" conceal >/dev/null 2>&1
check "a request already taken asks nothing" "$(never)" ""
fresh; ( NM_CONCEAL_WAIT=2; request; hma )
check "with a change in HMA next to it, once" "$(asked)" "1"
fresh; request
check "and no check is run for it" "$(asked >/dev/null; grep -c check "$NM/calls")" "0"

echo
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
