#!/bin/bash
# Turning a module off after a bootloop: lib.sh parks a throwaway phone, the real binary
# names the modules that changed, turns one off and re-arms.
#   bash tests/bootloop.sh [nomount binary]
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
if [ "${1:-}" != --inside ]; then
	BIN=${1:-}
	if [ -z "$BIN" ]; then
		(cd "$HERE" && cargo build --locked -q) || exit 1
		BIN=${CARGO_TARGET_DIR:-$HERE/target}/debug/nomount
	fi
	for ns in "unshare -rm" "sudo -n unshare -m"; do
		$ns true 2>/dev/null && exec $ns bash "$0" --inside "$BIN"
	done
	echo "FAIL: no way to make a mount namespace here"
	exit 1
fi

R=$(mktemp -d)
mount --make-rprivate / 2>/dev/null
mount -t tmpfs t "$R"
mkdir -p "$R"/usr "$R"/proc "$R"/dev "$R/data/adb"
mount --rbind /usr "$R/usr"; mount --rbind /proc "$R/proc"; mount --rbind /dev "$R/dev"
for l in bin lib lib64 sbin; do ln -s "usr/$l" "$R/$l"; done
cp "$2" "$R/nomount"

. "$HERE/module/lib.sh"
sync() { :; }
NMDIR=$R/data/adb/nomount NM_MODULES=$R/data/adb/modules MODDIR=$NM_MODULES/meta-nomount
BOOTLOG=$NMDIR/boot.log NM_BIN=/bin/false NM_BOOT_ID=$R/boot_id NM_GUARD_FG_WAIT=0 NM_PSTORE=$R/pstore

fails=0
check() { if [ "$2" = "$3" ]; then echo "  ok: $1"; else echo "  FAIL: $1: got '$2', want '$3'"; fails=$((fails + 1)); fi; }
n() { chroot "$R" /nomount guard "$@" 2>&1; }
module() { mkdir -p "$NM_MODULES/$1"; printf 'id=%s\nname=%s\nversionCode=%s\n' "$1" "${3:-$1}" "$2" > "$NM_MODULES/$1/module.prop"; }
boots=0
boot() { boots=$((boots + 1)); echo "boot-$boots" > "$NM_BOOT_ID"; nm_guard_bump test; }
good() { boot; nm_lastgood_write; rm -f "$NMDIR/bootcount" "$NMDIR/probation"; }
# phone <what changes after the good boot>: a good boot, the change, then boots that fail.
phone() {
	rm -rf "$NMDIR" "$NM_MODULES" "$R/data/adb/modules_update"; mkdir -p "$NMDIR"
	module meta-nomount 1; echo version=v1 >> "$MODDIR/module.prop"; module old 5 "Old one"; good
	eval "$1"
	boot; boot; boot
}
state() { echo "$([ -e "$NMDIR/disabled" ] && echo parked || echo armed) $([ -e "$NM_MODULES/$1/disable" ] && echo off || echo on)"; }
none() { n suspects | cut -f1,2 | tr '\t' ' '; }

echo "which modules are named"
phone 'module fresh 1 "Fresh one"'
check "a new one" "$(n suspects)" "$(printf 'suspect\tfresh\tnew\t0\tFresh one')"
phone 'module fresh 1; module old 6 "Old one"'
check "two that changed" "$(n suspects | cut -f2,3 | tr '\t\n' ' ;')" "fresh new;old 5 -> 6;"
mkdir -p "$R/data/adb/modules_update/old"
check "  and which has an update waiting" "$(n suspects | cut -f2,4 | tr '\t\n' ' ;')" "fresh 0;old 1;"
phone 'module fresh 1; touch "$NM_MODULES/fresh/disable"'
check "one that was already off is not" "$(none)" "none nothing"
phone 'module fresh 1'; touch "$NM_MODULES/fresh/disable"
check "  nor one turned off since" "$(none)" "none off"
phone ':'
check "nothing changed" "$(none)" "none nothing"
phone 'module fresh 1; sed -i s/^version=v1/version=v2/ "$MODDIR/module.prop"'
check "the Suite changed too" "$(none)" "none suite"
phone 'module fresh 1; rm "$NMDIR/lastgood"'
check "no good boot on record" "$(none)" "none no-good-boot"
mkdir "$NM_PSTORE"
crash() {
	printf '%s\n' '[ 1.0] nomount: ready' '[ 9.0] Internal error: Oops: 96000004' \
		'[ 9.1] Modules linked in: nomount(O) other(O)' "$1" '[ 9.3] Kernel panic - not syncing' > "$NM_PSTORE/console-ramoops-0"
	phone 'module fresh 1'
}
crash '[ 9.2] pc : other_init+0x10/0x20 [other]'
check "the kernel crashed in some module" "$(n suspects | cut -f2)" "fresh"
crash '[ 9.2] pc : nm_redirect_path+0x10/0x20'
check "  in our engine" "$(none)" "none crash"
crash '[ 9.2]  init_module+0x10/0x20 [nomount]'
check "  in our engine module" "$(none)" "none crash"
rm -r "$NM_PSTORE"
phone 'module fresh 1'; echo "paused boot=x" > "$NMDIR/disabled"
check "paused, not parked" "$(none)" "none paused"
phone 'module fresh 1'; rm "$NMDIR/disabled"
check "not parked" "$(none)" "none running"

echo "turning one off"
phone 'module fresh 1 "Fresh one"; module old 6'
echo used > "$NMDIR/guard.done"
n rearm --turn-off fresh > "$R/log"
check "it is off and the guard is armed" "$(state fresh)" "armed off"
check "  what the last streak noted is gone" "$([ -e "$NMDIR/guard.done" ] && echo left)" ""
check "  the other one is not touched" "$(state old)" "armed on"
check "  the record says which" "$(grep '^turned_off=' "$NMDIR/incident.prev")" "turned_off=fresh"
check "  and so does the answer" "$(grep -c '^ok: Fresh one is off' "$R/log")" 1
boot; boot
check "  one more failed boot parks it again" "$(state fresh)" "parked off"
check "    and the other one is named now" "$(n suspects | cut -f2)" "old"
for id in stock ../old ../../modules/old meta-nomount . "" old/; do
	phone 'module fresh 1; module stock 1; rm "$NMDIR/lastgood"; rm -r "$NM_MODULES/fresh"; good; module fresh 1'
	n rearm --turn-off "$id" > /dev/null
	check "'$id' is refused" "$? $(state fresh) $(find "$R/data" -name disable | wc -l)" "1 parked on 0"
done

echo "when it cannot be done"
phone 'module fresh 1'
mount --bind "$NM_MODULES/fresh" "$NM_MODULES/fresh"; mount -o remount,bind,ro "$NM_MODULES/fresh"
n rearm --turn-off fresh > "$R/log"
check "the module cannot be turned off: the guard stays parked" "$? $(state fresh)" "1 parked on"
check "  and the record stays" "$(n suspects | cut -f2)" "fresh"
umount "$NM_MODULES/fresh"
touch "$R/busy"; mount --bind "$R/busy" "$NMDIR/disabled"
n rearm --turn-off fresh > "$R/log"
check "the guard cannot be re-armed: the module stays on" "$? $(state fresh)" "1 parked on"
check "  and it can be tried again" "$(n suspects | cut -f2)" "fresh"
umount "$NMDIR/disabled"; n rearm --turn-off fresh > /dev/null
check "  which then works" "$? $(state fresh)" "0 armed off"
phone 'module fresh 1'
mount --bind "$R/busy" "$NMDIR/bootcount"
n rearm --turn-off fresh > /dev/null
check "the boot counter cannot be cleared: still parked, still on" "$? $(state fresh)" "1 parked on"
umount "$NMDIR/bootcount"
mv "$NMDIR/incident.log" "$NMDIR/incident.prev"; mount --bind "$R/busy" "$NMDIR/disabled"
n rearm > /dev/null
check "an older record is not brought back" "$? $(none)" "1 none no-record"
umount "$NMDIR/disabled"
phone 'module fresh 1'; ln -s /nowhere "$NM_MODULES/fresh/disable"
n rearm --turn-off fresh > /dev/null
check "a broken link in place of the flag is not taken for off" "$? $(state fresh)" "1 parked on"
phone 'module fresh 1; module old 6'
n rearm --turn-off fresh > /dev/null & n rearm --turn-off old > /dev/null; wait $!
check "two at once: only one is turned off" "$(find "$NM_MODULES" -name disable | wc -l)" 1

[ "$fails" = 0 ] && echo "bootloop: ok" || echo "bootloop: $fails failed"
[ "$fails" = 0 ]
