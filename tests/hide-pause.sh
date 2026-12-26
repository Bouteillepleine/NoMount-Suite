#!/bin/bash
# `uid pause`: a hidden app is shown until the reboot, and every pass in between leaves it
# shown. The real binary in a throwaway root, with a stand-in for nm.
#   bash tests/hide-pause.sh [nomount binary]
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
mkdir -p "$R"/usr "$R"/proc "$R"/dev "$R"/tmp "$R"/data/system
mount --rbind /usr "$R/usr"; mount --rbind /proc "$R/proc"; mount --rbind /dev "$R/dev"
for l in bin lib lib64 sbin; do ln -s "usr/$l" "$R/$l"; done
cp "$2" "$R/nomount"
N=$R/data/adb/nomount
mkdir -p "$N" "$R/data/adb/modules"
echo boot-1 > "$R/boot"; mount --bind "$R/boot" "$R/proc/sys/kernel/random/boot_id"
for a in com.bank:10201 com.shared:10201 org.x.detector:10203 net.plain:10204; do
	echo "${a%:*} ${a#*:} 0 /data/user/0/${a%:*} default none 0 1 1 @null"
done > "$R/data/system/packages.list"
cat > "$R/nm" <<'E2'
#!/bin/sh
# The engine's hide table is the file /engine.
touch /engine
case "$1 ${2:-}" in
	"l u") cat /engine ;;
	block*) [ -e /refuse ] && exit 1; grep -qx "$2" /engine || echo "$2" >> /engine ;;
	unblock*) [ -e /refuse ] && exit 1; grep -vx "$2" /engine > /engine.n; mv /engine.n /engine ;;
	v*) echo 1.36.17 ;;
esac
E2
chmod +x "$R/nm"

fails=0 n=0
nmt() { chroot "$R" /usr/bin/env -i PATH=/usr/bin NM_BIN=/nm /nomount "$@" 2>&1; }
live() { sort "$R/engine" | tr '\n' ' '; }
check() { n=$((n + 1)); if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got '$2', want '$3'"; fails=$((fails + 1)); fi; }
has() { check "$1" "$(printf '%s\n' "$2" | grep -c -- "$3")" 1; }

nmt uid block com.bank >/dev/null; nmt uid block '*.detector' >/dev/null
check "both apps are hidden" "$(live)" "10201 10203 "
before=$(cat "$N/uidhide")

out=$(nmt uid pause com.bank); check "pause succeeds" "$?" 0
check "  the app is shown, the other stays hidden" "$(live)" "10203 "
check "  the hide list is unchanged" "$(cat "$N/uidhide")" "$before"
has "  uid list says so" "$(nmt uid list)" "^com.bank	uid 10201 · shown until reboot"
out=$(nmt uid apply)
check "a re-apply leaves it shown" "$(live)" "10203 "
: > "$R/engine"; nmt uid apply --early >/dev/null
check "  so does a rebuild" "$(live)" "10203 "
nmt uid block net.plain >/dev/null
check "  hiding another app does not end it" "$(live)" "10203 10204 "
out=$(nmt check); has "  check notes it" "$out" "hidden app shown until reboot"
check "  and does not call it unapplied" "$(printf '%s\n' "$out" | grep -c 'hidden apps not applied')" 0
nmt config export /cfg >/dev/null
check "  the backup holds the hide list" "$(grep -cx 'com.bank' "$R/cfg")" 1
check "  a backup does not carry it" "$(grep -c 'uidpaused\|shown' "$R/cfg")" 0

nmt uid pause org.x.detector >/dev/null
check "an app a pattern hides can be paused" "$(live)" "10204 "
nmt uid resume org.x.detector >/dev/null
check "  and resumed" "$(live)" "10203 10204 "
check "  without a new entry" "$(grep -c 'org.x.detector' "$N/uidhide")" 0

echo boot-2 > "$R/boot"; : > "$R/engine"; nmt uid apply --early >/dev/null
check "a reboot hides it again" "$(live)" "10201 10203 10204 "

nmt uid pause com.shared >/dev/null
check "a shared app ID is shown as one" "$(live)" "10203 10204 "
nmt uid block com.bank >/dev/null
check "hiding it by hand ends the pause" "$(live)" "10201 10203 10204 "

nmt uid pause net.plain >/dev/null; nmt uid unblock net.plain >/dev/null; nmt uid block net.plain >/dev/null
check "a removed and re-added app is hidden" "$(live)" "10201 10203 10204 "
nmt uid pause org.x.detector >/dev/null; nmt uid unblock '*.detector' >/dev/null
check "removing the pattern ends the pause too" "$([ -e "$N/uidpaused" ] && echo left)" ""

# com.bank moves into a paused app ID: its old one must not stay hidden.
nmt uid pause net.plain >/dev/null; cp "$R/data/system/packages.list" "$R/keep"
sed -i 's/^com.bank 10201/com.bank 10204/' "$R/data/system/packages.list"; nmt uid apply >/dev/null
check "an app that moves into a paused app ID frees its old one" "$(live)" ""
cp "$R/keep" "$R/data/system/packages.list"; nmt uid resume net.plain >/dev/null

touch "$R/refuse"; nmt uid pause com.bank >/dev/null; check "an engine that refuses fails the pause" "$?" 1; rm "$R/refuse"
check "  and leaves no mark" "$([ -e "$N/uidpaused" ] && echo left)" ""
nmt uid pause com.bank >/dev/null; touch "$R/refuse"
nmt uid resume com.bank >/dev/null; check "an engine that refuses fails the resume" "$?" 1
rm "$R/refuse"; nmt uid resume com.bank >/dev/null
check "  and a second try hides it" "$(live)" "10201 10204 "
nmt uid resume org.x.detector >/dev/null; check "resume fails for an app nothing hides" "$?" 1
sed -i /10201/d "$R/engine"; touch "$R/refuse"; nmt uid resume com.bank >/dev/null; rm "$R/refuse"
check "a refused resume does not pause an app that was not paused" "$([ -e "$N/uidpaused" ] && echo left)" ""
nmt uid resume com.bank >/dev/null
check "resume hides a saved app that is not hidden, paused or not" "$(live)" "10201 10204 "
echo 10203 >> "$R/engine"; nmt uid pause org.x.detector >/dev/null
check "an app that is hidden but not saved cannot be paused" "$?" 1
sed -i /10203/d "$R/engine"
nmt uid pause org.x.detector >/dev/null; check "an app that is not hidden cannot be paused" "$?" 1
nmt uid pause no.such.app >/dev/null; check "nor one that is not installed" "$?" 1

umount "$R/proc/sys/kernel/random/boot_id" 2>/dev/null
echo; echo "$((n - fails)) passed, $fails failed"
[ "$fails" -eq 0 ]
