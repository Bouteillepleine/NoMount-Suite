#!/bin/bash
# Two modules supply /system/etc/hosts: "ads" ships the file, "own" bind-mounts its copy.
# Runs whole boots in a throwaway root, with the real binary and a stand-in for nm.
#   bash tests/same-file.sh [nomount binary]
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
mkdir -p "$R"/usr "$R"/proc "$R"/dev "$R"/tmp "$R"/data "$R"/system/etc
mount -t ramfs d "$R/data" # a tmpfs would count as foreign
M=$R/data/adb/modules N=$R/data/adb/nomount
mkdir -p "$N" "$M/ads/system/etc" "$M/own" "$M/other"
mount --rbind /usr "$R/usr"; mount --rbind /proc "$R/proc"; mount --rbind /dev "$R/dev"
for l in bin lib lib64 sbin; do ln -s "usr/$l" "$R/$l"; done
cp "$2" "$R/nomount"
for f in hosts other; do echo stock > "$R/system/etc/$f"; done
echo ads > "$M/ads/system/etc/hosts"; echo own > "$M/own/hosts"; echo other > "$M/other/f"
cat > "$R/nm" <<'S'
#!/bin/bash
T=/tmp/rules; touch $T; echo "$*" >> /tmp/calls
drop() { grep -v "^$1 " $T > $T.n; mv $T.n $T; }
case "$1" in
v) cat /tmp/label ;;
list) [ -e /tmp/vanish ] && ! grep -q " /system/etc/hosts " /proc/self/mountinfo && { drop /system/etc/hosts; rm /tmp/vanish; }
	cat $T ;;
clear) : > $T ;;
add) shift; P=; [ "${1:-}" = --public ] && { P=" (public)"; shift; }
	while [ $# -ge 2 ]; do
		# As the engine: the source has to be there, and what it is now is what gets served.
		[ ! -e /tmp/serve ] || { mkdir -p "${1%/*}"; cat "$2" > "$1.n" && mv "$1.n" "$1"; } || exit 1
		drop "$1"; echo "$1 -> $2$P" >> $T; shift 2; done ;;
del) drop "$2" ;;
rule) # rule add|del [--public] --uid-range R --uid-excluded LIST target [source]
	P=; [ "$3" = --public ] && { P=" (public)"; set -- "$1" "$2" "${@:4}"; }
	[ -e /tmp/addfails ] && [ "$2" = add ] && { rm /tmp/addfails; echo busy >&2; exit 1; }
	[ -e /tmp/delfails ] && [ "$2" = del ] && { read -r k < /tmp/delfails; [ "$k" = 1 ] && rm /tmp/delfails; echo busy >&2; exit 1; }
	drop "$7"; [ "$2" = add ] && echo "$7 -> $8$P [SCOPE: 0-4294967295] [DENY: $6]" >> $T; : ;;
esac
S
chmod +x "$R/nm"; echo "36 1.36.18" > "$R/tmp/label"
A=/data/app/x/base.apk

fails=0
check() { if [ "$2" = "$3" ]; then echo "  ok: $1"; else echo "  FAIL: $1: got '$2', want '$3'"; fails=$((fails + 1)); fi; }
n() { NM_BIN=/nm chroot "$R" /nomount "$@" 2>&1; }
down() { while umount "$R/system/etc/$1" 2>/dev/null; do :; done; }
appdown() { while umount "$R$A" 2>/dev/null; do :; done; }
binds() { mount --bind "$M/own/hosts" "$R/system/etc/hosts"; mount --bind "$M/other/f" "$R/system/etc/other"
	[ ! -e "$R$A" ] || mount --bind "$M/own/a.apk" "$R$A"; }
boot() {
	down hosts; down other; appdown; : > "$R/tmp/rules"
	n mount > "$R/tmp/log"; n absorb --early --auto >> "$R/tmp/log"
	binds
	{ n reload; n absorb --auto; } >> "$R/tmp/log"; FIRST=$(rule)
	n reload > "$R/tmp/late"; n absorb --auto --late >> "$R/tmp/late"
}
rule() { sed -n 's,^/system/etc/hosts -> /data/adb/modules/,,p' "$R/tmp/rules"; }
mounted() { grep -c " $R/system/etc/$1 " /proc/self/mountinfo; }
rows() { grep -c "^/system/etc/$1	" "$N/absorbed.list" 2>/dev/null; }
unused() { grep -c '^unused /system/etc/hosts .*(ads ships this file, so the one from own is not used)' "$1"; }
state() { echo "$(rule) mounts=$(mounted hosts) rows=$(rows hosts)"; }
ADS="ads/system/etc/hosts mounts=0 rows=0"

echo "both modules on"
boot
check "the shipped file serves from the first pass" "$FIRST" "ads/system/etc/hosts"
check "  and after the late passes" "$(state)" "$ADS"
check "  the late reload changes nothing" "$(grep -c '+0 ~0 -0 rules' "$R/tmp/late")" 1
check "  the pass names both modules" "$(unused "$R/tmp/log")" 1
check "  the module list does not claim it" "$(n module list | grep -c '^own	')" 0
check "another module's mount is still taken over" "$(mounted other) $(rows other)" "0 1"

echo "scan, and a bind that turns up later"
binds
n absorb --dry-run > "$R/tmp/scan"
check "Scan says the same" "$(unused "$R/tmp/scan")" 1
check "  and changes nothing" "$(mounted hosts)" 1
n absorb >/dev/null
check "Take over drops it" "$(state)" "$ADS"

echo "a stock file as long as the shipped one"
# again <what the path reads as once the mount is gone>: how often the rule is put back.
again() {
	echo "$1" > "$R/system/etc/hosts"; mount --bind "$M/own/hosts" "$R/system/etc/hosts"
	: > "$R/tmp/calls"; n absorb > /dev/null
	echo "$(state) add=$(grep -c '^add .*/system/etc/hosts ' "$R/tmp/calls")"
}
check "the stock bytes show: the rule is put back" "$(again 123)" "$ADS add=1"
check "the shipped bytes show: it is left alone" "$(again ads)" "$ADS add=0"
scoped() { echo "/system/etc/hosts -> /data/adb/modules/ads/system/etc/hosts [SCOPE: 0-4294967295] [DENY: 10123]" > "$R/tmp/rules"; }
scoped; again 123 > /dev/null
check "a rule's own exclusions survive that" "$(rule)" "ads/system/etc/hosts [SCOPE: 0-4294967295] [DENY: 10123]"
check "  and it was put back" "$(grep -c '^rule add ' "$R/tmp/calls")" 1
scoped; : > "$R/tmp/addfails"; again 123 > /dev/null
check "  also when the first try fails" "$(rule)" "ads/system/etc/hosts [SCOPE: 0-4294967295] [DENY: 10123]"
scoped; echo 1 > "$R/tmp/delfails"; again 123 > /dev/null
check "  or the first delete" "$(rule) add=$(grep -c '^rule add ' "$R/tmp/calls")" "ads/system/etc/hosts [SCOPE: 0-4294967295] [DENY: 10123] add=1"
scoped; echo all > "$R/tmp/delfails"; echo 123 > "$R/system/etc/hosts"; mount --bind "$M/own/hosts" "$R/system/etc/hosts"
: > "$R/tmp/calls"; n absorb > "$R/tmp/log"; rm "$R/tmp/delfails"
check "  a rule that cannot be deleted stays, and that is reported" \
	"$(rule) add=$(grep -c '^rule add ' "$R/tmp/calls") $(grep -c '1 failed' "$R/tmp/log")" "ads/system/etc/hosts [SCOPE: 0-4294967295] [DENY: 10123] add=0 1"
scoped; again ads > /dev/null
check "  and it is put back even when the shipped bytes show" "$(rule) add=$(grep -c '^rule add ' "$R/tmp/calls")" \
	"ads/system/etc/hosts [SCOPE: 0-4294967295] [DENY: 10123] add=1"
scoped; sed -i 's,/hosts \[,/hosts (public) [,' "$R/tmp/rules"; again 123 > /dev/null
check "  a public one stays public" "$(rule)" "ads/system/etc/hosts (public) [SCOPE: 0-4294967295] [DENY: 10123]"
scoped; : > "$R/tmp/vanish"; echo 123 > "$R/system/etc/hosts"; mount --bind "$M/own/hosts" "$R/system/etc/hosts"
n absorb > "$R/tmp/log"; rm -f "$R/tmp/vanish"
check "  one that is gone by then is not added without them" "$(rule)" ""
check "    and that is reported" "$(grep -c 'its rule is gone' "$R/tmp/log") $(grep -c '1 failed' "$R/tmp/log")" "1 1"
PART="/system/etc/hosts -> /data/adb/modules/ads/system/etc/hosts [SCOPE: 0-10500]"
echo "$PART" > "$R/tmp/rules"; echo 123 > "$R/system/etc/hosts"; mount --bind "$M/own/hosts" "$R/system/etc/hosts"
n absorb > "$R/tmp/log"
check "a rule for some uids only is left alone" "$(grep "^/system/etc/hosts " "$R/tmp/rules")" "$PART"
check "  and that is reported" "$(grep -c 'covers only some uids' "$R/tmp/log") $(grep -c '1 failed' "$R/tmp/log")" "1 1"
echo "/system/etc/hosts -> /data/adb/modules/ads/system/etc/hosts" > "$R/tmp/rules"
rm "$M/ads/system/etc/hosts"; mkfifo "$M/ads/system/etc/hosts"; mount --bind "$M/own/hosts" "$R/system/etc/hosts"
NM_BIN=/nm timeout 10 chroot "$R" /nomount absorb > /dev/null 2>&1
check "a shipped file that became a pipe does not block" "$([ $? = 124 ] && echo blocked) $(mounted hosts)" " 0"
rm "$M/ads/system/etc/hosts"; echo ads > "$M/ads/system/etc/hosts"

echo "an app's APK that another tool also serves"
mkdir -p "$R/data/app/x"; echo 1234567 > "$R$A"; echo patched > "$M/own/a.apk"
RULE="$A -> /data/adb/modules/own/a.apk [SCOPE: 0-4294967295] [DENY: 10123]"
echo "$RULE" > "$R/tmp/rules"; mount --bind "$M/own/a.apk" "$R$A"
n absorb > "$R/tmp/log"
check "the mount goes, that tool's exclusions stay" "$(grep -c " $R$A " /proc/self/mountinfo) $(grep "^$A " "$R/tmp/rules")" "0 $RULE"

echo "an app's APK on an engine that damages /data when the app is updated"
app() { echo "mounts=$(grep -c " $R$A " /proc/self/mountinfo) rule=$(grep -c "^$A " "$R/tmp/rules") row=$(grep -c "^$A	" "$N/absorbed.list")"; }
said() { echo "$(grep -c "^skipping $A (left as a normal mount on purpose: .*could damage /data\." "$1") $(grep -c "LEAK $A" "$1")"; }
boot
check "engine 1.36.18 takes it over" "$(app)" "mounts=0 rule=1 row=1"
echo "36 1.36.17" > "$R/tmp/label"
{ n reload; n absorb --auto; } > /dev/null
check "a rule that is already there stays until the reboot" "$(app)" "mounts=0 rule=1 row=1"
mount --bind "$M/own/a.apk" "$R$A"; n absorb > /dev/null
check "  and a mount on top of it stays too" "$(app)" "mounts=1 rule=1 row=1"
for l in "36 1.36.17" "36 1.36.9" "36"; do
	echo "36 1.36.18" > "$R/tmp/label"; boot
	echo "$l" > "$R/tmp/label"; boot
	check "engine '$l': the mount is left after a reboot" "$(app)" "mounts=1 rule=0 row=0"
	check "  and the pass says why" "$(said "$R/tmp/log")" "1 0"
	n absorb --dry-run > "$R/tmp/scan"
	check "  Scan too" "$(said "$R/tmp/scan") $(grep -c "^would absorb $A" "$R/tmp/scan")" "1 0 0"
done
echo "36 1.37" > "$R/tmp/label"; boot
check "a newer engine takes it over again" "$(app)" "mounts=0 rule=1 row=1"
echo "36 1.36.18" > "$R/tmp/label"; appdown
rm -r "$R/data/app"; sed -i "\,^$A	,d" "$N/absorbed.list"
n reload > /dev/null; echo "/system/etc/hosts -> /data/adb/modules/ads/system/etc/hosts" > "$R/tmp/rules"
echo stock > "$R/system/etc/hosts"

echo "the module binds the very file it ships"
mount --bind "$M/ads/system/etc/hosts" "$R/system/etc/hosts"
n absorb > "$R/tmp/log"
check "no conflict is reported" "$(grep -c '^unused' "$R/tmp/log")" 0
check "  and the bind goes" "$(state)" "$ADS"

# The mounted copy is what that module wants, so it is served for the rest of the boot.
kept() {
	WANT="${2#"$R/data/adb/modules/"}"; WANT="${WANT#"$R"}"
	mount --bind "$2" "$R/system/etc/hosts"
	n absorb > "$R/tmp/log"
	check "$1 is taken over" "$(sed -n 's,^/system/etc/hosts -> ,,p' "$R/tmp/rules") mounts=$(mounted hosts) rows=$(rows hosts)" \
		"${2#"$R"} mounts=0 rows=1"
	check "  with no conflict reported" "$(grep -c '^unused' "$R/tmp/log")" 0
	n absorb > /dev/null
	check "  and its row stays" "$(rows hosts)" 1
	n check > "$R/tmp/log"
	check "  and nothing asks for a reload" "$(grep -c 'live rule disagrees' "$R/tmp/log")" 0
	n reload > "$R/tmp/log"; n absorb >> "$R/tmp/log"
	check "  also after a reload, which leaves it" "$(served) mounts=$(mounted hosts) rows=$(rows hosts) $(grep -c '+0 ~0 -0 rules' "$R/tmp/log")" \
		"$WANT mounts=0 rows=1 1"
	boot
	check "  the next boot serves the shipped file until the module mounts again" "$(served)" "ads/system/etc/hosts"
	mount --bind "$2" "$R/system/etc/hosts"; n absorb --auto > /dev/null
	{ n reload; n absorb --auto --late; } > /dev/null
	check "  and then the mounted one" "$(served) mounts=$(mounted hosts)" "$WANT mounts=0"
	echo newest > "$2.new"; mv "$2.new" "$2"; n reload > "$R/tmp/log"
	check "  a new version of it is picked up by a reload" "$(served) $(grep -c '+0 ~1 -0 rules' "$R/tmp/log")" "$WANT 1"
	rm "$2"; n reload > /dev/null
	check "  and without it the shipped file is back" "$(served)" "ads/system/etc/hosts"
	sed -i '/^\/system\/etc\/hosts/d' "$N/absorbed.list"
}
served() { sed -n 's,^/system/etc/hosts -> ,,p' "$R/tmp/rules" | sed 's,^/data/adb/modules/,,'; }
echo "not two modules"
mkdir -p "$M/ads/new" "$R/data/adb/ads"
echo newer > "$M/ads/new/hosts"; echo newer > "$R/data/adb/ads/hosts"
kept "a second copy from the same module" "$M/ads/new/hosts"
kept "a copy from outside the module folders" "$R/data/adb/ads/hosts"

echo "a mount only another process sees"
# zyg <mounts...>: a process named zygote64, in its own namespace, with these stacked on hosts.
# A folder goes over /system/etc instead.
zyg() {
	unshare -m bash -c 'cd "$1" && shift && mkdir -p old && pivot_root . old && umount -l /old || exit 1
		for s; do t=/system/etc/hosts; [ -d "$s" ] && t=/system/etc; mount --bind "$s" $t || exit 1; done
		echo up > /tmp/zyg; exec -a zygote64 sleep 60' _ "$R" "$@" & Z=$!
	for _ in $(seq 50); do [ -s "$R/tmp/zyg" ] && break; sleep 0.1; done; rm -f "$R/tmp/zyg"
}
seen() { grep ' /system/etc/hosts ' "/proc/$Z/mountinfo" | awk '{print $4}' | tr '\n' ' '; }
mkdir -p "$R/data/local/tmp"; echo tool > "$R/data/local/tmp/hosts"
boot
OWNB=/data/adb/modules/own/hosts TOOL=/data/local/tmp/hosts
zyg $OWNB
check "it is there" "$(seen)" "/adb/modules/own/hosts "
check "Scan offers to drop it" "$(n absorb --dry-run | grep -c 'would drop redundant mount /system/etc/hosts in zygote64')" 1
check "  and leaves it" "$(seen)" "/adb/modules/own/hosts "
n absorb > /dev/null
check "Take over drops it" "$(seen)" ""
kill $Z; wait $Z 2>/dev/null
zyg $OWNB $TOOL
check "Scan does not offer one under another tool's mount" "$(n absorb --dry-run | grep -c 'would drop')" 0
n absorb > /dev/null
check "  and Take over touches neither" "$(seen)" "/adb/modules/own/hosts /local/tmp/hosts "
kill $Z; wait $Z 2>/dev/null

mkdir -p "$R/data/local/tmp/etc"; echo theirs > "$R/data/local/tmp/etc/hosts"
zyg /data/local/tmp/etc $OWNB
check "Scan does not offer one inside another tool's folder" "$(n absorb --dry-run | grep -c 'would drop')" 0
n absorb > /dev/null
check "  and Take over leaves it" "$(seen)" "/adb/modules/own/hosts "
kill $Z; wait $Z 2>/dev/null

echo "a record from an older version"
printf '/system/etc/hosts\t/data/adb/modules/own/hosts\n' >> "$N/absorbed.list"
boot
check "the row is dropped" "$(state)" "$ADS"

echo "the user's choices come first"
n module leave own >/dev/null; boot
check "Leave its mounts alone keeps the mount" "$(state)" "ads/system/etc/hosts mounts=1 rows=0"
n module unleave own >/dev/null; n module takeover off >/dev/null; boot
check "the switch off keeps the mount" "$(state)" "ads/system/etc/hosts mounts=1 rows=0"
n module takeover on >/dev/null

echo "the module that ships the file is not serving"
OWN="own/hosts mounts=0 rows=1"
n module skip ads >/dev/null; boot
check "Don't serve: the other mount is taken over" "$(state)" "$OWN"
n module unskip ads >/dev/null; boot
check "  and served again: the shipped file is back" "$(state)" "$ADS"
touch "$M/ads/disable"; boot
check "disabled: the other mount is taken over" "$(state)" "$OWN"
rm -r "$M/ads"; boot
check "removed: the other mount is taken over" "$(state)" "$OWN"

echo "a module's link to a file it adds as well"
down hosts; down other; rm -r "$M"; L=$M/app/system
mkdir -p "$L/app/X/lib" "$L/lib64" "$L/etc/newdir"; : > "$R/tmp/serve"
echo new > "$L/lib64/new.so"; echo patched > "$L/lib64/old.so"; echo f > "$L/etc/newdir/f"
ln -s /system/lib64/new.so "$L/app/X/lib/new.so"; ln -s /system/lib64/old.so "$L/app/X/lib/old.so"
ln -s /system/app/X/lib/new.so "$L/app/X/lib/a.so"
stock() { rm -rf "$R/system/app" "$R/system/lib64" "$R/system/etc/newdir"; mkdir -p "$R/system/lib64"; echo stock > "$R/system/lib64/old.so"; : > "$R/tmp/rules"; }
links() { for f in new old a; do cat "$R/system/app/X/lib/$f.so" 2>/dev/null || echo none; done | tr '\n' ' '; }
stock; n plan > "$R/tmp/log"
check "the plan does not call it unservable" "$(grep -c UNSERVABLE "$R/tmp/log")" 0
n mount > "$R/tmp/log"; check "the boot pass serves it, with the module's own file" "rc=$? $(links)" "rc=0 new patched new "
n reload > "$R/tmp/log"; check "  and a reload has nothing left to add" "$(grep -c '+0 ~0 -0 rules.* 0 failed' "$R/tmp/log")" 1
echo newer > "$L/lib64/n"; mv "$L/lib64/n" "$L/lib64/old.so"; n reload > /dev/null
check "  a new version of the file reaches the link too" "$(links)" "new newer new "
stock; touch "$M/app/disable"; n mount > /dev/null; rm "$M/app/disable"
n reload > "$R/tmp/log"; check "turned on without a reboot: the first reload serves it" "rc=$? $(links)" "rc=0 new newer new "
ln -s /system/lib64/gone.so "$L/app/X/lib/gone.so"; ln -s /system/etc/newdir "$L/app/X/lib/dir"
stock; n mount > "$R/tmp/log"; check "a link to nothing still fails" "rc=$? $(grep -c 'module file missing: .*/gone.so' "$R/tmp/log")" "rc=3 1"
check "  and one to a folder the module adds is left out" "$(grep -c "skipping .*/dir - it is a symlink to a directory" "$R/tmp/log") $(grep -c '^/system/app/X/lib/dir ' "$R/tmp/rules")" "1 0"

echo "Android's parse of a replaced system app"
rm -r "$M" "$R/tmp/serve"; rm -f "$N/apkstate.list"; SUITE=$M/meta-nomount C=$R/data/system/package_cache/1
mkdir -p "$M/cam/system/app/Cam" "$R/system/app/Cam" "$SUITE/bin/arm64-v8a" "$R/tmp/bin"
echo stock > "$R/system/app/Cam/Cam.apk"; echo patched > "$M/cam/system/app/Cam/Cam.apk"
cp "$HERE/module/lib.sh" "$HERE/module/metamount.sh" "$HERE/module/uninstall.sh" "$SUITE/"
cp "$R/nomount" "$R/nm" "$SUITE/bin/arm64-v8a/"
for c in sync ksud getprop; do printf '#!/bin/sh\n' > "$R/tmp/bin/$c"; chmod +x "$R/tmp/bin/$c"; done
script() { : > "$R/tmp/rules"; PATH=/tmp/bin:$PATH chroot "$R" /bin/dash "/data/adb/modules/meta-nomount/$1" > "$R/tmp/log" 2>&1; }
parsed() { mkdir -p "$C"; : > "$C/Cam-16--1"; : > "$C/Other-16--1"; }
cached() { ls "$C" 2>/dev/null | tr '\n' ' '; }
ALL="Cam-16--1 Other-16--1 "
parsed; script metamount.sh
check "the first boot drops the stock one" "$(cached)" "Other-16--1 "
parsed; script metamount.sh
check "  the next boot keeps what Android made of the module's" "$(cached)" "$ALL"
rm "$N/apkstate.list"; n reload > /dev/null
check "  as does a reload that lost its record" "$(cached)" "$ALL"
touch "$N/disabled"; script metamount.sh
check "a parked boot drops them" "$(cached) $(wc -c < "$N/apkstate.list")" " 0"
parsed; script metamount.sh
check "  once" "$(cached)" "$ALL"
parsed; echo x > "$N/apkstate.list"; cp "$HERE/module/post-fs-data.sh" "$SUITE/"; script post-fs-data.sh
check "  on Magisk too" "$(cached) $(wc -c < "$N/apkstate.list")" " 0"
printf '#!/bin/sh\nexit 1\n' > "$R/tmp/bin/rm"; chmod +x "$R/tmp/bin/rm"
for s in metamount post-fs-data; do
	echo x > "$N/apkstate.list"; script $s.sh
	check "  and tries again next boot when that fails ($s)" "$(cat "$N/apkstate.list")" x
done
rm "$R/tmp/bin/rm"
rm "$N/disabled"; parsed; script metamount.sh
check "  and the boot after that the stock one again" "$(cached)" "Other-16--1 "
parsed; script uninstall.sh
check "removing the Suite drops them" "$(cached)$([ -e "$N" ] && echo left)" ""
mkdir -p "$N"; parsed; script uninstall.sh
check "  but not when it served no system app" "$(cached)" "$ALL"

[ "$fails" = 0 ] && echo "same file: ok" || echo "same file: $fails failed"
[ "$fails" = 0 ]
