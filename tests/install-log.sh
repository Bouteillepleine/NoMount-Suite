#!/bin/bash
# The installer and the boot scripts on a throwaway phone: what the install log says, when
# FinaSU sees bin/nm, and what a boot without an engine or a mount pass leaves for the user.
# The module tree is the real one; nm, nomount, ksud and the kernel are stand-ins. The zip
# itself, the action button and Magisk are tests/install-boot.sh's.
#   bash tests/install-log.sh [busybox]
# With a busybox the phone's scripts run under its sh and applets, else under sh.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
if [ "${1:-}" != --inside ]; then
	for ns in "unshare -rm" "sudo -n unshare -m"; do
		$ns true 2>/dev/null && exec $ns bash "$0" --inside "${1:-}"
	done
	echo "FAIL: no way to make a mount namespace here"
	exit 1
fi

R=$(mktemp -d) && [ -d "$R" ] || exit 1
mount --make-rprivate / 2>/dev/null
mount -t tmpfs t "$R" || exit 1
mkdir -p "$R"/usr "$R"/proc "$R"/dev "$R"/tmp "$R"/stub "$R"/zip/bin/arm64-v8a "$R"/zip/lkm "$R"/data "$R"/sys "$R"/sdcard/Android "$R"/bb
mount --rbind /usr "$R/usr"; mount --rbind /proc "$R/proc"; mount --rbind /dev "$R/dev"
for l in bin lib lib64 sbin; do ln -s "usr/$l" "$R/$l"; done
echo none > "$R/boot"; mount --bind "$R/boot" "$R/proc/sys/kernel/random/boot_id"

SH="sh"
if [ -n "${2:-}" ]; then
	cp "$2" "$R/busybox" && chmod 755 "$R/busybox"; SH="/busybox sh"
	for a in $("$R/busybox" --list); do ln -s /busybox "$R/bb/$a"; done
fi
echo "scripts under $SH"

stub() { cat > "$R/stub/$1"; chmod 755 "$R/stub/$1"; }
for c in sync dmesg rmmod chcon; do stub "$c" <<<'#!/bin/sh'; done
stub uname <<'S'
#!/bin/sh
[ "$1" = -r ] && cat /kernel || echo Linux
S
stub getprop <<'S'
#!/bin/sh
case "$1" in
	ro.product.cpu.abi) echo arm64-v8a ;;
	sys.boot_completed) cat /booted ;;
	sys.system_server.start_count) echo 1 ;;
esac
S
# Takes only the module of the KMI in /loads.
stub insmod <<'S'
#!/bin/sh
tr '\0' '\n' < "$1" | grep -qxF "for=$(cat /loads)" && { echo up > /engine; exit 0; }
echo "insmod: $1: Exec format error" >&2; exit 1
S
stub ksud <<'S'
#!/bin/sh
case "$*" in "module config set --temp override.description "*) printf '%s\n' "$6" > /card ;; esac
S

for f in "$HERE"/module/*.sh "$HERE/module/module.prop"; do cp "$f" "$R/zip/"; done
cat > "$R/zip/bin/arm64-v8a/nm" <<'S'
#!/bin/sh
[ -s /engine ] && { [ "$1" = v ] && echo "36 1.36.17"; exit 0; }
[ -s /denied ] && { echo "nm: (errno 13): the socket was denied, so the engine may well be loaded" >&2; exit 1; }
echo "nm: cannot open the NoMount netlink socket (errno 93): no NoMount engine" >&2; exit 1
S
# Says what the real one says without an engine; `check --write` leaves its health record.
cat > "$R/zip/bin/arm64-v8a/nomount" <<'S'
#!/bin/sh
[ -s /engine ] && e=v36 || e=down
[ "$*" = "check --write" ] && printf 'boot=%s\nengine=%s\n' "$(cat /boot)" "$e" > /data/adb/nomount/health.txt
[ "$e" = down ] && { echo "Error: hookless NoMount engine not responding"; exit 1; }
echo "nomount(suite): ok"
S
for k in android12-5.10 android13-5.10 android13-5.15 android14-5.15 android14-6.1 android15-6.6 android16-6.12 android17-6.18-5 android17-6.18-6; do
	printf 'nomount_variant=lkm\0for=%s\0nomount_gen=%s\0vermagic=%s.52-4k SMP\0' "$k" "${k##*-}" "$(echo "${k#*-}" | cut -d- -f1)" > "$R/zip/lkm/nomount-$k.ko"
done
# Two changes to the scripts: a path of its own to say whether the installer is filtered, and
# waits cut short, as a function because busybox sh has a sleep of its own.
sed -i 's|/proc/self/status|/status|g' "$R/zip/customize.sh"
echo 'sleep() { /usr/bin/sleep 0.01; }' >> "$R/zip/lib.sh"
(cd "$R/zip" && find . -type f -print0 | xargs -0 sha256sum > "$R/sums" && cp "$R/sums" nomount.sha256sums)

# What a manager does around customize.sh.
cat > "$R/install" <<'S'
ui_print() { echo "$1"; }
abort() { echo "$1"; exit 1; }
grep_prop() { sed -n "s/^$1=//p" "$2" 2>/dev/null | head -n 1; }
set_perm() { chmod "$4" "$1"; }
set_perm_recursive() { find "$1" -type d -exec chmod "$4" {} +; find "$1" -type f -exec chmod "$5" {} +; }
MODPATH=/data/adb/modules_update/meta-nomount; L=/data/adb/modules/meta-nomount
rm -rf /data/adb/modules_update/meta-nomount; mkdir -p "$MODPATH" "$L"; cp -r /zip/. "$MODPATH/"
[ -z "${LITE:-}" ] || { rm -r /data/adb/modules_update/meta-nomount/lkm; sed -i '/ \.\/lkm\//d' "$MODPATH/nomount.sha256sums"; }
set_perm_recursive "$MODPATH" 0 0 0755 0644
. "$MODPATH/customize.sh"
cp "$MODPATH/module.prop" "$L/module.prop"; touch "$L/update"
S

fails=0 n=0
check() { n=$((n + 1)); if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got '$2', want '$3'"; fails=$((fails + 1)); fi; }
D=$R/data/adb; N=$D/nomount; M=$D/modules/meta-nomount; U=$D/modules_update/meta-nomount
# shellcheck disable=SC2086
in_phone() { chroot "$R" /usr/bin/env -i PATH=/stub:/bb:/usr/bin:/usr/sbin KSU=true LITE="${LITE:-}" $SH "$@"; }
# A process left over, like busybox timeout's own, would hold a lock into the next boot.
halt() { for p in /proc/[0-9]*; do [ "$(readlink "$p/root" 2>/dev/null)" = "$R" ] && kill -9 "${p#/proc/}" 2>/dev/null; done; }

STOCK=6.12.38-android16-5-g1234-ab1
# phone <uname -r> [KMI of the module that loads]: a phone that never had the Suite, on an empty /data.
phone() {
	halt; umount "$R/data" 2>/dev/null; mount -t tmpfs t "$R/data"
	mkdir -p "$D/ksu"; : > "$R/denied"; : > "$R/card"
	kernel "$@"; echo 1 > "$R/booted"; echo 'Seccomp:	0' > "$R/status"; boots=0; echo boot-0 > "$R/boot"
}
kernel() {
	echo "$1" > "$R/kernel"; echo "${2:-nothing}" > "$R/loads"; : > "$R/engine"
	umount "$R/sys" 2>/dev/null; mount -t tmpfs t "$R/sys"
}
filtered() { echo 'Seccomp:	2' > "$R/status"; }
other_nomount() { mkdir -p "$R/sys/module/nomount"; }
install() { in_phone /install > "$R/log" 2>&1; }
said() { grep -cF -- "$1" "$R/log"; }
bangs() { grep -c '^!' "$R/log"; }
link() { [ -e "$1/bin/nm" ] && echo there || echo none; }

# FinaSU 2.2.1's choice, from its magic_mount.rs and nomount.rs: who mounts this boot.
folk() { echo "$1" > "$D/ksu/mount_mode"; }
fina_ran() { printf 'boot_id=%s\nprovider=%s\n' "$(cat "$R/boot")" "$1" > "$D/ksu/mount_runtime"; }
fina() {
	who=$(cat "$D/ksu/mount_mode" 2>/dev/null || echo auto)
	on=0; [ -d "$M" ] && [ ! -e "$M/disable" ] && [ ! -e "$M/remove" ] && on=1
	case "$who" in
		auto) [ "$on" = 1 ] && who=metamodule || who=builtin ;;
		nomount) [ "$on" = 1 ] && [ -e "$M/bin/nm" ] && who=metamodule ;;
	esac
	fina_ran "$who"
	[ "$who" = metamodule ] || return 0
	: > "$R/card"; in_phone /data/adb/modules/meta-nomount/metamount.sh > /dev/null 2>&1
	i=0; while [ ! -s "$R/card" ] && [ "$i" -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
}
# One boot, up to the mount.
boot() {
	halt; boots=$((boots + 1)); echo "boot-$boots" > "$R/boot"; : > "$R/engine"
	if [ -e "$M/remove" ]; then
		in_phone /data/adb/modules/meta-nomount/uninstall.sh > /dev/null 2>&1; mv "$M" "$R/tmp/gone-$boots"
	elif [ -d "$U" ]; then
		[ ! -d "$M" ] || mv "$M" "$R/tmp/old-$n-$boots"
		mv "$U" "$M"; ln -sfn /data/adb/modules/meta-nomount "$D/metamodule"
	fi
	[ ! -d "$M" ] || [ -e "$M/disable" ] || in_phone /data/adb/modules/meta-nomount/post-fs-data.sh > /dev/null 2>&1
	fina
}
# The rest of it: service.sh, until its late passes end too.
late() {
	for p in /proc/[0-9]*; do
		[ "$(readlink "$p/root" 2>/dev/null)" = "$R" ] && tr '\0' ' ' < "$p/cmdline" 2>/dev/null | grep -q 'service\.sh $' && return 0
	done
	return 1
}
finish() {
	: > "$R/card"; in_phone /data/adb/modules/meta-nomount/service.sh > /dev/null 2>&1
	i=0; while late && [ "$i" -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
}
why() { [ -s "$N/.lkm.why" ] && cut -d' ' -f2 "$N/.lkm.why" || echo none; }
blog() { grep -cF -- "$1" "$N/boot.log"; }
field() { sed -n "s/^$1=//p" "$N/incident.log" 2>/dev/null; }
card() { grep -cF -- "$1" "$R/card"; }

echo "the install log"
phone "$STOCK" android16-6.12; filtered; install
check "a stock kernel, from the manager app: nothing reads like an error" "$(bangs)" 0
check "  it names the module" "$(said '- Engine: this zip has the module for your kernel (android16-6.12).')" 1
check "  and the one thing to do" "$(grep -c '^- next step: reboot\.$' "$R/log")" 1
check "  and what to do if the phone does not start" "$(said 'If the phone does not start, restart it')" 1
boot; boot
check "    which is true: the boot after one that failed has the Suite off" "$([ -e "$N/disabled" ] && echo off || echo on)" off
phone "$STOCK" android16-6.12; install
check "from adb, where the module loads at once: no error either" "$(bangs)" 0
check "  and the same last line" "$(said 'If the phone does not start, restart it')" 1
phone "$STOCK" android16-6.12; echo 0 > "$R/booted"; install
check "from recovery: no error, the boot decides" "$(bangs) $(said '- Engine: tried at the next normal boot')" "0 1"
phone 4.19.157-perf+; filtered; install
check "no module for this kernel: said now, not after the reboot" "$(said 'carries no engine module') $(said 'INSTALLED BUT INACTIVE')" "1 1"
check "  with no promise" "$(grep -ciE 'loads? (it )?at the next boot|next boot loads|boot loads' "$R/log") $(said 'If the phone does not start')" "0 0"
phone 6.18.99-android17-8-gabc; filtered; install
check "a newer KMI generation: update the Suite, in both places" "$(said '! generation, and another one') $(said 'next step: update the Suite')" "1 1"
phone 4.19.157-perf+; mkdir -p "$N"; : > "$N/disabled"; install
check "parked, and no module for this kernel: no promise either" "$(said 'the boot loads it') $(said 'carries no engine module')" "0 1"
phone "$STOCK"; mkdir -p "$N"; : > "$N/disabled"; install
check "parked on a kernel it has: clear the flag" "$(said 'the boot loads it') $(said 'next step: clear the disable flag')" "1 1"
phone 6.12.60-mykernel; filtered; install
check "a kernel with no KMI in its name: a try, not a promise" "$(bangs) $(said 'the next boot tries to load a module') $(said 'open the WebUI')" "0 1 1"
for how in filtered :; do
	phone "$STOCK"; other_nomount; $how; install
	check "another NoMount built in ($how): one answer" "$(said 'Another NoMount engine is built into') $(said 'next step: use a kernel without the other NoMount')" "1 1"
	check "  not the advice to flash one with NoMount" "$(said 'CONFIG_NOMOUNT')" 0
done
phone "$STOCK"; echo 1 > "$R/denied"; filtered; install
check "a denied socket is still a problem" "$(said 'socket was DENIED') $(said 'INSTALLED BUT INACTIVE')" "1 1"
LITE=1; phone "$STOCK"; filtered; install
check "a --lite build with no engine still says so" "$(said 'bundles NO engine module') $(said 'INSTALLED BUT INACTIVE')" "1 1"
LITE=

echo "FinaSU's mount setting, in the installer"
phone "$STOCK" android16-6.12; folk builtin; fina_ran builtin; filtered; install
check "a setting that leaves NoMount out is a problem now" "$(said 'Folk Mount is set to') $(said '! Built-in (Magic Mount). Set it to Automatic.')" "1 1"
check "  and the next step" "$(said 'next step: set Folk Mount to Automatic in FinaSU, then reboot')" 1
phone "$STOCK" android16-6.12; folk auto; fina_ran builtin; filtered; install
check "Automatic is fine" "$(bangs)" 0
phone "$STOCK" android16-6.12; folk builtin; echo boot_id=older > "$D/ksu/mount_runtime"; filtered; install
check "a file FinaSU left behind says nothing about this manager" "$(bangs)" 0

echo "FinaSU and bin/nm"
phone "$STOCK" android16-6.12; folk nomount; filtered; install
check "install: the link is there" "$(link "$U")" there
boot
check "boot with the engine: FinaSU leaves the modules to us" "$(link "$M") $who $(why)" "there metamodule none"
check "  and our mount pass ran" "$(cat "$N/mountpass.ts")" "boot-1"
finish
kernel "$STOCK"; other_nomount; boot
check "another NoMount built in: FinaSU serves in the same boot" "$(link "$M") $who $(why)" "none nomount builtin"
finish
check "  the record says who serves and what to do" "$(field cause): $(field note)" \
	"engine: FinaSU serves the modules itself (Folk Mount: Built-in (VFS)), because the Suite has no engine for this kernel. To use the Suite: use a kernel without the other NoMount."
check "  and so does the card" "$(card 'another NoMount is built into this kernel - use a kernel without the other NoMount')" 1
install
check "an update there brings no link" "$(link "$U")" none
boot
check "  nor does its first boot" "$(link "$M") $who" "none nomount"
finish
kernel "$STOCK"; boot; finish
check "a module that is refused right after: FinaSU still serves, and no advice we do not have" \
	"$(link "$M") $who $(field note | sed 's/.*for this kernel\.//')" "none nomount "
kernel "$STOCK" android16-6.12; boot
check "the engine is back: the link and FinaSU follow in the same boot" "$(link "$M") $who $(why)" "there metamodule none"
finish; install; kernel "$STOCK"; boot
check "a module for this kernel that is refused: the link stays" "$(link "$M") $who $(why)" "there metamodule refused"
finish
echo "paused boot=x" > "$N/disabled"; other_nomount; boot
check "paused: the link stays" "$(link "$M") $who" "there metamodule"
: > "$N/disabled"; boot
check "parked: the link stays" "$(link "$M") $who" "there metamodule"
rm "$N/disabled" "$N/bootcount"; echo 1 > "$R/denied"; kernel 4.19.157-perf+; boot
check "a denied socket: the link stays" "$(link "$M") $who" "there metamodule"
: > "$R/denied"; finish; boot
check "no module for this kernel: FinaSU serves" "$(link "$M") $who $(why)" "none nomount nomodule"
finish; touch "$M/remove"; boot
check "uninstall: nothing of ours is left for FinaSU to see" "$([ -e "$M" ] && echo there || echo gone) $who" "gone nomount"
phone "$STOCK"; other_nomount; folk auto; install; boot
check "on Automatic it is our pass either way" "$who" "metamodule"
phone "$STOCK"; folk nomount; LITE=1; install; LITE=; boot
check "a --lite build on a kernel without NoMount: no link" "$(link "$M") $who $(why)" "none nomount nomodule"
finish; echo boot-9 > "$R/boot"; echo up > "$R/engine"
in_phone /data/adb/modules/meta-nomount/post-fs-data.sh > /dev/null 2>&1
check "  and with ours built in it is back" "$(link "$M") $(why)" "there none"

echo "a kernel change after the zip's other modules were removed"
phone 5.10.198-android12-9-gabc android12-5.10; install; boot; finish
kernel 6.1.124-android14-11-gabc android14-6.1; boot
check "one the zip had: reinstall it, in boot.log" "$(blog 'reinstall the Suite zip, then reboot')" 2
check "  on the card" "$(card 'reinstall the Suite zip, then reboot') $(why)" "1 pruned"
finish
check "  also once the boot is done" "$(card 'reinstall the Suite zip, then reboot')" 1
install; boot
check "  and that is the fix" "$(why) $(cat "$R/engine")" "none up"
finish; kernel 4.19.157-perf+; boot
check "one it never had: not told to reinstall" "$(why) $(tail -n 3 "$N/boot.log" | grep -c 'reinstall')" "nomodule 0"

phone "$STOCK" android16-6.12; install; boot; finish
kernel "$STOCK"; boot
check "the kept one is refused by the kernel it is for: nor here" "$(why) $(tail -n 5 "$N/boot.log" | grep -c 'reinstall')" "refused 0"

echo "a boot whose manager did not call us"
for mode in builtin off; do
	phone "$STOCK" android16-6.12; folk "$mode"; install; boot; finish
	check "FinaSU on $mode: the setting is named" "$(field cause) $(field folk_mount) $(field note | grep -c 'Set Folk Mount to Automatic, then reboot')" "folk $mode 1"
	check "  on the card and in boot.log too" "$(card 'set Folk Mount to Automatic') $(blog 'Set Folk Mount to Automatic')" "1 1"
	check "  and nobody is told to update" "$(field note | grep -c 'Update the manager')" 0
done
phone "$STOCK" android16-6.12; folk auto; install; boot; rm -f "$N/mountpass.ts"; finish
check "the slot is ours and the script did not run: not a missing feature" "$(field cause) $(field note | grep -c 'Update the manager')" "script 0"
phone "$STOCK" android16-6.12; folk builtin; install; boot; rm "$D/metamodule"; echo boot_id=older > "$D/ksu/mount_runtime"; finish
check "another manager without metamodules: update it" "$(field cause) $(field note | grep -c 'Update the manager')" "support 1"
mkdir -p "$D/modules/other"; ln -sfn /data/adb/modules/other "$D/metamodule"; finish
check "another metamodule in the slot: named" "$(field cause) $(field metamodule)" "other other"

[ "$fails" = 0 ] && echo "install-log: ok, $n checks" || echo "install-log: $fails of $n failed"
[ "$fails" = 0 ]
