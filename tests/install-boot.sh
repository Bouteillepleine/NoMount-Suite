#!/bin/bash
# The zip package.sh makes, on a throwaway phone: installed, booted as KernelSU and as Magisk
# boot it, parked and re-armed with the action button, removed. The real binary and scripts,
# with a stand-in for nm. service.sh is not run: tests/guard-reset.sh has it.
#   bash tests/install-boot.sh [nomount binary] [busybox]
# With a busybox the phone's scripts run under its sh and applets, else under sh.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
if [ "${1:-}" != --inside ]; then
	BIN=${1:-} BB=${2:-}
	if [ -z "$BIN" ]; then
		(cd "$HERE" && cargo build --locked -q) || exit 1
		BIN=${CARGO_TARGET_DIR:-$HERE/target}/debug/nomount
	fi
	W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
	# package.sh in a scratch repo, as tests/package-gates.sh runs it.
	P=$W/repo T=$W/repo/target/aarch64-linux-android
	mkdir -p "$P" "$W/r" "$T/debug" "$T/release"
	(cd "$HERE" && git ls-files -z module scripts/package.sh scripts/mkzip.py userspace/src \
		hookless/src/nomount.h Cargo.toml Cargo.lock update.json .gitignore | xargs -0 cp --parents -t "$P") || exit 1
	g() { git -C "$P" -c user.name=t -c user.email=t@example.invalid "$@"; }
	g init -q && g add -A && g commit -qm base || exit 1
	cat > "$T/release/nm" <<'S'
#!/bin/sh
# The rules live in /engine, which a reboot empties.
T=/engine/rules; touch $T
drop() { grep -v "^$1 " $T > $T.n; mv $T.n $T; }
case "$1" in
v) echo "36 1.99.0" ;;
list) cat $T ;;
clear) : > $T ;;
add) shift; [ "${1:-}" = --public ] && shift
	while [ $# -ge 2 ]; do drop "$1"; echo "$1 -> $2" >> $T; shift 2; done ;;
del) drop "$2" ;;
esac
S
	cp "$BIN" "$T/release/nomount" || exit 1
	V=$("$BIN" version | sed -n 's/^nomount v//p')
	printf '#!/bin/sh\necho nomount v%s\n' "$V" > "$T/debug/nomount"; cp "$T/release/nm" "$T/debug/nm"
	chmod +x "$T"/*/nomount "$T"/*/nm
	for p in debug release; do cat "$P"/userspace/src/nm.c "$P"/userspace/src/nm.h | sha256sum | cut -d' ' -f1 > "$T/$p/nm.srcsum"; done
	mkdir -p "$P/module/bin" "$P/module/lkm"; echo loader > "$P/module/bin/ko-loader-arm64"
	for k in android12-5.10 android13-5.10 android13-5.15 android14-5.15 android14-6.1 android15-6.6 android16-6.12 android17-6.18-5 android17-6.18-6; do
		echo "$k" > "$P/module/lkm/nomount-$k.ko"
	done
	(cd "$P" && bash scripts/package.sh --version "v$V") > "$W/log" 2>&1 || { tail "$W/log"; echo "FAIL: no zip to install"; exit 1; }
	mv "$P"/release/release/00_NoMount-Module-*.zip "$W/zip"
	[ -z "$BB" ] || cp "$BB" "$W/busybox"
	for ns in "unshare -rm" "sudo -n unshare -m"; do
		$ns true 2>/dev/null && { $ns bash "$0" --inside "$W"; exit; }
	done
	echo "FAIL: no way to make a mount namespace here"
	exit 1
fi

W=$2 R=$2/r
mount --make-rprivate / 2>/dev/null
mount -t tmpfs t "$R"
mkdir -p "$R"/usr "$R"/proc "$R"/dev "$R"/tmp "$R"/data "$R"/system/etc "$R"/engine "$R"/stub "$R"/ksu "$R"/bb
mount --rbind /usr "$R/usr"; mount --rbind /proc "$R/proc"; mount --rbind /dev "$R/dev"
for l in bin lib lib64 sbin; do ln -s "usr/$l" "$R/$l"; done
echo boot-0 > "$R/boot_id"
mount --bind "$R/boot_id" "$R/proc/sys/kernel/random/boot_id" || { echo "FAIL: no boot id to change"; exit 1; }
cp "$W/zip" "$R/zip"
stub() { printf '#!/bin/sh\n%s\n' "$2" > "$R/$1"; chmod +x "$R/$1"; }
stub stub/sync :
stub stub/chcon :
stub stub/getprop 'case "$1" in ro.product.cpu.abi) echo arm64-v8a ;; sys.boot_completed) echo 1 ;; esac'
stub ksu/ksud 'case "$*" in "kernel notify-module-mounted") echo x >> /engine/notified ;; "module config set"*) echo "$*" > /engine/card ;; esac'
SH="sh"
if [ -f "$W/busybox" ]; then
	cp "$W/busybox" "$R/busybox"; SH="/busybox sh"
	for a in $("$R/busybox" --list); do ln -s /busybox "$R/bb/$a"; done
fi
echo "scripts under $SH"

# What a manager's installer gives customize.sh. $1 runs between the unpacking and it.
cat > "$R/installer" <<'S'
BOOTMODE=true MODPATH=/data/adb/modules_update/meta-nomount
ui_print() { echo "$1"; }
abort() { ui_print "$1"; rm -rf "$MODPATH"; exit 1; }
grep_prop() { sed -n "s/^$1=//p" "$2" 2>/dev/null | head -n 1; }
set_perm() { chown "$2:$3" "$1" && chmod "$4" "$1" && chcon "${5:-x}" "$1"; }
set_perm_recursive() { find "$1" -type d -exec chmod "$4" {} +; find "$1" -type f -exec chmod "$5" {} +; }
rm -rf "$MODPATH"; mkdir -p "$MODPATH"; unzip -oq /zip -d "$MODPATH" || exit 2
set_perm_recursive "$MODPATH" 0 0 0755 0644
eval "$1"
. "$MODPATH/customize.sh"
rm -f "$MODPATH/customize.sh"
S

A=$R/data/adb N=$A/nomount M=$A/modules S=$A/modules/meta-nomount U=$A/modules_update/meta-nomount
fails=0
check() { if [ "$2" = "$3" ]; then echo "  ok: $1"; else echo "  FAIL: $1: got '$2', want '$3'"; fails=$((fails + 1)); fi; }
# run <root> <script> [args]: as that manager runs it.
run() {
	_p=/stub; [ "$1" = magisk ] || _p=/ksu:/stub
	_k=; [ "$1" = magisk ] || _k=KSU=true
	shift
	# shellcheck disable=SC2086
	chroot "$R" /usr/bin/env -i PATH="$_p:/bb:/usr/bin:/usr/sbin" $_k $SH "$@" > "$R/tmp/out" 2>&1 < /dev/null
}
yes() { [ "$@" ] && echo yes || echo no; }
down() { while umount "$R/system/etc/other" 2>/dev/null; do :; done; }
# A process left over, like busybox timeout's own, would hold a lock into the next boot.
halt() { for p in /proc/[0-9]*; do [ "$(readlink "$p/root" 2>/dev/null)" = "$R" ] && kill -9 "${p#/proc/}" 2>/dev/null; done; }
phone() {
	halt; down; mountpoint -q "$R/data" && umount -l "$R/data"
	mount -t ramfs d "$R/data" # a tmpfs would count as foreign
	mkdir -p "$M/ads/system/etc" "$M/other"
	for m in ads other; do printf 'id=%s\nname=%s\n' "$m" "$m" > "$M/$m/module.prop"; done
	for f in hosts other; do echo stock > "$R/system/etc/$f"; done
	echo ads > "$M/ads/system/etc/hosts"; echo other > "$M/other/f"
}
install() { run "$1" /installer "${2:-}"; }
boots=0
# A reboot, up to where the manager starts its scripts.
reboot() {
	halt
	down; rm -f "$R"/engine/*; boots=$((boots + 1)); echo "boot-$boots" > "$R/boot_id"
	[ -d "$U" ] && { rm -rf "$S"; mv "$U" "$S"; }
}
bind() { mount --bind "$M/other/f" "$R/system/etc/other"; }
in_module() { echo "/data/adb/modules/meta-nomount/$1"; }
ksu_boot() {
	reboot
	run ksu "$(in_module post-fs-data.sh)"
	run ksu "$(in_module metamount.sh)"; BOOTRC=$?
	bind; run ksu "$(in_module post-mount.sh)"
	# metamount.sh writes the card in the background.
	for _ in $(seq 50); do [ -s "$R/engine/card" ] && break; sleep 0.1; done
}
magisk_boot() { reboot; bind; run magisk "$(in_module post-fs-data.sh)"; BOOTRC=$?; }
rule() { sed -n "s,^/system/etc/$1 -> /data/adb/modules/,,p" "$R/engine/rules" 2>/dev/null; }
mounted() { grep -c " $R/system/etc/other " /proc/self/mountinfo; }
guard() { echo "$(yes -e "$N/disabled") $(cat "$N/bootcount" 2>/dev/null)"; }
tap() { run "$1" "$(in_module action.sh)"; }

echo "installing"
phone; install ksu
check "the zip installs" "$? $(yes -f "$U/module.prop")" "0 yes"
check "  the binaries, the loader and the watchers can run" \
	"$(cd "$U" && stat -c %a bin/arm64-v8a/nomount bin/arm64-v8a/nm loader uidwatch.sh checkwatch.sh | sort -u | xargs)" 755
check "  the state folder is root's own" "$(stat -c '%a %u' "$N")" "700 0"
phone; install ksu 'echo x >> "$MODPATH/lib.sh"'
check "a damaged file: refused, nothing left" "$? $(yes -e "$U")" "1 no"
phone; install ksu 'rm "$MODPATH/nomount.sha256sums"'
check "no hashes: refused" "$? $(yes -e "$U")" "1 no"
phone; echo metamodule=true >> "$M/other/module.prop"; install ksu
check "another metamodule: refused" "$? $(yes -e "$U")" "1 no"

echo "a KernelSU boot"
phone; install ksu; : > "$N/my_hookless"; ksu_boot
check "the module's file is served" "$BOOTRC $(rule hosts)" "0 ads/system/etc/hosts"
check "  ksud hears once that mounting is done" "$(grep -c x "$R/engine/notified")" 1
check "  the card is written" "$(yes -s "$R/engine/card")" yes
check "  another module's mount is taken over before zygote" "$(mounted) $(rule other)" "0 other/f"
check "FinaSU finds nm at bin/nm" "$(chroot "$R" "$(in_module bin/nm)" v 2>&1)" "36 1.99.0"

echo "an update over it"
echo com.example > "$N/kept"; install ksu
check "installs" "$? $(yes -f "$U/module.prop")" "0 yes"
run ksu "$(in_module uninstall.sh)"
check "  uninstall.sh leaves an update alone" "$(yes -d "$N") $(rule hosts)" "yes ads/system/etc/hosts"
ksu_boot
check "  serves, and the settings are still there" "$(rule hosts) $(cat "$N/kept")" "ads/system/etc/hosts com.example"

echo "the action button"
tap ksu
check "running: a tap changes nothing" "$? $(guard) $(rule hosts)" "0 no 2 ads/system/etc/hosts"
ksu_boot
check "the first boot after an install did not finish: parked, nothing served" "$(guard) $(rule hosts)$(rule other)" "yes 3 "
check "  ksud still hears it" "$(grep -c x "$R/engine/notified")" 1
tap ksu
check "one tap: still parked" "$? $(guard)" "0 yes 3"
echo $(($(date +%s) - 60)) > "$N/.action_tap"; tap ksu
check "a second one a minute later: still parked" "$? $(guard)" "0 yes 3"
tap ksu
check "two in a row: armed" "$? $(yes -e "$N/disabled")" "0 no"
ksu_boot
check "  and the next boot serves" "$(rule hosts)" "ads/system/etc/hosts"

echo "a Magisk boot"
phone; install magisk; check "the zip installs" $? 0
: > "$N/my_hookless"; magisk_boot
check "the module's file is served" "$BOOTRC $(rule hosts)" "0 ads/system/etc/hosts"
check "  another module's mount is taken over before zygote" "$(mounted) $(rule other)" "0 other/f"
magisk_boot
check "that boot did not finish: parked, nothing served" "$(guard) $(rule hosts)$(rule other)" "yes 3 "
tap magisk; tap magisk
check "two taps: armed" "$? $(yes -e "$N/disabled")" "0 no"

echo "removing it"
phone; install ksu; ksu_boot
mkdir -p "$A/ksu/bin"
ln -s /data/adb/modules/meta-nomount/bin/arm64-v8a/nm "$A/ksu/bin/nm"
ln -s /data/adb/modules/other/f "$A/ksu/bin/nomount"
touch "$S/remove"; run ksu "$(in_module uninstall.sh)"
check "the engine's rules are cleared" "$? $(cat "$R/engine/rules")" "0 "
check "  the state folder is gone" "$(yes -e "$N")" no
check "  so is our link, not another module's" "$(cd "$A/ksu/bin" && echo *)" nomount

[ "$fails" = 0 ] && echo "install-boot: ok" || echo "install-boot: $fails failed"
[ "$fails" = 0 ]
