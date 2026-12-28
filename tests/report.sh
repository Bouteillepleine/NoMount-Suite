#!/bin/bash
# The problem report: the real binary writes one on a throwaway phone whose files name apps,
# uids, serials and accounts in every form. Nothing of that may be in the zip.
#   bash tests/report.sh [nomount binary]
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
mkdir -p "$R"/usr "$R"/proc "$R"/dev "$R"/sdcard/Download "$R"/cmd "$R"/data/system/users/{0,10,999}
mount --rbind /usr "$R/usr"; mount --rbind /proc "$R/proc"; mount --rbind /dev "$R/dev"
for l in bin lib lib64 sbin; do ln -s "usr/$l" "$R/$l"; done
cp "$2" "$R/nomount"
N=$R/data/adb/nomount M=$R/data/adb/modules OUT=$R/sdcard/Download
mkdir -p "$N" "$M"/{plain,off,org.listed.app}
fake() { printf '#!/bin/sh\n%s\n' "$2" > "$R/cmd/$1"; chmod +x "$R/cmd/$1"; }
fake getprop 'echo "[ro.serialno]: [SER1AL99]"; echo "[persist.radio.imei]: [490154203237518]"; echo "[ro.product.manufacturer]: [OnePlus]"; echo "[ro.product.model]: [CPH2745]"; echo "[ro.build.version.release]: [16]"; echo "[ro.build.display.id]: [CPH2745_16.0.3.501(EX01)]"'
fake magisk 'echo "30.4:MAGISK:R"'
fake settings 'echo "a1d2c3b4e5f60718"'
fake dumpsys 'echo "    Account {name=Jean Tremblay, type=org.chat}"; echo "    Account {name=jean@example.org, type=com.google}"; echo "    Account {name=Bob, type=org.chat}"'
fake dmesg 'echo "nomount: hid com.my.bank"'

cat > "$R/data/system/packages.list" <<'E'
com.my.bank 10201 0 /data/user/0/com.my.bank default none 0 1 1 com.android.vending
com.my.bank.lite 10202 0 /data/user/0/com.my.bank.lite default none 0 1 1 com.android.vending
org.x.duckdetector 10203 0 /data/user/0/org.x.duckdetector default none 0 1 1 @null
net.plain.game 10204 0 /data/user/0/net.plain.game default none 0 1 1 com.android.vending
com.maker.wallet 10205 0 /data/user/0/com.maker.wallet privapp none 0 1 1 @system
com.google.android.gms 10050 0 /data/user/0/com.google.android.gms privapp none 0 1 1 @system
E
printf 'com.my.bank\n*.duckdetector\norg.uninstalled.app\ncom.maker.wallet\n' > "$N/uidhide"
printf 'net.conceal.app\n' > "$N/uidconceal"
printf 'net.scope.app\n10206\n' > "$N/apkscope"
printf 'ksu:org.from.ksu\t10207\ncom.my.bank\t10201\n' > "$N/uidhide.cache"
for m in plain off org.listed.app; do printf 'id=%s\nversion=v1 for net.plain.game\nversionCode=7\n' "$m" > "$M/$m/module.prop"; done
touch "$M/off/disable"
SECRET='com\.my\.bank|duckdetector|uninstalled|plain\.game|maker\.wallet|conceal\.app|scope\.app|from\.ksu|never\.seen|1020[1-7]|a20[1-7]|SER1AL99|A1B2C3D4|490154203237518|a1d2c3b4|Jean|Tremblay|example\.org|02:00:5e|\<Bob\>|192\.0\.2|fe80::|gone\.app'
cat > "$R/all" <<'E'
com.my.bank:remote com.my.bank.lite com.my.bank.LoginActivity org.x.duckdetector:web *.duckdetector
org.uninstalled.app net.plain.game com.maker.wallet net.conceal.app net.scope.app org.from.ksu
/data/app/~~aGk==/com.my.bank.lite-Zz9==/base.apk /data/user/999/org.x.duckdetector/files /storage/emulated/0/Android/data/net.plain.game
uid 10201 1010203 99910205 u0_a201 u999_a203 u10a206 30207 10207
androidboot.serialno=A1B2C3D4 SER1AL99 490154203237518 a1d2c3b4e5f60718 02:00:5E:10:20:30 Jean Tremblay, jean@example.org
hello Bob, from //192.0.2.10/share and [fe80::1]:80
E
fails=0
check() { if [ "$2" = "$3" ]; then echo "  ok: $1"; else echo "  FAIL: $1: got '$2', want '$3'"; fails=$((fails + 1)); fi; }
fill() {
	for f in boot.log incident.log incident.prev guard.history health.txt snapshot.txt; do cp "$R/all" "$N/$f"; done
	{ echo "the app never.seen.here"; echo "served com.google.android.gms end"; } >> "$N/boot.log"
	echo "abort: net.long.gone.app died" | tee -a "$N/incident.log" >> "$N/incident.prev"
	echo "since_last_good=module.plain 1 -> 7" >> "$N/incident.prev"
	cp "$R/all" "$N/blocklist"; echo plain >> "$N/blocklist"
}
report() {
	rm -rf "$R/x"; mkdir "$R/x"
	chroot "$R" /usr/bin/env -i PATH=/cmd:/usr/bin:/bin /nomount export --report > "$R/said" 2>&1 || { cat "$R/said"; return 1; }
	Z=$R$(sed -n 's/^report: //p' "$R/said")
	python3 -I -c 'import sys,zipfile; z=zipfile.ZipFile(sys.argv[1]); assert z.testzip() is None; z.extractall(sys.argv[2])' "$Z" "$R/x"
}
found() { grep -rniE "$SECRET" "$R/x" "$R/said" | sed "s|$R/x/||" | head -5; }
has() { [ -e "$R/x/$1" ] && echo yes || echo no; }

echo "a full report"
fill; touch "$N/disabled"
report; check "it is written, parked and with no engine" "$?" 0
check "  as one file" "$(ls "$OUT" | grep -c .) $(ls "$OUT" | grep -c '^nm-report-.*\.zip$')" "1 1"
check "  that names no app, uid, serial or account" "$(found)" ""
for f in README.txt boot.log incident.log incident.prev guard.history modules.txt device.txt check.txt fingerprint.txt rules.txt uname.txt; do
	check "  with $f" "$(has $f)" yes
done
for f in uidhide uidhide.cache uidconceal apkscope; do check "  without $f" "$(has $f)" no; done
check "a system app nobody hides from is still named" "$(grep -c 'served com.google.android.gms end' "$R/x/boot.log")" 1
check "the module that changed is still named" "$(tail -n 1 "$R/x/incident.prev")" "since_last_good=module.plain 1 -> 7"
check "the module list" "$(cut -d'|' -f1,3 "$R/x/modules.txt" | tr '\n' ';')" "off | off;org.listed.app | on;plain | on;"

check "the phone, its ROM and the root manager" "$(tr '\n' ';' < "$R/x/device.txt")" "model=OnePlus CPH2745;android=16;rom=CPH2745_16.0.3.501(EX01);root_manager=30.4:MAGISK:R;"

echo "a module named like an app"
echo "org.listed.app 10300 0 /data/user/0/org.listed.app default none 0 1 1 @null" >> "$R/data/system/packages.list"
report; check "is saved" "$?" 0
check "  and not named" "$(grep -rc 'org.listed.app' "$R/x" | grep -vc ':0$')" 0

echo "long files"
{ for i in $(seq 1000); do echo "line $i"; done; } > "$N/boot.log"
head -c 3000000 /dev/zero | tr '\0' 'a' | fold -w 99 > "$N/health.txt"
yes Bob | head -n 200000 > "$N/snapshot.txt"
report
check "boot.log keeps its end" "$(head -n 1 "$R/x/boot.log") $(tail -n 1 "$R/x/boot.log")" "line 601 line 1000"
check "  and the size is limited" "$(($(stat -c %s "$R/x/health.txt") <= 1048576))" 1
check "  also when the replacements make it longer" "$(($(stat -c %s "$R/x/snapshot.txt") <= 1048576))" 1
check "  and the report says so" "$(grep -c '^  boot.log: \|^  health.txt: \|^  snapshot.txt: ' "$R/x/README.txt")" 3

echo "when a list cannot be read"
for l in "$R/data/system/packages.list" "$N/uidhide" "$N/uidconceal" "$N/apkscope" "$N/uidhide.cache"; do
	fill; cp "$l" "$R/keep"; rm "$l"; mkdir "$l"
	report; check "$(basename "$l"): boot.log stays out" "$? $(has boot.log) $(grep -c '^  boot.log$' "$R/x/README.txt")" "0 no 1"
	check "  and nothing is named" "$(found)" ""
	rmdir "$l"; cp "$R/keep" "$l"
done

fill; mv "$N/uidhide" "$R/keep"; rm "$N/blocklist"; mkdir "$N/blocklist"
report; check "the old hide list: boot.log stays out" "$? $(has boot.log)" "0 no"
rmdir "$N/blocklist"; mv "$R/keep" "$N/uidhide"
fill; cp "$R/data/system/packages.list" "$R/keep"; echo "com.half.row x" >> "$R/data/system/packages.list"
report; check "a broken row in the app list: boot.log stays out" "$? $(has boot.log)" "0 no"
cp "$R/keep" "$R/data/system/packages.list"
cp "$R/cmd/dumpsys" "$R/keep"; fake dumpsys 'exit 1'
report; check "no account names: boot.log stays out" "$? $(has boot.log)" "0 no"
check "  and so do the crash messages" "$(has incident.log) $(has incident.prev) $(has guard.history)" "no no no"
fake dumpsys "echo \"*** SERVICE 'account' DUMP TIMEOUT (10000ms) EXPIRED ***\""
report; check "  nor when that list was cut short" "$? $(has boot.log)" "0 no"
cp "$R/keep" "$R/cmd/dumpsys"
fake settings 'exit 1'
report; check "no android_id: it still goes" "$? $(has boot.log) $(found)" "0 yes "
fake settings 'echo "a1d2c3b4e5f60718"'

echo "what is already in Download"
fake date 'echo 20260101-000000'
rm -f "$OUT"/*; echo mine > "$R/victim"; ln -s ../../victim "$OUT/nm-report-20260101-000000.zip"
report
check "is not written over or through" "$(cat "$R/victim") $(basename "$Z")" "mine nm-report-20260101-000000-1.zip"

[ "$fails" = 0 ] && echo "report: ok" || echo "report: $fails failed"
[ "$fails" = 0 ]
