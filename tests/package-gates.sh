#!/bin/sh
# The gates in scripts/package.sh that stop a bad zip, each driven to the side that fails.
# CI only ever runs them on the passing path, so one that stopped firing stayed green.
# package.sh runs in a throwaway git repo holding a copy of it, the module tree from this
# checkout and stub binaries, so no toolchain is needed.
set -u
HERE=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
pass=0; fail=0
check() {
	if [ "$2" = "$3" ]; then pass=$((pass + 1)); printf '  ok   %s\n' "$1"
	else fail=$((fail + 1)); printf '  FAIL %s\n       want=%s got=%s\n' "$1" "$3" "$2"; fi
}

R="$WORK/repo"
mkdir -p "$R/scripts" "$R/userspace/src" "$R/hookless/src"
cp "$HERE/scripts/package.sh" "$HERE/scripts/mkzip.py" "$R/scripts/"
cp "$HERE/userspace/src/nm.c" "$HERE/userspace/src/nm.h" "$R/userspace/src/"
cp "$HERE/hookless/src/nomount.h" "$R/hookless/src/"
cp "$HERE/.gitignore" "$R/"
(cd "$HERE" && git ls-files module | while IFS= read -r f; do
	mkdir -p "$R/$(dirname "$f")" && cp "$f" "$R/$f"
done)
printf '[package]\nname = "nomount"\nversion = "1.3.221"\n' > "$R/Cargo.toml"
printf '{\n  "version": "v1.3.221",\n  "versionCode": 103221\n}\n' > "$R/update.json"
g() { git -C "$R" -c user.name=t -c user.email=t@example.invalid "$@"; }
if ! { g init -q && g add -A && g commit -qm base; }; then echo "could not make the scratch repo"; exit 1; fi
BASE=$(g rev-parse --verify HEAD)
HEAD7=$(g rev-parse --verify --short HEAD)

# Build output, all gitignored: what CI stages before it packages.
KMIS="android12-5.10 android13-5.10 android13-5.15 android14-5.15 android14-6.1 android15-6.6 android16-6.12 android17-6.18"
stage() {
	for p in debug release; do
		d="$R/target/aarch64-linux-android/$p"
		mkdir -p "$d"
		# Answers with whatever version package.sh stamped into Cargo.toml.
		printf '#!/bin/sh\nsed -n %s %s\n' "'s/^version = \"\\(.*\\)\"/nomount v\\1/p'" "'$R/Cargo.toml'" > "$d/nomount"
		chmod +x "$d/nomount"
		echo nm > "$d/nm"
		cat "$R/userspace/src/nm.c" "$R/userspace/src/nm.h" | sha256sum | cut -d' ' -f1 > "$d/nm.srcsum"
	done
	mkdir -p "$R/module/bin" "$R/module/lkm"
	echo loader > "$R/module/bin/ko-loader-arm64"
	for k in $KMIS; do echo "$k" > "$R/module/lkm/nomount-$k.ko"; done
}
# Back to the committed tree with everything staged, the version stamp of the last run undone.
fresh() { g reset -q --hard "$BASE"; g clean -qfd; rm -rf "$R/release"; stage; }
# NOGIT=1: no repository to ask, as in a tarball. UNSTAMPED=1: package.sh is told to accept that.
NOGIT=; UNSTAMPED=
pkg() {
	if [ -n "$NOGIT" ]; then
		(cd "$R" && GIT_DIR="$WORK/none" SUITE_ALLOW_UNSTAMPED="$UNSTAMPED" bash scripts/package.sh "$@")
	else
		(cd "$R" && bash scripts/package.sh "$@")
	fi > "$WORK/out" 2>&1
	echo $?
}
# 1 when package.sh refused for the reason given as $1, so a failure elsewhere does not pass.
refused() {
	_why=$1; shift
	_rc=$(pkg "$@")
	if [ "$_rc" = 1 ] && grep -qF -- "$_why" "$WORK/out"; then echo 1
	else echo "rc $_rc: $(grep -m1 'fatal' "$WORK/out")"; fi
}
commit_of() { unzip -p "$1" webroot/js/00-core.js 2>/dev/null | sed -n 's/.*const SUITE_COMMIT = "\([^"]*\)".*/\1/p'; }
Z00="$R/release/release/00_NoMount-Module-v1.3.221.zip"
Z01="$R/release/release/01_NoMount-Module-LKM-v1.3.221.zip"

echo "the commit stamp"
fresh
check "a clean tree packages" "$(pkg --version v1.3.221)" "0"
check "  and stamps the bare commit" "$(commit_of "$Z00")" "$HEAD7"
check "  with the untracked engine modules not counted as dirt" "$(unzip -Z1 "$Z01" | grep -c '^lkm/nomount-.*\.ko$')" "8"
fresh; echo "# edited" >> "$R/module/lib.sh"
check "an edited tracked file packages" "$(pkg --version v1.3.221)" "0"
check "  stamped +dirty" "$(commit_of "$Z00")" "$HEAD7+dirty"
fresh; sed -i 's/^author=.*/author=someone else/' "$R/module/module.prop"
pkg --version v1.3.221 >/dev/null
check "module.prop edited before the build is dirt, not the stamp's own edit" "$(commit_of "$Z00")" "$HEAD7+dirty"
fresh; NOGIT=1
check "no commit to stamp is fatal" "$(refused 'cannot resolve HEAD' --version v1.3.221)" "1"
fresh; UNSTAMPED=1
check "  unless SUITE_ALLOW_UNSTAMPED says so" "$(pkg --version v1.3.221)" "0"
NOGIT=; UNSTAMPED=
c=$(commit_of "$Z00")
check "  and then it says unknown" "${c%%+*}" "unknown"

echo "versions"
fresh
check "a versionCode below update.json's is fatal" "$(refused 'is BELOW the published' --version v1.3.220)" "1"
fresh; sed -i 's/103221/103222/' "$R/update.json"; g commit -qam 'published 1.3.222'
check "a new version on update.json's versionCode is fatal" "$(refused 'COLLIDES with the published' --version v1.3.222)" "1"
fresh
check "a pre-release suffix is fatal" "$(refused 'pre-release suffix' --version v1.3.222-rc1)" "1"
fresh
check "a minor of 100 does not fit versionCode" "$(refused 'does not fit the versionCode' --version v1.100.0)" "1"

echo "what the zips carry"
fresh; rm -f "$R/module/lkm/nomount-android17-6.18.ko"
check "seven engine modules is fatal" "$(refused 'carries 7 engine module(s), expected 8' --version v1.3.221)" "1"
fresh; for k in $KMIS; do rm -f "$R/module/lkm/nomount-$k.ko"; done
check "none is fatal" "$(refused 'carries NO engine modules' --version v1.3.221)" "1"
fresh
check "  unless --lite asks for the 00_ zip alone" "$(pkg --version v1.3.221 --lite)" "0"
fresh; rm -f "$R/module/bin/ko-loader-arm64"
check "no ko-loader in a release build is fatal" "$(refused 'no ko-loader to stage' --version v1.3.221)" "1"
fresh; rm -f "$R/module/bin/ko-loader-arm64"
check "  but not in a scratch build" "$(pkg)" "0"
fresh; echo x > "$R/module/extra.conf"
check "a module file no rule ships is fatal" "$(refused 'module/extra.conf is shipped by no rule' --version v1.3.221)" "1"
fresh; printf '#!/bin/sh\necho nomount v9.9.9\n' > "$R/target/aarch64-linux-android/release/nomount"
check "a binary reporting another version is fatal" "$(refused 'does not report 1.3.221' --version v1.3.221)" "1"

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
