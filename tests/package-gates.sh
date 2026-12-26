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
KMIS="android12-5.10 android13-5.10 android13-5.15 android14-5.15 android14-6.1 android15-6.6 android16-6.12 android17-6.18-5 android17-6.18-6"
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

echo "the commit stamp"
fresh
check "a clean tree packages" "$(pkg --version v1.3.221)" "0"
check "  and stamps the bare commit" "$(commit_of "$Z00")" "$HEAD7"
check "  with the untracked engine modules not counted as dirt" "$(unzip -Z1 "$Z00" | grep -c '^lkm/nomount-.*\.ko$')" "9"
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
fresh; rm -f "$R/module/lkm/nomount-android17-6.18-6.ko"
check "eight engine modules is fatal" "$(refused 'carries 8 engine module(s), expected 9' --version v1.3.221)" "1"
fresh; mv "$R/module/lkm/nomount-android17-6.18-6.ko" "$R/module/lkm/nomount-android17-6.18.ko"
check "nine with one under another name is fatal" "$(refused 'has no nomount-android17-6.18-6.ko' --version v1.3.221)" "1"
rm -f "$R/module/lkm/nomount-android17-6.18.ko"
fresh; for k in $KMIS; do rm -f "$R/module/lkm/nomount-$k.ko"; done
check "none is fatal" "$(refused 'carries NO engine modules' --version v1.3.221)" "1"
fresh
check "  unless --lite asks for a zip without them" "$(pkg --version v1.3.221 --lite)" "0"
check "  which carries no lkm/" "$(unzip -Z1 "$Z00" | grep -c '^lkm/')" "0"
fresh
pkg --version v1.3.221 >/dev/null
check "one zip per profile" "$(ls "$R"/release/release/*.zip | wc -l)" "1"
check "  pointing at update.json" "$(unzip -p "$Z00" module.prop | grep -c '/main/update\.json$')" "1"
fresh; rm -f "$R/module/bin/ko-loader-arm64"
check "no ko-loader in a release build is fatal" "$(refused 'no ko-loader to stage' --version v1.3.221)" "1"
fresh; rm -f "$R/module/bin/ko-loader-arm64"
check "  but not in a scratch build" "$(pkg)" "0"
fresh; echo x > "$R/module/extra.conf"
check "a module file no rule ships is fatal" "$(refused 'module/extra.conf is shipped by no rule' --version v1.3.221)" "1"
fresh; printf '#!/bin/sh\necho nomount v9.9.9\n' > "$R/target/aarch64-linux-android/release/nomount"
check "a binary reporting another version is fatal" "$(refused 'does not report 1.3.221' --version v1.3.221)" "1"

echo "the tag gate's engine label (scripts/engine-label-gate.sh)"
L="$WORK/lg"
mkdir -p "$L/scripts" "$L/hookless/src" "$L/hookless/patches" "$L/lkm"
cp "$HERE/scripts/engine-label-gate.sh" "$HERE/scripts/engine-label-bump.sh" "$L/scripts/"
lg() { git -C "$L" -c user.name=t -c user.email=t@example.invalid "$@"; }
llabel() { printf '#define NOMOUNT_VERSION 36\n#define NM_MODULE_VERSION "%s"\n' "$1" > "$L/hookless/src/nomount.h"; }
lhead() {
	{ [ -z "$1" ] || printf '## v1.3.223 — engine v36 · %s ([engine]: rebuilt kernel)\n\n' "$1"
	  printf '## v1.3.222 — engine v36 · 1.36.14 ([engine]: rebuilt kernel)\n'; } > "$L/CHANGELOG.md"
}
llabel 1.36.14; lhead ""
for f in lkm/nm_bl.c lkm/nm_bl_tramp.S lkm/Makefile lkm/README.md hookless/patches/x.patch; do echo base > "$L/$f"; done
if ! { lg init -q && lg add -A && lg commit -qm base && lg tag v1.3.222; }; then echo "could not make the label repo"; exit 1; fi
# $1 the label nomount.h builds, $2 the one the v1.3.223 heading names, $3 a file the release changes.
lgate() {
	lg reset -q --hard v1.3.222; lg clean -qfd
	llabel "$1"; lhead "$2"; [ -z "$3" ] || echo next >> "$L/$3"
	lg add -A; lg commit -qm next
	(cd "$L" && sh scripts/engine-label-gate.sh v1.3.223) > "$WORK/out" 2>&1
	echo $?
}
lrefused() {
	_why=$1; shift
	_rc=$(lgate "$@")
	if [ "$_rc" = 1 ] && grep -qF -- "$_why" "$WORK/out"; then echo 1
	else echo "rc $_rc: $(grep -m1 . "$WORK/out")"; fi
}
check "a bump with engine code changed passes" "$(lgate 1.36.15 1.36.15 lkm/nm_bl.c)" "0"
check "a heading the label is only a prefix of is fatal" "$(lrefused 'heading must name' 1.36.1 1.36.15 lkm/nm_bl.c)" "1"
check "an empty label is fatal" "$(lrefused 'names no engine' '' 1.36.15 '')" "1"
check "engine code changed under the same label is fatal" "$(lrefused 'must go above 1.36.14' 1.36.14 1.36.14 lkm/nm_bl.c)" "1"
check "  a lower one too" "$(lrefused 'must go above 1.36.14' 1.36.13 1.36.13 lkm/nm_bl.c)" "1"
check "  the bl trampoline counts as engine code" "$(lrefused 'must go above' 1.36.14 1.36.14 lkm/nm_bl_tramp.S)" "1"
check "  the LKM Makefile counts" "$(lrefused 'must go above' 1.36.14 1.36.14 lkm/Makefile)" "1"
check "  the built-in integration patches count" "$(lrefused 'must go above' 1.36.14 1.36.14 hookless/patches/x.patch)" "1"
check "  the LKM README does not" "$(lgate 1.36.14 1.36.14 lkm/README.md)" "0"
check "the label goes up by version, not by string (1.36.14 -> 1.36.100)" "$(lgate 1.36.100 1.36.100 lkm/nm_bl.c)" "0"

echo "the engine number on each change (scripts/engine-label-bump.sh)"
# $1 the label nomount.h builds, $2 a file the change touches, $3 the base it is compared with.
bump() {
	lgate "$1" "$1" "$2" > /dev/null
	(cd "$L" && sh scripts/engine-label-bump.sh "${3:-HEAD^}") > "$WORK/out" 2>&1
	echo $?
}
bump_refused() {
	_rc=$(bump "$2" "$3" "${4:-}")
	if [ "$_rc" = 1 ] && grep -qF -- "$1" "$WORK/out"; then echo 1
	else echo "rc $_rc: $(grep -m1 . "$WORK/out")"; fi
}
check "an engine change with a higher number passes" "$(bump 1.36.15 lkm/nm_bl.c)" "0"
check "an engine change under the same number is fatal" "$(bump_refused 'must go above 1.36.14, not 1.36.14' 1.36.14 lkm/nm_bl.c)" "1"
check "  under a lower number too" "$(bump_refused 'must go above 1.36.14, not 1.36.13' 1.36.13 lkm/nm_bl.c)" "1"
check "a change without engine files needs no new number" "$(bump 1.36.14 lkm/README.md)" "0"
check "a base that is not there is fatal" "$(bump_refused 'no commit' 1.36.15 lkm/nm_bl.c 0000000000000000000000000000000000000000)" "1"
# The first of two pull requests with the same number is merged, then the second.
lgate 1.36.15 1.36.15 lkm/nm_bl.c > /dev/null
echo second >> "$L/lkm/Makefile"; lg add -A; lg commit -qm second
(cd "$L" && sh scripts/engine-label-bump.sh HEAD^) > "$WORK/out" 2>&1
check "a second merge under a number already taken is fatal" "$?" "1"

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
