#!/bin/sh
# What build.yaml's test job runs, on this machine, before a push. A step whose tool is not
# installed is skipped with a note instead of failing.
#
#   sh scripts/ci-local.sh [busybox]
#
# Give a busybox binary to add the busybox pass (tests/busybox-pass.sh). Set SHOOT=1 to
# render the WebUI too, which needs Chrome and takes a minute.
set -u
cd "$(dirname -- "$0")/.." || exit 1
BB=${1:-}
failed=; skipped=

has() { command -v "$1" >/dev/null 2>&1; }
step() {
	_name=$1; shift
	printf '\n== %s\n' "$_name"
	if "$@"; then return 0; fi
	failed="$failed
  $_name"
}
skip() { printf '\n== %s: skipped, %s\n' "$1" "$2"; skipped="$skipped
  $1 ($2)"; }
need() { _n=$1; _what=$2; shift 2; if has "$_what"; then step "$_n" "$@"; else skip "$_n" "no $_what"; fi; }

need "cargo test" cargo cargo test --locked
need "clippy" cargo cargo clippy --locked --all-targets --all-features -- -D warnings
if has shellcheck; then
	step "shellcheck module" sh -c 'shellcheck -x -s sh -S info -f gcc module/*.sh'
	step "shellcheck scripts" shellcheck -s bash -S info -f gcc scripts/package.sh scripts/gate-sweep.sh
	step "shellcheck hookless" sh -c 'shellcheck -s sh -S info -f gcc hookless/*.sh scripts/ci-apt.sh scripts/engine-label-gate.sh scripts/engine-label-bump.sh scripts/update-notes.sh'
else
	skip "shellcheck" "no shellcheck"
fi
if python3 -c 'import yaml' 2>/dev/null; then
	step "workflow check" python3 tests/workflow-check.py
else
	skip "workflow check" "no PyYAML"
fi
for t in lkm-load guard-reset ovl-layout-check tail-gap-check maps-line-check checkwatch package-gates update-notes; do
	step "tests/$t.sh" sh "tests/$t.sh"
done
need "tests/report.sh" cargo bash tests/report.sh
need "tests/same-file.sh" cargo bash tests/same-file.sh
step "tests/install-log.sh" bash tests/install-log.sh
need "tests/bootloop.sh" cargo bash tests/bootloop.sh
need "tests/install-boot.sh" cargo bash tests/install-boot.sh
if [ -n "$BB" ]; then
	step "tests/install-log.sh, busybox" bash tests/install-log.sh "$BB"
	step "busybox pass" sh tests/busybox-pass.sh "$BB"
	need "tests/install-boot.sh, busybox" cargo bash tests/install-boot.sh "" "$BB"
else
	skip "busybox pass" "no busybox given"
fi
need "gate sweep" bash bash scripts/gate-sweep.sh
# The package job runs this one, built with zig as there.
parse_check() {
	_bin=$(mktemp)
	zig cc -target x86_64-linux -Oz -static -nostdlib -ffreestanding \
		-fno-unwind-tables -Wno-invalid-noreturn -Wl,--entry=_start \
		tests/nm-parse-check.c -o "$_bin" && "$_bin"
	_rc=$?
	rm -f "$_bin"
	return $_rc
}
if has zig; then
	step "nm parse check" parse_check
else
	skip "nm parse check" "no zig"
fi
need "webui load order" node node scripts/webui-loadorder.js
need "webui flows" node node scripts/webui-flows.js
need "webui translations" node node scripts/webui-i18n.js
step "contract quoting" python3 scripts/contract-sweep.py quoting
step "contract links" python3 scripts/contract-sweep.py links
if git rev-parse --verify -q origin/main >/dev/null; then
	step "case sweep" python3 scripts/case-sweep.py "$(git merge-base origin/main HEAD)..HEAD"
else
	skip "case sweep" "no origin/main"
fi
if [ "${SHOOT:-}" = 1 ]; then
	step "webui shots" python3 scripts/webui-harness.py shoot --fixtures scripts/webui-fixtures/clean.json
fi

[ -n "$skipped" ] && printf '\nskipped:%s\n' "$skipped"
if [ -n "$failed" ]; then
	printf '\nFAILED:%s\n' "$failed"
	exit 1
fi
printf '\nall run steps passed\n'
