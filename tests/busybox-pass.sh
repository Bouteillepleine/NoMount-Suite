#!/bin/sh
# The module's host shell tests again, under the busybox a root manager runs module scripts
# with: that busybox as sh, and every applet ahead of the host's tools on PATH. The other
# pass runs them under dash and GNU tools, which take things the device's applets do not.
#
#   sh tests/busybox-pass.sh <busybox>
#
# A check known to fail here is listed in tests/busybox-xfail. One that fails and is not
# listed fails the run, and so does a listed one that passes, until its line goes.
set -u
HERE=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
BB=${1:?usage: busybox-pass.sh <busybox binary>}
case "$BB" in /*) ;; *) BB="$PWD/$BB" ;; esac
"$BB" sh -c 'exit 0' || { echo "$BB does not run"; exit 1; }
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir "$WORK/bin"
for a in $("$BB" --list); do ln -s "$BB" "$WORK/bin/$a"; done
"$BB" | head -1

bad=0
for t in lkm-load.sh guard-reset.sh checkwatch.sh conceal-watch.sh; do
	PATH="$WORK/bin:$PATH" "$BB" sh "$HERE/tests/$t" > "$WORK/out" 2>&1
	sed -n 's/^  FAIL  *//p' "$WORK/out" | sort > "$WORK/failed"
	grep -v '^#' "$HERE/tests/busybox-xfail" | while IFS= read -r l; do
		case "$l" in "$t: "*) printf '%s\n' "${l#"$t: "}" ;; esac
	done | sort > "$WORK/known"
	sum=$(grep -E '^[0-9]+ passed, [0-9]+ failed$' "$WORK/out" | tail -1)
	nf=$(grep -c . "$WORK/failed")
	if [ -z "$sum" ] || [ "${sum#* passed, }" != "$nf failed" ]; then
		echo "FAIL $t did not run to its summary (${sum:-none}, $nf FAIL lines):"
		tail -15 "$WORK/out"
		bad=1
		continue
	fi
	new=$(comm -23 "$WORK/failed" "$WORK/known")
	fixed=$(comm -13 "$WORK/failed" "$WORK/known")
	echo "$t: $sum, $(grep -c . "$WORK/known") known"
	if [ -n "$new" ]; then
		printf '  FAIL under busybox only: %s\n' "$new"
		grep -A1 '^  FAIL ' "$WORK/out" | sed 's/^/    /'
		bad=1
	fi
	if [ -n "$fixed" ]; then
		printf '  passes now, drop it from tests/busybox-xfail: %s\n' "$fixed"
		bad=1
	fi
done
[ "$bad" -eq 0 ]
