#!/bin/sh
# The payload id of a Suite zip or an installed module: one hash over nomount.sha256sums,
# with the two things a rebuild of the same tree changes taken out. module.prop carries the
# version label (a dev build's names its commit) and the manager card, and webroot's
# SUITE_COMMIT names the commit; both are left out, the rest of 00-core.js is kept.
# The same id means the same bits, so a zip tested on a device and the zip a release
# publishes can be compared by id.
#
#   scripts/payload-id.sh <zip | module dir> ...
#
# On a device, with the script pushed to /data/local/tmp:
#   su -c sh /data/local/tmp/payload-id.sh /data/adb/modules/meta-nomount
set -eu

core=webroot/js/00-core.js

id_of() {
	sums=$1
	core_sum=$2
	{
		grep -v -e ' \./module\.prop$' -e " \./${core}\$" "$sums"
		echo "$core_sum  ./$core (SUITE_COMMIT blanked)"
	} | sha256sum | cut -d' ' -f1
}

blank_commit() { sed 's/const SUITE_COMMIT = "[^"]*"/const SUITE_COMMIT = ""/' | sha256sum | cut -d' ' -f1; }

[ $# -gt 0 ] || { echo "usage: $0 <zip | module dir> ..." >&2; exit 2; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
tmp=$(cd "$tmp" && pwd)
rc=0
for a in "$@"; do
	if [ -d "$a" ]; then
		if [ ! -s "$a/nomount.sha256sums" ] || [ ! -f "$a/$core" ]; then
			echo "$a: no nomount.sha256sums or $core" >&2; rc=1; continue
		fi
		# The id hashes the manifest, so it only names these bits if the files still match it.
		# The installer prunes the bundled engine modules it did not load.
		grep -v ' \./module\.prop$' "$a/nomount.sha256sums" | while IFS= read -r l; do
			f=${l#*  }
			case "$f" in ./lkm/nomount-*.ko) [ -e "$a/$f" ] || continue ;; esac
			printf '%s\n' "$l"
		done > "$tmp/chk"
		bad=$(cd "$a" && { LC_ALL=C sha256sum -c "$tmp/chk" 2>&1 | grep -v ': OK$' || true; })
		if [ -n "$bad" ]; then
			echo "$a: files differ from its nomount.sha256sums, so no id:" >&2
			printf '%s\n' "$bad" | sed 's/^/  /' >&2
			rc=1; continue
		fi
		cs=$(blank_commit < "$a/$core")
		echo "$(id_of "$a/nomount.sha256sums" "$cs")  $a"
	elif [ -f "$a" ]; then
		if ! unzip -p "$a" nomount.sha256sums > "$tmp/sums" 2>/dev/null || [ ! -s "$tmp/sums" ] \
		   || ! unzip -p "$a" "$core" > "$tmp/core" 2>/dev/null || [ ! -s "$tmp/core" ]; then
			echo "$a: no nomount.sha256sums or $core in it" >&2; rc=1; continue
		fi
		cs=$(blank_commit < "$tmp/core")
		echo "$(id_of "$tmp/sums" "$cs")  $(basename "$a")"
	else
		echo "$a: not a file or directory" >&2; rc=1
	fi
done
exit "$rc"
