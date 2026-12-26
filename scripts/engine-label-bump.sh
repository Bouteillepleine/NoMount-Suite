#!/bin/sh
# Engine code that differs from BASE must come with a higher NM_MODULE_VERSION, or two
# engines share a label.
#
#   sh scripts/engine-label-bump.sh BASE    (from the repository root, compares it to HEAD)
set -eu
base=${1:?usage: engine-label-bump.sh BASE}
err() { echo "::error::$*"; exit 1; }
label_of() { git show "$1:hookless/src/nomount.h" | sed -n 's/^#define NM_MODULE_VERSION "\(.*\)"/\1/p'; }

git rev-parse -q --verify "$base^{commit}" >/dev/null || err "no commit '$base' to compare the engine with"
if git diff --quiet "$base" HEAD -- hookless/src hookless/patches lkm \
	':(exclude)lkm/README.md' ':(exclude)lkm/kmi-imports' ':(exclude)lkm/.gitignore'; then
	echo "engine label: no engine change since $base"
	exit 0
fi
old=$(label_of "$base")
new=$(label_of HEAD)
[ -n "$new" ] || err "hookless/src/nomount.h names no NM_MODULE_VERSION"
top=$(printf '%s\n%s\n' "$old" "$new" | sort -V | tail -n 1)
if [ "$old" = "$new" ] || [ "$top" != "$new" ]; then
	err "engine code changed since $base, so NM_MODULE_VERSION must go above ${old:-?}, not $new"
fi
echo "engine label: ${old:-?} -> $new since $base"
