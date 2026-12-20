#!/bin/sh
# Kernel builders and "[engine]: rebuilt kernel" users go by the CHANGELOG heading's engine
# label: it must be the one this commit builds, and engine code changed since the last tag
# must come with a higher one, or two engines share a label.
#
#   sh scripts/engine-label-gate.sh vX.Y.Z    (from the repository root)
set -eu
tag=${1:?usage: engine-label-gate.sh vX.Y.Z}
err() { echo "::error::$*"; exit 1; }
label_of() { sed -n 's/^#define NM_MODULE_VERSION "\(.*\)"/\1/p'; }

nmv=$(sed -n 's/^#define NOMOUNT_VERSION *\([0-9][0-9]*\)$/\1/p' hookless/src/nomount.h)
label=$(label_of < hookless/src/nomount.h)
if [ -z "$nmv" ] || [ -z "$label" ]; then
	err "hookless/src/nomount.h names no engine (NOMOUNT_VERSION '$nmv', NM_MODULE_VERSION '$label')"
fi

esc=$(printf '%s' "$tag" | sed 's/\./\\./g')
heading=$(grep -m1 -E "^## ${esc}([[:space:]]|$)" CHANGELOG.md || true)
case "$heading" in
	*"engine v$nmv · $label "* | *"engine v$nmv · $label") ;;
	*) err "the '## $tag' heading must name the engine this commit builds: 'engine v$nmv · $label'" ;;
esac

prev=$(git describe --tags --abbrev=0 --match 'v*' --exclude "$tag" HEAD 2>/dev/null || true)
if [ -n "$prev" ] && ! git diff --quiet "$prev" HEAD -- hookless/src hookless/patches lkm \
	':(exclude)lkm/README.md' ':(exclude)lkm/kmi-imports' ':(exclude)lkm/.gitignore'; then
	plabel=$(git show "$prev:hookless/src/nomount.h" | label_of)
	top=$(printf '%s\n%s\n' "$plabel" "$label" | sort -V | tail -n 1)
	if [ "$plabel" = "$label" ] || [ "$top" != "$label" ]; then
		err "engine code changed since $prev, so NM_MODULE_VERSION must go above ${plabel:-?}, not $label"
	fi
fi
echo "engine label: v$nmv · $label${prev:+ (last tag $prev)}"
