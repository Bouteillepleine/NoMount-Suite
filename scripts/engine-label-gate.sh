#!/bin/sh
# Kernel builders and "[engine]: rebuilt kernel" users go by the CHANGELOG heading's engine
# label: it must be the one this commit builds, and engine code changed since the last tag
# must come with a higher one, or two engines share a label.
#
#   sh scripts/engine-label-gate.sh vX.Y.Z    (from the repository root)
set -eu
tag=${1:?usage: engine-label-gate.sh vX.Y.Z}
err() { echo "::error::$*"; exit 1; }

nmv=$(sed -n 's/^#define NOMOUNT_VERSION *\([0-9][0-9]*\)$/\1/p' hookless/src/nomount.h)
label=$(sed -n 's/^#define NM_MODULE_VERSION "\(.*\)"/\1/p' hookless/src/nomount.h)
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
[ -z "$prev" ] || sh scripts/engine-label-bump.sh "$prev"
echo "engine label: v$nmv · $label${prev:+ (last tag $prev)}"
