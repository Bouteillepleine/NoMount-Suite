#!/bin/sh
# Compile and run tests/maps-line-check.c against lkm/nm_maps_line.h.
set -eu
HERE=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
${CC:-cc} -O2 -Wall -Wextra -Werror -o "$W/t" "$HERE/tests/maps-line-check.c"
"$W/t"
