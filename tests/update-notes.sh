#!/bin/sh
# What scripts/update-notes.sh puts in the update window.
set -u
HERE=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
pass=0; fail=0
check() {
	if [ "$2" = "$3" ]; then pass=$((pass + 1)); printf '  ok   %s\n' "$1"
	else fail=$((fail + 1)); printf '  FAIL %s\n       want=%s got=%s\n' "$1" "$3" "$2"; fi
}
notes() { sh "$HERE/scripts/update-notes.sh" "$1" "$WORK/log"; }
printf '%s\n' '# Changelog' '' '> How to read it.' '' '## v2.1.0 · engine 9 (new kernel)' '' '- [Suite] five' '' '' '- [WebUI] more' '' \
	'## v2.0.10' '' '- four' '' '## v2.0.1' '- three' '' '## v2.0.0' '' '- two' '' '## v1.9.0' '' '- one' > "$WORK/log"

check "three versions, newest first" "$(notes v2.1.0)" "$(printf '%s\n' '**v2.1.0 · engine 9 (new kernel)**' '' \
	'- [Suite] five' '' '- [WebUI] more' '' '**v2.0.10**' '' '- four' '' '**v2.0.1**' '' '- three')"
check "it starts at the version asked for" "$(notes v2.0.1 | grep '^\*' | xargs)" "**v2.0.1** **v2.0.0** **v1.9.0**"
check "the oldest has none before it" "$(notes v1.9.0)" "$(printf '**v1.9.0**\n\n- one')"
check "an unknown version is an error" "$(notes v2.0 > /dev/null; echo $?)" 1

# The release page keeps the hashes and the build line; the update window has neither.
Y=$HERE/.github/workflows/release.yml
# shellcheck disable=SC2016  # release.yml's own text
check "release.yml makes the window's text with it" "$(grep -c 'sh scripts/update-notes.sh "$TAG" > /tmp/update-notes.md' "$Y")" 1
check "  and puts nothing else in changelog-latest.md" \
	"$(grep -E '(cp|>) .*changelog-latest\.md' "$Y" | xargs)" "cp /tmp/update-notes.md /tmp/mainwt/docs/changelog-latest.md"
check "every script the publish job runs is in its checkout" "$(awk '/sparse-checkout: \|/ { list = 1; next }
	list && /sparse-checkout-cone-mode/ { list = 0; job = 1; next }
	list { have[$1] = 1; next }
	job && $0 !~ /^ *#/ { while (match($0, /scripts\/[a-z-]+\.(sh|py|js)/)) {
		f = substr($0, RSTART, RLENGTH); $0 = substr($0, RSTART + RLENGTH); if (!(f in have)) print f } }
	END { if (!job) print "no reduced checkout found" }' "$Y")" ""

echo
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
