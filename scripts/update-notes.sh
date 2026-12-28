#!/bin/sh
# What a manager shows when it offers an update: this version's changes and the two before it.
#   sh scripts/update-notes.sh v1.4.1 [CHANGELOG.md] > docs/changelog-latest.md
awk -v tag="$1" '
	/^## / {
		if (n) n++; else if ($2 == tag) n = 1
		if (n > 3) exit
		if (n) { sub(/^## /, ""); print (n > 1 ? "\n" : "") "**" $0 "**"; gap = 1 }
		next
	}
	!n { next }
	!NF { gap = 1; next }
	{ if (gap) print ""; gap = 0; print }
	END { exit !n }' "${2:-CHANGELOG.md}"
