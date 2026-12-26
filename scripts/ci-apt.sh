#!/bin/sh
# apt-get update + install on a CI runner, three tries with each capped. A mirror that
# stalls used to hold the whole 15-minute qemu job until it was cancelled; now it costs
# one try. Healthy runs take 13-38 s, and three capped tries end inside 11 minutes.
#
#   sh scripts/ci-apt.sh package...
set -eu
[ $# -gt 0 ] || { echo "usage: ci-apt.sh package..." >&2; exit 2; }

# Nothing here comes from the runner image's Microsoft repository, and a 403 from it
# failed apt-get update for the whole job.
sudo rm -f /etc/apt/sources.list.d/microsoft-prod.list

opts="-o Acquire::Retries=3 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30"
try=1
while :; do
    # shellcheck disable=SC2086 # $opts is three separate apt options
    if sudo timeout 60 apt-get $opts update -qq &&
        sudo timeout 150 apt-get $opts install -y --no-install-recommends "$@"; then
        exit 0
    fi
    if [ "$try" -ge 3 ]; then
        echo "::error::apt did not finish in 3 tries (60 s update, 150 s install each)"
        exit 1
    fi
    echo "::warning::apt try $try stalled or failed, trying again"
    # A try killed mid-install can leave packages unpacked but not configured.
    sudo dpkg --configure -a || true
    try=$((try + 1))
    sleep 10
done
