#!/bin/sh
# CI only (deb.yml and tests/ci-local.sh run it first in each job, as root): points apt at the faster of Ubuntu's own
# archive and Azure's mirror (the one GitHub's runners use; it carries the -security pocket as well), measured now by
# fetching the same file, this release's main Packages.gz (~1.8 MB), from each. Either can be slow or unreachable on a
# given day (archive.ubuntu.com was unreachable from GitHub on 2026-11-29; Azure's mirror has been very slow on the
# runners), so it's measured each time instead of fixed. A mirror that doesn't answer within 20 s loses; if neither
# does, the sources are left as they are. apt also retries a failed download 3 times.
# Debian and other systems are left alone (deb.debian.org is already a CDN).
set -e
. /etc/os-release
echo 'Acquire::Retries "3";' >/etc/apt/apt.conf.d/80pnp-ci-retries
if [ "$ID" != ubuntu ]; then
    echo "apt-mirror: $ID, sources left as they are"
    exit 0
fi
probe="dists/$VERSION_CODENAME/main/binary-$(dpkg --print-architecture)/Packages.gz"
tmp=$(mktemp -d)
chmod 755 "$tmp" # apt-helper downloads as the _apt user where it can
best= best_ms=
for m in http://archive.ubuntu.com/ubuntu http://azure.archive.ubuntu.com/ubuntu; do
    start=$(date +%s%N)
    if timeout 20 /usr/lib/apt/apt-helper download-file "$m/$probe" "$tmp/probe" >/dev/null 2>&1; then
        ms=$((($(date +%s%N) - start) / 1000000))
        echo "apt-mirror: $m: $ms ms"
        if [ -z "$best" ] || [ "$ms" -lt "$best_ms" ]; then best=$m best_ms=$ms; fi
    else
        echo "apt-mirror: $m: no answer within 20 s"
    fi
    rm -f "$tmp/probe"
done
rm -rf "$tmp"
if [ -z "$best" ]; then
    echo "apt-mirror: neither answered, sources left as they are"
    exit 0
fi
host=${best#http://}
host=${host%%/*}
for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
    [ -f "$f" ] || continue
    sed -i -E "s#https?://(archive|security|azure\.archive)\.ubuntu\.com/ubuntu#http://$host/ubuntu#g" "$f"
done
echo "apt-mirror: using $best"
