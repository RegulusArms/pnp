#!/bin/sh
# CI only: points an Ubuntu container's apt sources at azure.archive.ubuntu.com, the mirror GitHub's own runners use
# (it carries the -security pocket as well). It sits next to the runners, so it stays reachable when
# archive.ubuntu.com and security.ubuntu.com aren't. Debian containers are left alone.
set -e
for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
    [ -f "$f" ] || continue
    sed -i -E 's#https?://(archive|security)\.ubuntu\.com/ubuntu#http://azure.archive.ubuntu.com/ubuntu#g' "$f"
done
grep -rhoE 'http://azure\.archive\.ubuntu\.com/ubuntu' /etc/apt/sources.list /etc/apt/sources.list.d 2>/dev/null |
    head -1 || true
