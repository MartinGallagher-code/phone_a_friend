#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher
#
# The phoneafriend RPM on a clean EL8 or EL9 (PAF-035). Run as root with the
# noarch RPM as the argument: it installs it with dnf, which must pull in the
# distribution's cryptography package and nothing from pip, then checks the
# command and the man page, and has two users chat in a shared directory set
# up as the administrator's guide says, with OpenSSL in FIPS mode and out.
set -euo pipefail
RPM=$(readlink -f "$1")

# container images set tsflags=nodocs, which would leave out the man page
dnf -y -q --setopt=tsflags= install "$RPM" man-db
rpm -q phoneafriend
rpm -qR phoneafriend | grep cryptography | while read -r dep _; do rpm -q --whatprovides "$dep"; done
command -v paf
paf --version
man -w paf
MANWIDTH=80 man paf 2>/dev/null | col -b | grep 'encrypted chat over a shared directory' > /dev/null

groupadd -f chatters
for u in alice bob; do id "$u" > /dev/null 2>&1 || useradd -m -G chatters "$u"; done
rm -rf /srv/paf
mkdir -p /srv/paf
chgrp chatters /srv/paf
chmod 3770 /srv/paf

for mode in off on; do
    rm -rf /srv/paf/* /srv/paf/.[!.]* 2> /dev/null || true
    E="PAF_DIR=/srv/paf PAF_AUDIT=off PAF_FIPS_WARNING=0"
    if [ "$mode" = on ]; then E="$E OPENSSL_FORCE_FIPS_MODE=1"; fi
    as() { su - "$1" -c "env $E paf -u $1 --passphrase '$1 tangerine kettle orbit' ${*:2}"; }
    as alice register
    as bob register
    as alice invite bob
    as bob accept --from alice
    as alice send --to bob "'hello over rpm'"
    as bob read --to alice | grep 'hello over rpm' > /dev/null
    if grep -rl 'hello over rpm' /srv/paf; then
        echo "plaintext found in the shared directory" >&2
        exit 1
    fi
    echo "FIPS forced $mode: alice and bob chatted through the RPM's paf"
done
