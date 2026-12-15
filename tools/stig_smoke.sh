#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher
#
# paf on a DISA STIG-hardened Rocky Linux 9 (PAF-030). Run as root in a
# Rocky 9 container whose /home is mounted noexec, with paf.pyz as the
# argument. It hardens the container with the SCAP Security Guide's STIG
# profile, then has three users, each in a login shell (so with the STIG's
# umask 077), register, chat, make a group and remove a member in a shared
# directory set up as docs/stig.rst says, with OpenSSL in FIPS mode and
# PAF_FIPS_REQUIRED=1, and checks the modes paf gave what it made.
set -euo pipefail
PYZ=$(readlink -f "$1")

dnf -y -q install openscap-scanner scap-security-guide python3-cryptography
DS=/usr/share/xml/scap/ssg/content/ssg-rl9-ds.xml
rpm -q scap-security-guide
# exit status 2: some rules still fail (a container is not a vendor-supported
# RHEL, and has no kernel, boot loader or mounts to harden); that is expected
oscap xccdf eval --remediate --profile xccdf_org.ssgproject.content_profile_stig \
    "$DS" > /root/stig.log 2>&1 || test $? -eq 2
grep -c '^Result.*fixed' /root/stig.log | sed 's/^/STIG rules remediated: /'
# accounts_umask_etc_login_defs (RHEL-09-412065) is not applicable in a
# container; set it as a STIG host has it
sed -i 's/^UMASK.*/UMASK\t\t077/' /etc/login.defs

install -m 0644 "$PYZ" /usr/local/lib/paf.pyz
cat > /etc/profile.d/paf.sh <<'EOF'
export PAF_DIR=/srv/paf PAF_FIPS_REQUIRED=1 OPENSSL_FORCE_FIPS_MODE=1
paf() { python3 /usr/local/lib/paf.pyz "$@"; }
EOF
groupadd -f chatters
for u in alice bob carol; do id "$u" > /dev/null 2>&1 || useradd -m -G chatters "$u"; done

umask 077
rm -rf /srv/paf
mkdir -p /srv/paf
chgrp chatters /srv/paf
chmod 3770 /srv/paf
printf '{"text": "CUI", "color": "purple"}\n' > /srv/paf/banner.json
chmod 644 /srv/paf/banner.json

as() {  # as USER COMMAND...: in USER's login shell, with their passphrase
    local u=$1
    shift
    su - "$u" -c "export PAF_PASSPHRASE='$u tangerine kettle orbit'; set -e; $*"
}

test "$(as alice umask)" = 0077
mount | grep ' /home ' | grep noexec > /dev/null
as alice 'paf --version' | grep 'FIPS mode on' > /dev/null
as alice 'paf -u alice register'
as bob 'paf -u bob register'
as carol 'paf -u carol register'
as alice 'paf -u alice invite bob'
as bob 'paf -u bob accept --from alice'
as alice 'paf -u alice invite carol'
as carol 'paf -u carol accept'
as alice 'paf -u alice create-group ops'
as alice 'paf -u alice invite bob -g ops'
as alice 'paf -u alice invite carol -g ops'
as bob 'paf -u bob accept'
as carol 'paf -u carol accept'
as alice 'paf -u alice send --to bob hello-dm'
as bob 'paf -u bob read --to alice' | grep '\[alice\] hello-dm' > /dev/null
as bob 'paf -u bob send -g ops hello-group'
as carol 'paf -u carol read -g ops' | grep '\[bob\] hello-group' > /dev/null
as alice 'paf -u alice remove carol -g ops' | grep 'new group key sent to bob' > /dev/null
as alice 'paf -u alice send -g ops after-carol'
as bob 'paf -u bob read -g ops' | grep after-carol > /dev/null
test "$(as alice 'paf -u alice status' | sed -n 1p)" = CUI
# paf.pyz copied into a noexec home still runs: python3 reads it
as alice 'cp /usr/local/lib/paf.pyz ~/paf.pyz && python3 ~/paf.pyz --version' > /dev/null

mode() { stat -c '%A %U %G' "$1"; }
test "$(mode /srv/paf)" = "drwxrws--T root chatters"
for d in users invites replies dm groups; do
    mode "/srv/paf/$d" | grep '^drwxrwxrwt ' > /dev/null
done
test "$(mode /srv/paf/users/bob/config.enc)" = "-rw------- bob bob"
test "$(mode /srv/paf/users/bob/identity.json)" = "-rw-r--r-- bob bob"
# no directory paf made is private to its maker (umask 077 did not leak)
test -z "$(find /srv/paf -mindepth 1 -type d ! -perm -0055)"
# no message in the clear
if grep -rl 'hello-' /srv/paf --include='*.json'; then exit 1; fi
# no file is world-writable (file_permissions_unauthorized_world_writable)
test -z "$(find /srv/paf -type f -perm -0002)"
# the crypto policy the STIG sets (RHEL-09-215105, RHEL-09-672030)
test "$(update-crypto-policies --show)" = FIPS
# every world-writable directory has the sticky bit (RHEL-09-232245)
test -z "$(find /srv/paf -type d -perm -0002 ! -perm -1000)"
echo "paf works on the STIG-hardened host"
