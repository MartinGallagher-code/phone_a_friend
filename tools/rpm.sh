#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher
#
# Build phoneafriend's RPMs (PAF-035), from a checkout, on EL8 or EL9.
#
#   bash tools/rpm.sh srpm OUTDIR   # the source RPM, which COPR builds
#   bash tools/rpm.sh rpm OUTDIR    # the source RPM and the noarch RPM
#
# The version comes from phone_a_friend/__init__.py and the changelog date
# from CHANGELOG.md, so packaging/phoneafriend.spec.in holds neither. The
# source tarball is the checkout's committed files (git archive), or, with
# no .git (a CI checkout without git), the tree as it is.
set -euo pipefail
cd "$(dirname "$0")/.."
mode=${1:?srpm or rpm}
out=$(mkdir -p "${2:?OUTDIR}" && cd "$2" && pwd)

version=$(sed -n 's/^__version__ = "\(.*\)"$/\1/p' phone_a_friend/__init__.py)
day=$(sed -n 's/^## [^ ]* — \([0-9-]*\)$/\1/p' CHANGELOG.md | head -1)
test -n "$version" && test -n "$day"
date=$(LC_ALL=C date -u -d "$day" '+%a %b %d %Y')

top=$(mktemp -d)
trap 'rm -rf "$top"' EXIT
mkdir -p "$top/SOURCES" "$top/SPECS"
name=phoneafriend-$version
if [ -d .git ] && command -v git > /dev/null; then
    git archive --prefix="$name/" -o "$top/SOURCES/$name.tar.gz" HEAD
else
    tar --exclude-vcs --exclude=__pycache__ --transform "s,^\.,$name," \
        -czf "$top/SOURCES/$name.tar.gz" .
fi
sed -e "s/@VERSION@/$version/g" -e "s/@DATE@/$date/g" \
    packaging/phoneafriend.spec.in > "$top/SPECS/phoneafriend.spec"

rpmbuild --define "_topdir $top" -bs "$top/SPECS/phoneafriend.spec"
cp "$top"/SRPMS/*.src.rpm "$out/"
if [ "$mode" = rpm ]; then
    rpmbuild --define "_topdir $top" --rebuild "$top"/SRPMS/*.src.rpm
    cp "$top"/RPMS/noarch/*.rpm "$out/"
fi
ls "$out"
