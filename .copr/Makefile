# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher
#
# COPR's "make srpm" method (PAF-035): COPR clones the repository and runs
#   make -f .copr/Makefile srpm outdir=DIR
# in a chroot, as root. tools/rpm.sh writes the spec and the source RPM.
srpm:
	dnf -y install git rpm-build
	bash tools/rpm.sh srpm $(outdir)
