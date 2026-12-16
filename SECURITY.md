# Security policy

phone_a_friend (`phoneafriend` on PyPI, the `paf` command) is end-to-end
encrypted chat, and its security depends on its code being right. If you
find a way to break it, please tell us privately first, so a fix can be
released before the problem is public.

## How to report a vulnerability

Report it through **GitHub private vulnerability reporting**:
<https://github.com/MartinGallagher-code/phone_a_friend/security/advisories/new>
(the repository's **Security** tab, then **Report a vulnerability**). Only
the maintainer can read the report.

**Do not** open a public issue, pull request or discussion about a
vulnerability, and do not post it anywhere else until it is fixed.

A good report says:

- which version you tested (`paf --version`) and how paf was installed
  (`pip`, `paf.pyz` or a checkout);
- the operating system, the Python version, and whether OpenSSL was in FIPS
  mode;
- what an attacker can do, and what access they need first (an account on
  the same machine, write access to the shared directory, root, ...);
- the steps to reproduce it, ideally with a script or a shared directory
  made for the test. Never send real keys, passphrases or messages.

## What happens next

| Step | Target |
| --- | --- |
| We confirm we have your report | within 5 working days |
| We tell you whether we accept it, and how serious we think it is | within 14 days |
| A fixed release | within 90 days of the report, sooner for serious problems |

We keep you told as the work goes on and agree with you when the problem
is made public. Normally that is when the fix is released, through a GitHub
security advisory (with a CVE when it qualifies) and the release's
`CHANGELOG.md` section. If 90 days is not enough, we say why and agree a
new date with you. We name you in the advisory unless you ask us not to.

## Supported versions

Fixes go into a new release of the newest minor version, and only there.

| Version | Supported |
| --- | --- |
| the newest minor release on PyPI | yes |
| anything older | no: upgrade to the newest release |

Every 2.x release can read shared directories and `config.enc` files that
earlier versions wrote, so upgrading does not cost you any data.

## Scope

**In scope**: the code in this repository and what it ships:

- the `phone_a_friend` package and the `paf` command, from PyPI or a
  checkout, and the `paf.pyz` attached to each GitHub release;
- the formats of the shared directory and of `config.enc`;
- the release process (`.github/workflows/`, `tools/`), for example a way
  to get code into a published release that the maintainer did not write.

Examples: reading a message or a key you were not given; making paf accept
a key, invite, notice or message that does not come from the user it names;
recovering a passphrase faster than PBKDF2 allows; making a client crash or
corrupt its config from the shared directory; or anything that contradicts
what the [security model](https://phone-a-friend.readthedocs.io/en/latest/security.html)
says paf does.

**Out of scope:**

- What the security model already lists as not protected: forward secrecy,
  key rotation, per-message authentication within a group, a user's first
  key being taken on trust, traffic analysis, and what root, or several
  people sharing one Unix account, can do (*Out of scope* and *What the
  filesystem cannot stop* in
  [the security docs](https://phone-a-friend.readthedocs.io/en/latest/security.html)).
  Ideas for improving these are welcome as ordinary issues.
- Vulnerabilities in Python, OpenSSL, the `cryptography` package or the
  operating system: report those to their own projects. If paf uses one of
  them unsafely, that is in scope.
- The website, the documentation site and the book, unless a mistake in them
  would lead someone to use paf unsafely.
- Problems that need an attacker to already control your account or your
  terminal.

## Safe harbour

If you act in good faith, staying within this policy, we will not take
legal action against you or ask anyone else to, for research that:

- uses only your own accounts, shared directories and data, or those of
  people who have agreed to the test;
- does not read, change or delete other people's data, and stops as soon as
  it reaches data that is not yours;
- does not disrupt systems other people depend on; and
- gives us a reasonable time to fix the problem before it is made public.

If you are not sure whether something is allowed, ask in your report before
you do it.
