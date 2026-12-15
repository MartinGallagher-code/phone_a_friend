# Contributing

Thank you for helping. Bug reports and ideas are welcome as
[issues](https://github.com/MartinGallagher-code/phone_a_friend/issues).
Report a security problem privately instead, as
[SECURITY.md](https://github.com/MartinGallagher-code/phone_a_friend/blob/main/SECURITY.md)
says.

## The contributor licence agreement

phone_a_friend is GPL-3.0-or-later, and is also offered under commercial
licences. So that a contribution can be offered both ways, every pull
request needs its author's agreement to the
[contributor licence agreement](https://github.com/MartinGallagher-code/phone_a_friend/blob/main/CLA.md).
You keep the copyright in your work. Agree by leaving this line in the
pull request's description (the template has it):

> I have read CLA.md and agree to it for this contribution and my later ones.

Once is enough: it covers your later pull requests too. A pull request
without it is not merged. If you contribute for an employer, check first
that they allow it.

## Making a change

The README's *Test* section and `CLAUDE.md` set out the checks, and CI runs
them all:

- Every pull request raises `__version__` in `phone_a_friend/__init__.py`
  and opens `CHANGELOG.md` with that version's own dated section.
- Coverage stays at 100%: a change to the code comes with its tests.
- Python 3.9 is the floor, and `cryptography` the only dependency.
- Only FIPS-approved primitives, in `phone_a_friend/crypto.py`.
- The shared directory's files are an interface: a change that stops an
  earlier version reading them is a major version.
