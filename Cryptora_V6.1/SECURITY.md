# Security policy – Cryptora 6.1

## Supported version

Security reports should target the latest supported 6.x release. The 6.1 release
keeps the existing V6.0 on-disk data profile for compatibility; the application
release number and data-profile generation are intentionally different.

## Reporting a vulnerability privately

**Please do not publish an unpatched vulnerability in a public GitHub issue, pull
request, discussion, screenshot, or social post.**

The repository owner should enable GitHub's **Private vulnerability reporting**
or Security Advisories under the repository's **Security** tab. When enabled,
use **Report a vulnerability** to submit a private report. If that feature is not
enabled, contact the repository owner through a verified private contact channel
listed in the repository profile. Do not send sensitive exploit details to an
unverified address.

Include the affected Cryptora version, Windows version, relevant component,
minimal reproduction steps, expected and actual behavior, and whether the issue
affects confidentiality, integrity, or availability. Remove passwords, recovery
keys, vault contents, personal data, and other secrets from logs and attachments.

Please allow the maintainer a reasonable opportunity to investigate and prepare a
fix before public disclosure. Coordinated disclosure is appreciated.

## Current security limitations

Cryptora 6.1 is a release candidate and has **not** received an independent
penetration test or cryptographic audit. In particular:

- The parser is built as `onedir`, starts suspended on Windows, is assigned to a
  Job Object, and has membership checked before its primary thread is resumed.
  This is resource containment only: it is not an AppContainer/restricted token
  and does not guarantee filesystem or network isolation under the same account.
- Dependency lock files pin updated versions, but do not yet include complete
  platform wheel hashes or enforce `pip --require-hashes`.
- Native Windows 10/11 acceptance and the hosted GitHub Actions Windows build
  must be run and reviewed for each release.
- The local rollback marker cannot detect deletion or rollback of the complete
  profile and its marker together.
- Executables are not code-signed.

See `docs/SECURITY_IMPLEMENTATION_NOTES.md`, `AUDIT_NOTES.md`, and
`docs/RELEASE_READINESS.md` for the detailed implementation notes and open gates.

## Safe testing

Test with disposable sample files first. Keep a separate encrypted backup. Never
attach a real vault, password, recovery key, or private documents to an issue.
