# Cryptora 6.1 – release readiness

## Release identity

- Application release: **6.1** (`VERSION`).
- Persistent data-profile generation: **V6.0** (`%LOCALAPPDATA%\Cryptora\V6.0`).
- 6.1 remains a compatible maintenance release. It does not change the on-disk vault path or encrypted object format.
- Current status: **Hardened Release Candidate**, not a stable or independently audited release.

## Findings from the 03.12.2026 6.1 security audit

| Audit ID | Change in this package | Verification / remaining boundary |
|---|---|---|
| F-01 NTFS junctions | Added version-independent `lstat().st_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT` checks for Windows 3.11+, import traversal, and pre-delete rechecks. | Windows junction regression runs in CI; Linux can only run the mocked reparse-attribute test. Native Windows result is pending. |
| F-02 parser Job Object race | Parser changed to `onedir`; process is created suspended, assigned to a Job Object, membership is checked with `IsProcessInJob`, and the only primary thread is resumed only after verification. | Frozen Windows parser smoke exercises the production launcher. Must pass on GitHub Windows runner; no native Windows execution was possible here. |
| F-03 PyInstaller | Build pin raised to 6.22.3 for both frozen executables. | A real Windows build and frozen smoke are configured in CI but have not run here. |
| F-04 backup links | Backup profile, vault root, tree entries, and all sidecars reject symlinks/reparse points; file opens are checked against `lstat`/`fstat` identity. | Symlink and vault-root tests pass on this host; Windows junction test is configured for CI. Filesystem race resistance is bounded by path/handle checks, not a formal kernel sandbox. |
| F-05 PDF parser | pypdfium2 pin updated to 5.15.2. | **Still open:** no AppContainer/restricted-token filesystem/network sandbox. Do not describe PDF/Office parsing as securely sandboxed. |
| F-06 lxml | Pin updated to 6.2.1. | The pinned CI install and Office regression suite must pass on hosted runners. |
| F-07 cryptography | Pin updated to 46.0.5. | The pinned CI install and cryptography suite must pass on hosted runners. |
| F-08 release paths | Validator rejects Windows drive/UNC/backslash/traversal syntax, generated folders, reparse ancestors, and paths outside the project root. | Unit regressions pass on this host. |
| F-09 public password list | Removed individually identifying entries; generic weak-password checks remain. | Regression test passes. |
| F-10 uninstall scope | Deletes exact allow-listed source files; `.github`, `docs`, and `tests` are removed only if empty. All deletion targets are checked for reparse-point ancestors. | Static/unit checks pass. Native PowerShell uninstall still needs a Windows test. |

## Checks performed in this workspace

See `TEST_REPORT.md` for exact current counts. The completed checks include Python compilation, the unit/integration/security suite, six GUI smokes under Xvfb, clean package generation, ZIP integrity and SHA-256 calculation.

## Security and platform gates still open

1. **Parser sandbox:** Job Objects are resource controls only. A real AppContainer or restricted-token implementation with default-deny filesystem and network access is not implemented.
2. **Dependency integrity:** Exact versions are pinned, but wheel hashes are absent and `pip --require-hashes` is not enforced.
3. **Native Windows:** Run the Windows 3.11/3.12/3.13 matrix, confirm the suspended parser joins the Job Object before execution, pass the junction test, build both EXEs, exercise GUI and uninstall, and perform clean Windows 10/11 acceptance.
4. **CI provenance:** Verify the actual hosted GitHub Actions results after push; this workspace cannot assert a remote CI pass.
5. **Full-profile rollback:** The local marker cannot detect simultaneous rollback/deletion of the entire profile and its markers.
6. **Independent review and signing:** No independent penetration/cryptography audit and no Windows code-signing certificate.

Do not publish this package as audited, certified, or stable until the release gates and native platform checks are complete. Keep it marked as a **Release Candidate**.
