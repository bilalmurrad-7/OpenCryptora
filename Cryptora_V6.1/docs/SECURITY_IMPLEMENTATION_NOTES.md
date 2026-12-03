# Cryptora 6.1 – Security implementation notes

## Scope and status

Cryptora 6.1 ist ein lokaler Tresor-Release-Candidate. Es liegt kein unabhängiges Penetrationstest- oder Kryptografie-Audit vor. Das Projekt darf nicht als sicherheitszertifiziert beworben werden. Für die offenen Themen siehe `KNOWN_ISSUES_RESOLVED.md`.

## Profile isolation and migration

- Neues Datenprofil: `%LOCALAPPDATA%\Cryptora\V6.0`.
- Ältere Profile werden nur nach expliziter Auswahl übernommen.
- „Komplett neu einrichten“ schreibt einen leeren V6.0-Tresor mit neuen Passwort-/Recovery-Wrappern. Alte Profile werden nicht gelesen oder verändert.
- „Daten übernehmen“ kopiert das alte verschlüsselte Vault-Verzeichnis und den lokalen Integritätsanker in das V6.0-Profil. Die Quelle bleibt unverändert. Das V6.0-Kopieprofil markiert `migration_rekey_required`; nach einmaligem Öffnen des alten Wrappers wird ein neues V6.0-Passwort und ein neuer Recovery-Key erstellt. Die neuen Wrapper und das Flag werden gemeinsam über `config.json` atomar gespeichert.
- Backup-Wiederherstellung nutzt dieselbe Neu-Wrapper-Prozedur.
- Reset löscht nur V6.0; ältere Profile bleiben als Rückfallebene. Vollständige Deinstallation entfernt alle Cryptora-Profile nach Passwort- und Bestätigungsdialog.

Die Migration entschlüsselt und verschlüsselt nicht sämtliche Dateiobjekte neu. Bestehende V1/V2-Objekte bleiben lesbar; neue Objekte verwenden V3.

## Passwords and offline attacks

Neue V6.0-Passwörter müssen mindestens 10 Zeichen lang sein. Die lokale Stärkemessung und Blockliste verbessern die Benutzerführung, sind aber keine mathematische Sicherheitsgarantie. Argon2id verlangsamt Offline-Versuche, verhindert sie jedoch nicht. `config.json` enthält Passwort-/Recovery-Wrapper und KDF-Parameter. Wer den Vault-Ordner oder ein Backup besitzt, kann Offline-Passwortkandidaten prüfen. Die lokale Drei-Versuche-Sperre ist keine Offline-Sicherheitsgrenze.

Passwörter werden vor der UTF-8-Kodierung NFC-normalisiert. Bereits vorhandene Legacy-Wrapper werden beim Unlock mit der bisherigen Eingabe kompatibel geprüft; ein Passwortwechsel speichert den normalisierten Wrapper.

## File encryption format

- AES-256-GCM authenticates files and index data.
- New object writes use `CRYPTOR3`: HKDF derives a distinct AES file key using the master key and the 32-hex object ID; AAD also binds the object ID.
- Legacy `CRYPTOR1` and `CRYPTOR2` objects remain readable. They retain the older derivation scheme for backwards compatibility.
- There is no bulk rewrite of old objects during an application update. Newly imported or edited objects use V3.

Changing the format in the future requires a separately versioned, transactional migration with recovery tests.

## Parser process limits (not a full sandbox)

The parser worker receives only the selected decrypted file bytes and a bounded JSON request. It does not receive the master key, password wrapper, manifest or vault path. It runs in a separate process. The parser is built as PyInstaller `onedir` so that the parser runtime does not use a one-file extraction bootloader child. On Windows:
- `Popen` creates the process with `CREATE_SUSPENDED`;
- Cryptora assigns the still-suspended process to a Job Object;
- `IsProcessInJob` must confirm membership;
- the process's sole primary thread is located through Toolhelp thread enumeration and resumed only when exactly one thread exists and its suspend count is one;
- only after that does Cryptora send untrusted document bytes over stdin;
- CPU user-time is bounded by the request timeout, process memory is capped at 1.5 GiB, `ActiveProcessLimit` is one, and closing the Job Object terminates the job.

The hosted Windows parser smoke calls the production `run_parser_worker` path against the frozen parser. It is designed to verify the real suspended-start / Job Object / membership / resume sequence. This workflow must pass on Windows before calling the parser process model verified.

**This is resource containment, not a security sandbox.** The worker still runs as the same Windows user and is not placed in an AppContainer or restricted token. It is not guaranteed to be blocked from reading other user-accessible files or using the network. A parser/library vulnerability could therefore still affect the user's account. A real restricted-token/AppContainer implementation remains open and is a security release blocker.

## Index rollback marker

A local `index_state.json` generation/HMAC anchor is supplemented by `index_state_initialized.json`. If the anchor disappears while the lifecycle marker remains, Cryptora fails closed rather than silently rebuilding it. This detects deletion or rollback of the anchor alone. It does **not** prevent rollback if the entire local V6.0 profile, including both files, is replaced or deleted. Strong external high-water storage is not implemented.

## Restore and temporary plaintext

- Restore decrypts into `%LOCALAPPDATA%\Cryptora\V6.0\restore-staging` first.
- Only after AES-GCM authentication does it publish to the requested target.
- Cross-volume publication uses a registered `*.cryptora-tmp-<random>` sibling, verifies the copied digest and then renames it. Pending temp paths are kept in a local journal and retried on next startup.
- The encrypted-backup restore process creates a temporary authenticated ZIP in the V6.0 staging folder. It contains ciphertext objects and wrapper metadata, not loose restored file contents; it is journaled and removed in normal/error paths.

The journal is best-effort cleanup, not forensic erasure. A crash, filesystem snapshot, SSD wear-leveling, paging, antivirus scanner, or backup agent may retain bytes.

## Backups

`.cryobak` is a whole-profile archive encrypted independently from the vault password. The ZIP stream is encrypted with AES-256-GCM, with an Argon2id-derived key and an authenticated format header. Restore verifies the authentication tag before ZIP extraction, rejects unsafe paths, duplicates and symlinks, enforces file/count/size bounds, and refuses to overwrite a non-empty vault profile.

The backup password is not stored in the backup. If it is lost, the backup cannot be opened. After restoring to a new V6.0 profile, the previous vault password is used once to unwrap the master key; V6.0 then requests a new password and recovery key.

## Release integrity and uninstaller

- Runtime and build dependencies use exact version pins in `requirements.lock` and `build-requirements.lock`. Pins updated for this security review include PyInstaller 6.22.3, pypdfium2 5.15.2, lxml 6.2.1, and cryptography 46.0.5.
- Package hashes for every platform wheel are not yet embedded and pip is not yet invoked with `--require-hashes`. This remains a high-priority supply-chain task; version pins alone do not provide hash-verified installation.
- `release_files.json` is the package and uninstall allowlist. Setup stores its SHA-256 in `.cryptora_install.json`; uninstaller validates token, version and manifest hash before acting.
- Source folders `.github`, `docs`, and `tests` are cleaned by deleting only exact `directory_files` entries; source directories are removed only if empty. Every delete target is checked for reparse points along its path. Explicitly listed generated directories are handled separately.
- The full uninstaller does remove all Cryptora app-data profiles after explicit full-uninstall confirmation; it refuses reparse-point paths rather than following them.
- EXE code signing is not configured.

## Known remaining risks

1. No full AppContainer/restricted-token/network sandbox for parsers.
2. Dependency hashes and `pip --require-hashes` are not implemented.
3. Native Windows 10/11 acceptance has not yet been performed locally; CI Windows runner tests are configured but their hosted run must be reviewed.
4. If the entire profile and lifecycle marker are rolled back together, the local rollback detector cannot know the profile had previously advanced.
5. No independent audit or code signing.
