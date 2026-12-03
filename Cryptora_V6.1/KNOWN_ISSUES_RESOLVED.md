# Cryptora 6.1 – Status des Sicherheits-Audits vom 03.12.2026

Dieses Dokument verfolgt die zehn Befunde aus `Cryptora_GitHub_v6.1_Security_Audit.md`. „Code-Fix“ bedeutet, dass eine Änderung und ein Regressionstest im Quellpaket liegen; es ersetzt keinen nativen Windows-Lauf oder unabhängigen Security-Test.

| ID | Ergebnis in diesem Paket | Status und Restprüfung |
|---|---|---|
| F-01 – NTFS-Junction-Schutz Python 3.11 | Gemeinsames `path_safety.py` prüft `lstat().st_file_attributes` auf `FILE_ATTRIBUTE_REPARSE_POINT`. Ordner werden vor dem Abstieg geprüft; beim Löschen von Originaldateien werden Pfadkomponenten erneut geprüft. | **Code-Fix + Windows-Junction-Test vorbereitet.** Native Windows-3.11-CI muss bestanden sein. |
| F-02 – Job-Object-Zuweisung zu spät | Parser ist `onedir`. Prozessstart mit `CREATE_SUSPENDED`; Job-Zuweisung + `IsProcessInJob`; Toolhelp-Enumeration erwartet genau einen primären Thread; `ResumeThread` erst nach erfolgreicher Prüfung. Keine Bytes vor dem Resume. | **Code-Fix + Windows-Frozen-Smoke vorbereitet.** Native Job-Zugehörigkeit muss in Windows-CI bestätigt werden. |
| F-03 – PyInstaller 6.10.0 | Build-Pin auf 6.22.3 aktualisiert. Beide EXEs werden durch `Build_EXE.bat` aus dieser Toolchain gebaut. | **Versions-Fix.** Frozen Windows Build/Smoke noch nicht ausgeführt. |
| F-04 – externe Sidecar-Symlinks | Sidecars, Vault-Wurzel und alle Backup-Verzeichniseinträge werden mit `lstat()` geprüft. Dateiöffnungen prüfen Auflösung sowie `fstat()` gegen `lstat()`-Identität. | **Code-Fix + Tests.** Windows-Junction-Test ist für CI vorgesehen. |
| F-05 – pypdfium2 / untrusted PDFs | pypdfium2 auf 5.15.2 aktualisiert. | **Teilweise.** Die echte AppContainer-/Restricted-Token-Sandbox mit Dateisystem-/Netzwerkisolation fehlt weiterhin. PDF/Office-Parser nicht als sicher sandboxed darstellen. |
| F-06 – lxml | Pin auf 6.2.1 aktualisiert. | **Versions-Fix.** Tests mit genau dieser Lock-Umgebung müssen im CI-Lauf bestätigt werden. |
| F-07 – cryptography | Pin auf 46.0.5 aktualisiert. | **Versions-Fix.** Tests mit genau dieser Lock-Umgebung müssen im CI-Lauf bestätigt werden. |
| F-08 – Windows-Backslash-Pfade | Windows-Backslashes, Laufwerks-/UNC-Präfixe, Traversal, Reparse-Point-Komponenten und Pfade außerhalb des Projektstamms werden verworfen. Manifest-Inhalte müssen explizit und kanonisch sein. | **Code-Fix + Regressionen.** |
| F-09 – personalisierte Passwort-Blockliste | Individuelle Namen-/Passwort-Kombination aus dem öffentlichen Source entfernt. | **Code-Fix + Regressionstest.** |
| F-10 – rekursive Löschung von Quell-Unterordnern | `.github`, `docs`, `tests` werden anhand `directory_files` einzeln bereinigt; Ordner nur bei Leerstand entfernt. Alle Ziele werden auf Reparse-Point-Pfade geprüft. Generierte Build-Verzeichnisse bleiben separat manifest-gesteuert. | **Code-Fix + statische Regressionen.** PowerShell-Deinstallation noch nativ testen. |

## Weitere bekannte Grenzen

- Job Objects setzen Ressourcenlimits, sind aber **keine** AppContainer-/Restricted-Token-Sandbox; der Parser behält weiterhin den Windows-Benutzerkontext und kann dessen Dateien/Netzwerkrechte erben.
- Lockfiles enthalten exakte Versionspins, aber keine Wheel-Hashes. `pip --require-hashes` ist noch nicht erzwungen.
- Der lokale Integritätsanker erkennt keinen gemeinsamen Rollback des gesamten V6.0-Profils inklusive seiner Marker.
- Windows-EXEs sind nicht signiert.
- Der Windows-Build und die nativen Junction-/Job-Object-/Uninstall-Tests müssen in GitHub Actions tatsächlich ausgeführt und geprüft werden.
- Ein unabhängiger Penetrations- oder Kryptografie-Audit liegt nicht vor.

## Release-Einstufung

Cryptora 6.1 bleibt ein **Hardened Release Candidate**. Nicht als stabile, zertifizierte oder unabhängig sicherheitsgeprüfte Version bewerben, bis Sandbox-, Hash-Lock-, Windows-Abnahme- und unabhängige Audit-Gates geschlossen sind.
