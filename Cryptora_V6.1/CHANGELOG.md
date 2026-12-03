# Changelog – Cryptora

## 6.1 – kompatibles Wartungs- und GitHub-Release

- Release-Version auf 6.1 angehoben und Versionstexte in App, Setup, Build, Start, Deinstallation und Release-Paket konsistent gemacht.
- Das bestehende Datenprofil `%LOCALAPPDATA%\Cryptora\V6.0` bleibt absichtlich bestehen. Ein Update von 6.0 auf 6.1 verschiebt, löscht oder migriert keine Tresordaten.
- Übersetzungs-Starttext korrigiert: Er beschreibt nun Cryptora 6.1 und das persistente V6.0-Datenprofil, statt auf eine veraltete V0.5.0-Version zu verweisen.
- Veralteten Sprachtest an die tatsächliche, dokumentierte Beschriftung „French“ angepasst.
- GitHub-Beitragsregeln, Issue-/Pull-Request-Vorlagen, Security-Reporting-Hinweise und Release-Checkliste ergänzt.
- Bestehende ausführliche Sicherheitsnotizen nach `docs/SECURITY_IMPLEMENTATION_NOTES.md` verschoben und `SECURITY.md` auf GitHub-konforme private Meldung von Schwachstellen ausgerichtet.
- Keine Änderung am Dateiformat, an der Kryptografie, an Backup-Format oder am Datenprofil.

## 6.1 – Sicherheits-Härtung nach dem Audit vom 03.12.2026

- NTFS-Junction-/Reparse-Point-Erkennung auf `lstat()`-Attributen aufgebaut, sodass Python 3.11 nicht von `Path.is_junction()` abhängig ist. Importpfade werden vor Traversal und direkt vor dem Entfernen von Originalen erneut geprüft.
- Backup-Erstellung lehnt Reparse-Points im Profil, Vault-Baum und bei Sidecars ab. Datei-Handles werden mit `lstat()`/`fstat()` gegengeprüft.
- Parser von PyInstaller `onefile` auf `onedir` umgestellt. Unter Windows startet der Parser suspendiert, wird vor seiner Ausführung einem Job Object zugewiesen, die Mitgliedschaft wird geprüft und erst anschließend wird der Start-Thread freigegeben.
- PyInstaller auf 6.22.3, pypdfium2 auf 5.15.2, lxml auf 6.2.1 und cryptography auf 46.0.5 aktualisiert.
- Release-Pfadprüfung verwirft Windows-Backslashes, Laufwerks-/UNC-Pfade, Traversal, Build-/Cache-Verzeichnisse und Reparse-Point-Pfade.
- Persönliche Namenseinträge aus der öffentlichen Passwort-Blockliste entfernt.
- Deinstallation löscht in `.github`, `docs` und `tests` nur exakt aufgelistete Projektdateien und entfernt diese Ordner nur, wenn sie leer sind. Pfade mit Reparse-Points werden fail-closed abgelehnt.
- Windows-CI-Smoke prüft nun den produktiven Parser-Startpfad inklusive suspendiertem Start, Job-Zuweisung und Mitgliedschaftsprüfung.
- Die Anwendungsversion bleibt **6.1**; der bestehende Datenpfad `%LOCALAPPDATA%\Cryptora\V6.0` und die verschlüsselten Dateiformate bleiben unverändert.

**Weiter offen:** echte AppContainer-/Restricted-Token-Sandbox, Dependency-Wheel-Hashes mit `--require-hashes`, native Windows-Abnahme, unabhängiger Security-Audit, Code-Signing und kompletter Profil-Rollback-Schutz. Siehe `docs/RELEASE_READINESS.md`.

## 6.0 – neues Profil, neue Zugangsdaten, Sicherheits- und Stabilitätsrunde

### Datenprofil und Zugangsdaten
- Neues isoliertes Profil `%LOCALAPPDATA%\Cryptora\V6.0`.
- Erster Start fragt explizit: leeren Tresor neu einrichten, erkanntes älteres Profil übernehmen oder separat verschlüsselte Sicherung wiederherstellen.
- Kein automatischer Import und keine automatische Löschung älterer Profile.
- Bei einer Profilübernahme bleibt das Quellprofil unverändert. Die V6.0-Kopie wird einmal mit dem bisherigen Passwort geöffnet; anschließend werden neue V6.0-Passwort- und Generalschlüssel-Wrapper gesetzt.
- Bei einer frischen Einrichtung werden ein neuer Master-Key, neues Passwort und neuer Generalschlüssel erzeugt.
- Vollständiger Reset entfernt nur das aktive V6.0-Profil. Vollständige Deinstallation entfernt alle Cryptora-Profile nach ausdrücklicher Bestätigung.

### Kryptografie und Datenintegrität
- Neue Dateiobjekte verwenden `CRYPTOR3` mit per-Objekt-HKDF-Schlüsselableitung auf Basis der Objekt-ID und Objekt-ID-AAD.
- `CRYPTOR1` und `CRYPTOR2` bleiben lesbar; es erfolgt kein automatischer Rewrite der Bestandsobjekte.
- Index-Lifecycle-Marker verhindert stilles Neu-Erstellen von `index_state.json`, wenn der separate Initialisierungsmarker noch existiert.
- Restore entschlüsselt zuerst in ein privates V6.0-Staging-Verzeichnis und veröffentlicht erst nach erfolgreicher GCM-Authentifizierung.
- Cross-Volume-Restore nutzt registrierte temporäre Ziel-Dateien, Hash-Verifikation und anschließendes Rename.
- Import des Tresor-Elternordners wird explizit abgewehrt.

### Backups
- `create_backup` erzeugt jetzt `.cryobak`-Dateien mit separatem Backup-Passwort.
- Gesamter Profil-ZIP-Stream wird mit AES-256-GCM geschützt; Schlüsselableitung mit Argon2id.
- Restore hat Pfad-, Symlink-, Duplikat-, Größen- und Dateianzahl-Prüfungen und überschreibt kein bestehendes Profil.
- Backup-Wiederherstellung ist in der Erststart-Auswahl erreichbar.

### Parser und Tests
- Windows-Parser-Prozess erhält Job-Object-Zeit-, Speicher-, Prozessanzahl- und Kill-on-close-Grenzen.
- Klargestellt: Job Object ist keine vollständige AppContainer-/Restricted-Token-/Netzwerk-Sandbox.
- GUI-Smoke-Tests wurden in GitHub Actions aufgenommen; Linux-Testimportpfad wird aus `__file__` gesetzt.
- Native Windows-CI-Smokes für `Cryptora.exe` und `CryptoraParser.exe` sind ergänzt.

### Release und Deinstallation
- `release_files.json` ist gemeinsame Allowlist für Paketierung und Deinstallation.
- Installationsmarker enthält SHA-256 des Release-Manifests; Manipulation am Manifest stoppt die Deinstallation.
- Source-ZIP wird aus sauberer Allowlist erstellt, ohne `.venv`, `build` oder `dist`.
- PyInstaller-UPX-Kompression wird deaktiviert.

### Noch nicht abgeschlossen
- Dependency-Hashes und `pip install --require-hashes` fehlen.
- Parser hat keine echte Windows-Dateisystem-/Netzwerk-Sandbox.
- Native Windows-10/11-Abnahme und ein vollständiger gehosteter CI-Lauf müssen noch kontrolliert werden.
- Der lokale Rollback-Anker kann eine Wiederherstellung umgehen, wenn das gesamte Profil samt Lifecycle-Marker entfernt/zurückgerollt wird.
- Das Hauptmodul `cryptora.py` bleibt groß; die Trennung in weitere Module ist begonnen, aber nicht abgeschlossen.
