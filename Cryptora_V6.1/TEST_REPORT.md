# Cryptora 6.1 – Testbericht

**Version:** 6.1 (Datenprofil bleibt V6.0)  
**Teststand:** 03.12.2026  
**Ausführungsumgebung:** Linux, Python 3.13.5 und Xvfb für GUI-Smokes; native Windows-Tests sind als CI-Schritte vorbereitet, aber hier nicht ausgeführt.

## Ergebnisübersicht

| Prüfung | Ergebnis | Umfang / Hinweis |
|---|---|---|
| Python-Kompilierung | Bestanden | Alle relevanten Root-Module und Testdateien mit `py_compile` (Python 3.13.5) |
| Unit-/Integrations-/Sicherheitstests | Bestanden | **153 Tests ausgeführt: 151 bestanden, 2 Windows-spezifische Junction-Tests unter Linux übersprungen** über `python -m unittest discover -s tests -v` |
| GUI-Smoke: Hauptfenster | Bestanden | Start und grundlegende UI-Abläufe unter Xvfb |
| GUI-Smoke: Bild-/GIF-Viewer 0.5.8 | Bestanden | Bildanzeige, Zoom-/Viewer-Regressionen |
| GUI-Smoke: Bild-/GIF-Viewer 0.5.10 | Bestanden | Parser-Kommunikation, Frames und Viewer-Steuerung |
| GUI-Smoke: Layout 0.5.6 | Bestanden | Archiv-/Layoutregressionen |
| GUI-Smoke: Profile-Auswahl 6.0 | Bestanden | Fresh-Setup gegenüber opt-in Legacy-Migration |
| GUI-Smoke: Migration/Rekey 6.0 | Bestanden | Altes Profil kopieren, altes Passwort einmal entsperren, neues Passwort + neuen Generalschlüssel setzen |
| ZIP-Integrität | Bestanden | Ausgangs-ZIP geprüft; 6.1-Release-ZIP nach Erstellung erneut mit `ZipFile.testzip()` geprüft |
| Paket-Allowlist | Bestanden | Root-Dateien gegen `release_files.json`; `tests`, `.github` und `docs` über freigegebene Ordner aufgenommen; generierte Umgebungen ausgeschlossen |
| Windows-EXE/Parser-EXE | Noch offen | Windows-CI-Smokes angelegt, aber kein echter Windows-Build in dieser Ausführungsumgebung |

## Bestehende Tests / konkrete Abdeckungen

### Profil-Migration und neue Zugangsdaten
- V0.5.0-Profil wird erkannt, wenn ein plausibler verschlüsselter Tresor vorhanden ist.
- Fresh-Modus legt keine alten Daten oder Zugangsdaten in V6.0 an.
- Legacy-Migration kopiert verschlüsselte Objekte und Integritätsdateien; das Quellprofil bleibt unverändert.
- Nach einmaligem Unlock mit dem alten Passwort wird ein neues V6.0-Passwort verlangt.
- Das neue Passwort muss mindestens 10 Zeichen lang sein und darf bei der Legacy-Migration nicht identisch mit dem alten Passwort sein.
- Ein neuer Generalschlüssel wird angezeigt; die neuen Wrapper werden erst nach ausdrücklicher Bestätigung gespeichert.
- Bei abgebrochenem Rekey bleibt das bisherige Profil und die V6.0-Kopie wiederholbar.

### Kryptografie und Datenintegrität
- Neue V3-Objekte besitzen unterschiedliche HKDF-Dateischlüssel für unterschiedliche Objekt-IDs.
- Falsche Objekt-ID wird beim Öffnen abgewiesen.
- Legacy V1/V2-Testobjekte bleiben lesbar.
- Fehlender Index-Anker bei vorhandenem Lifecycle-Marker wird fail-closed behandelt.
- Restore veröffentlicht kein Zielobjekt, wenn der GCM-Tag ungültig ist.
- Temporäre Restore-Dateien werden registriert und bei normalem Ende entfernt.

### Separat verschlüsselte Backups
- Backup-Roundtrip mit unabhängigem Backup-Passwort.
- Backup-Inhalt hat `CRYBACK6`-Header und enthält keine unverschlüsselte Kopie des Index-Fixtures.
- Falsches Backup-Passwort wird abgewiesen.
- Veränderte Backup-Bytes werden durch AES-GCM erkannt.
- Restore überschreibt kein nicht leeres Zielprofil.
- Restore setzt das neue V6.0-Profil auf einmaliges Unlock + frische Credential-Wrapper.

### Release und Deinstallation
- `release_files.json` ist die gemeinsame Paket- und Uninstall-Allowlist.
- Manipuliertes oder fehlendes Manifest invalidiert den Installationsmarker.
- Unknown-Dateien im Installationsordner werden nicht durch die statische Allowlist gelöscht.
- Package-Skript verwendet die Manifest-Whitelist und schließt `.venv`, `build`, `dist`, `__pycache__` und temporäre Artefakte aus.

## GUI-Smoke-Befehle

Die folgenden Skripte wurden jeweils unter Xvfb gestartet:

```bash
xvfb-run -a python tests/gui_smoke_055.py
xvfb-run -a python tests/gui_image_viewer_smoke_058.py
xvfb-run -a python tests/gui_image_viewer_smoke_0510.py
xvfb-run -a python tests/gui_layout_smoke_056.py
xvfb-run -a python tests/gui_profile_choice_smoke_60.py
xvfb-run -a python tests/gui_migration_rekey_smoke_60.py
```

## Audit-Hardening vom 03.12.2026

- F-01: Reparse-Point-/Junction-Prüfung über `lstat()`-Attribute ergänzt, einschließlich Python-3.11-Fallback, Import-Abbruch und Lösch-Rechecks.
- F-02: Parser auf PyInstaller-`onedir` umgestellt; Windows-Prozess startet suspendiert, wird vor Eingabezuweisung einem Job Object zugeordnet und die Mitgliedschaft wird geprüft.
- F-03/F-05/F-06/F-07: PyInstaller, pypdfium2, lxml und cryptography auf die im Lockfile dokumentierten korrigierten Pins aktualisiert.
- F-04: Backup prüft Vault-Wurzel, Verzeichnisbaum und Sidecars auf Reparse-Points und verifiziert Datei-Identität beim Öffnen.
- F-08: Windows-Backslash-, Laufwerks-, UNC- und Traversal-Pfade werden beim Release-Packaging abgewiesen.
- F-09: Passwort-Blockliste auf eine feste generische Liste begrenzt; keine personenbezogenen Einzel-Einträge.
- F-10: Quell-Unterordner `.github`, `docs` und `tests` werden nur anhand exakter Dateiliste bereinigt; Verzeichnisse nur, wenn leer.

## Native Windows-CI

`.github/workflows/tests.yml` enthält nun zusätzlich:
- Windows-Läufe auf `windows-latest` für Python 3.11–3.13.
- Build von `Cryptora.exe` und `CryptoraParser.exe` auf Python 3.12.
- `windows_frozen_parser_smoke.py` für die tatsächliche Parser-EXE.
- `windows_frozen_app_smoke.py` für den Start der gefrorenen Hauptanwendung.
- Native Tk- und Migrations-Smokes auf dem Windows-Runner.

**Diese Windows-Jobs müssen nach Push/Merge auf GitHub tatsächlich laufen und geprüft werden.** `windows-latest` ist außerdem kein Ersatz für eine dokumentierte Abnahme auf einer sauberen Windows-10- und Windows-11-VM.

## Nicht als bestanden ausgeben

- Kein Windows-10-/11-VM-Test in dieser Arbeitsumgebung.
- Kein vollständiger PyInstaller-Build auf Windows in dieser Arbeitsumgebung.
- Keine echte AppContainer-/Restricted-Token-/Netzwerk-Sandbox für den Parser.
- Kein Dependency-Hash-Lock mit `pip --require-hashes`.
- Kein Code-Signing-Zertifikat.
- Kein unabhängiger Penetrationstest oder Kryptografie-Audit.


## 6.1-Update-Prüfung

- `VERSION`, Release-Manifest, Anwendungs-Fallback und Batch-Metadaten tragen 6.1.
- `APP_VERSION` wird aus `VERSION` gelesen.
- Der Datenpfad bleibt absichtlich `%LOCALAPPDATA%\Cryptora\V6.0`, damit ein kompatibles Update vorhandene Tresordaten nicht ausblendet.
- Das Setup aktualisiert den Installationsmarker auf 6.1 und enthält keine Routine, die beim normalen Update den Tresor löscht oder migriert.
- Der Sprachtest wurde an die tatsächliche, im Setup dokumentierte Anzeige `French` angepasst; die vorherige Test-Assertion erwartete irrtümlich `Français`.
- Nach dem Audit-Hardening: **153 Tests ausgeführt (151 bestanden, 2 Windows-spezifische Junction-Tests auf Linux übersprungen)**, Python-Kompilierung bestanden und alle sechs GUI-Smokes unter Xvfb bestanden.
- Die 6.1-Release-Paketierung wurde nach dem Hardening erneut ausgeführt; ZIP-Integrität, Manifest-Abgleich und SHA-256 werden mit den ausgelieferten Begleitdateien nachgewiesen.

