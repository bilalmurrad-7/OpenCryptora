# Cryptora 6.1 – Sicherheits- und Qualitätsprüfung

**Audit-Folgeprüfung:** 03.12.2026  
**Basis:** Cryptora 6.1 GitHub-Paket und das vom Nutzer bereitgestellte Audit `Cryptora_GitHub_v6.1_Security_Audit.md`.  
**Umfang der Überarbeitung:** Importpfade, Backup-Erstellung, Parser-Prozessstart, Abhängigkeitspins, Release-Paketierer, Uninstaller und Regressions-/Windows-Smokes.

## Ergebnis

Die zehn Befunde des bereitgestellten Audits wurden in Code und Dokumentation bearbeitet. F-01 bis F-04 und F-08 bis F-10 haben konkrete Code-Fixes und Regressionstests. F-03, F-06 und F-07 haben aktualisierte Versionspins. F-05 ist nur teilweise behoben: pypdfium2 wurde aktualisiert, aber eine echte Windows-AppContainer-/Restricted-Token-Sandbox wurde nicht implementiert.

**Cryptora 6.1 bleibt ein Release Candidate.** Das Paket darf nicht als unabhängig sicherheitsgeprüft oder stabil beworben werden. Der Windows-Build und die nativen Windows-Tests sind in CI vorbereitet, aber nicht aus dieser Linux-Arbeitsumgebung heraus ausführbar.

## Umsetzung je Audit-Befund

### F-01 – NTFS-Junctions und Python 3.11

- Neues `path_safety.py` nutzt `lstat()` und das Windows-Attribut `FILE_ATTRIBUTE_REPARSE_POINT` (`0x0400`), ohne `Path.is_junction()` vorauszusetzen.
- Importvalidierung lehnt Reparse-Points im gewählten Pfad ab.
- `collect_folder()` prüft jedes Kindverzeichnis, bevor `os.walk()` hinabsteigt.
- Direkt vor dem Löschen von Originalen werden Pfadkomponenten erneut geprüft; eine geänderte Datei wird nicht entfernt.
- Windows-only Test erstellt eine NTFS-Junction und prüft, dass externe Originale erhalten bleiben. Auf Linux läuft ein entsprechender Attribut-/Symlink-Test; die echte Junction-Prüfung bleibt dort übersprungen.

### F-02 – Parser-Job-Object-Race

- Parser-Build wurde von `--onefile` auf `--onedir` umgestellt.
- Unter Windows wird `Popen` mit `CREATE_SUSPENDED` gestartet.
- Das Kind wird vor Ausführung einem Job Object zugewiesen; `IsProcessInJob` muss die Mitgliedschaft bestätigen.
- Der CPython-Popen-Wrapper schließt den ursprünglichen Thread-Handle beim Erzeugen. Daher wird der noch suspendierte Prozess per Toolhelp-Thread-Snapshot geprüft: genau ein Thread muss zur PID gehören. Nur bei Suspend-Zähler 1 wird dieser mit `ResumeThread` freigegeben.
- Erst nach erfolgreicher Zuordnung und Resume sendet Cryptora die Dateibytes über stdin.
- Job-Limits: 1,5 GiB Prozessspeicher, User-CPU-Zeit, maximal ein aktiver Prozess und Kill-on-Job-Close.
- `windows_frozen_parser_smoke.py` läuft über `cryptora.run_parser_worker()` und damit über genau diesen Produktionspfad.

**Grenze:** Der Windows-Smoke wurde hier nicht ausgeführt. Der tatsächliche Prozess-/Jobstatus ist erst nach erfolgreichem Windows-CI-Lauf bestätigt.

### F-03 – PyInstaller

`build-requirements.lock` pinnt PyInstaller 6.22.3. Beide Windows-Executables werden bei einem Build neu erzeugt. Die Mindestversion aus dem Advisory ist damit erfüllt; ein nativer frozen Build muss CI-seitig noch verifiziert werden.

### F-04 – Backup-Sidecars

- Profilpfad, Vault-Wurzel, Vault-Unterbaum und Sidecars werden auf Symlink-/Reparse-Point-Eigenschaften geprüft.
- Die Sidecar-Prüfung nutzt nicht mehr `is_file()` allein.
- Dateien werden über einen kontrollierten Handle geöffnet; `lstat()`-/`fstat()`-Identität und Profil-Containment werden kontrolliert.
- Externer Sidecar-Link und Vault-Link werden durch Regressionen abgewiesen. Ein Windows-Junction-Test ist hinzugefügt.

### F-05 bis F-07 – Parser-/XML-/Krypto-Abhängigkeiten

Aktualisierte Runtime-Pins:
- `pypdfium2==5.15.2`
- `lxml==6.2.1`
- `cryptography==46.0.5`

Aktualisierte Build-Pins:
- `PyInstaller==6.22.3`
- `pyinstaller-hooks-contrib==2026.10`

**Offene Sicherheitsgrenze:** Ein Job Object beschränkt nur Ressourcen. Es blockiert den Parser nicht vom Lesen anderer benutzerzugänglicher Dateien und stellt keine Netzwerkisolation her. Eine AppContainer-/Restricted-Token-Implementierung mit expliziten ACLs und Windows-Tests ist weiterhin ein P1-Release-Gate.

### F-08 – Release-Pfade

`package_release.py` akzeptiert ausschließlich kanonische portable relative Pfade. Backslashes, Doppelpunkte, Laufwerks-/UNC-Pfade, absolute Pfade, `.`/`..`, trailing dots/spaces und Build-/Cache-Verzeichnisse werden verworfen. Vor dem Archivieren werden Reparse-Point-Vorfahren geprüft und der aufgelöste Pfad gegen den Projektstamm abgeglichen. Der Manifest-Content ist auf root-Dateien sowie explizite Unterordner-Allowlist beschränkt.

### F-09 – öffentliche Passwort-Blockliste

Individuelle Namens-/Passwort-Einträge wurden entfernt; allgemeine triviale Passwörter bleiben gesperrt.

### F-10 – Deinstallation

- `.github`, `docs` und `tests` werden nicht mehr pauschal rekursiv gelöscht.
- Die Deinstallation löscht dort nur Dateien aus `directory_files`.
- Quellordner werden nur entfernt, wenn sie anschließend leer sind.
- Alle Kandidatenpfade werden vor Entfernung auf Reparse-Point-Komponenten geprüft.
- Generierte Build-Verzeichnisse sind getrennt und über `generated_directories` im Manifest aufgelistet.

Die PowerShell-Deinstallation muss auf einem nativen Windows-System noch durchgespielt werden.

## Prüfergebnisse im aktuellen Workspace

Siehe `TEST_REPORT.md`. Die Dokumentation wird mit den finalen Zählwerten nach der vollständigen Test- und Paketierungsrunde synchron gehalten. Windows-only Junction- und Frozen-Parser-Tests sind vorbereitet, aber auf diesem Linux-Host nicht ausgeführt.

## Nicht behoben / nicht behaupten

1. Keine vollständige AppContainer-/Restricted-Token-/Netzwerk-Sandbox.
2. Keine Wheel-Hashes und kein `pip --require-hashes`.
3. Kein nativer Windows-10-/11-Abnahmelauf und kein lokal gebauter Windows-PyInstaller-Build.
4. Kein bestätigter GitHub-Actions-Lauf nach Push.
5. Kein Schutz gegen vollständigen Rollback des gesamten lokalen Profils inklusive Marker.
6. Kein Code-Signing und kein unabhängiger Penetrations-/Kryptografie-Audit.
