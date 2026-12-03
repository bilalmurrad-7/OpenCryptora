# Cryptora 6.1

Cryptora ist ein lokaler, verschlüsselter Dateitresor für Windows. Cryptora 6.1 ist ein kompatibles Wartungsrelease für das in 6.0 eingeführte, getrennte Datenprofil und fragt beim ersten Start ausdrücklich, ob ein leerer Tresor erstellt, ein älteres Profil kopiert oder eine separat verschlüsselte Sicherung wiederhergestellt werden soll.

**Update-Hinweis:** 6.1 verwendet weiterhin `%LOCALAPPDATA%\Cryptora\V6.0`. Das ist beabsichtigt: Ein kompatibles Update soll vorhandene 6.0-Daten nicht durch einen neuen leeren Profilpfad ausblenden. Es gibt keine automatische Migration und keinen Reset durch das Update.

## Update von 6.0 auf 6.1 und Datenprofil

Das bestehende Datenprofil bleibt bei Updates von 6.0 auf 6.1 unverändert. Dadurch bleiben vorhandene Tresordaten und Zugangsdaten am bisherigen Speicherort erreichbar:

```text
%LOCALAPPDATA%\Cryptora\V6.0\vault
```

Ältere Profile (zum Beispiel `V0.5.0`) werden **nicht automatisch übernommen, verändert oder gelöscht**. Wenn ein älteres Profil erkannt wird, erscheint vor dem Tresor-Setup die Auswahl:

1. **Komplett neu einrichten (empfohlen):** Das V6.0-Datenprofil startet bei einer frischen Einrichtung mit einem leeren Tresor. Du setzt ein neues Passwort und einen neuen Generalschlüssel. Keine alten Dateien, Zugangsdaten oder Einstellungen werden importiert.
2. **Ausgewähltes Profil übernehmen:** Cryptora kopiert den verschlüsselten Tresor und die notwendigen Integritätsdateien in das neue V6.0-Profil. Der alte Quellordner bleibt als Rückfallebene unverändert. Du entsperrst die Kopie einmal mit dem bisherigen Passwort. Anschließend musst du ein neues V6.0-Passwort und einen neuen Generalschlüssel einrichten. Die kopierten verschlüsselten Objekte und der Index bleiben in ihrem bisherigen Format lesbar.
3. **Verschlüsselte Sicherung wiederherstellen:** Eine mit dem unabhängigen V6.0-Backup-Passwort verschlüsselte `.cryobak`-Datei wird in das leere V6.0-Profil zurückgespielt. Das Backup bleibt unverändert. Danach entsperrst du einmal mit dem bisherigen Tresor-Passwort und richtest neue V6.0-Zugangsdaten ein.

Eine abgebrochene Ersteinrichtung ohne gespeicherten Tresor zeigt die Auswahl beim nächsten Start erneut. Die Option „Komplett neu einrichten“ schreibt keine alten Daten in das neue Profil.

### Verhalten von Reset und Deinstallation

- **Vollständiger Reset:** löscht nur das aktive V6.0-Profil. Ältere, nicht übernommene Profile bleiben erhalten und können danach erneut ausgewählt werden.
- **Vollständige Deinstallation:** verlangt Passwort und zusätzliche Bestätigung. Sie entfernt den Programmordner, die Desktop-/Startmenüverknüpfungen und alle Cryptora-Appdatenprofile. Unbekannte Dateien im Programmordner werden nicht durch die Release-Allowlist gelöscht.

## Installation

1. ZIP in einen neuen Programmordner entpacken.
2. `01_SETUP_CRYPTORA.bat` starten.
3. Installationssprache aus der Liste auswählen.
4. Das Terminal offen lassen. Die Installation kann mehrere Minuten dauern; das Fenster erst schließen, wenn „Setup abgeschlossen“ angezeigt wird.
5. Danach `02_START_CRYPTORA.bat` starten oder das Desktop-/Startmenüsymbol verwenden.

Das Setup erstellt eine eigene `.venv`, installiert die festgelegten Laufzeit- und Build-Abhängigkeiten und baut:

```text
Cryptora.exe
CryptoraParser\CryptoraParser.exe
```

Python 3.11 bis 3.13 werden im Setup erkannt. Die mitgelieferte `.venv` wird nicht im Release archiviert.

## Sprachen

Das Setup bietet 18 Auswahloptionen. Die Sprachbezeichnungen sind in ihrer Sprache beziehungsweise als bewusst gewünschte Endonym-/English-Beschriftung gehalten (Deutsch, English, French, Español, Italiano, Nederlands, Português, Polski, Türkçe, Українська, Русский, العربية, 中文, 日本語, 한국어, हिन्दी, Svenska, Română). Deutsch, Englisch und Französisch sind für die Kernabläufe am weitesten ausgearbeitet. Bei mehreren weiteren Sprachen können einzelne Dialoge und Fehlermeldungen noch auf Englisch oder Deutsch zurückfallen; eine vollständige Übersetzung jeder Spezialfunktion ist noch nicht abgeschlossen.

## Passwort und Kryptografie

Neue Passwörter für das V6.0-Datenprofil müssen mindestens **10 Zeichen** lang sein. Die lokale Stärkeprüfung zeigt Schwach/Mittel/Stark/Sehr stark an und blockiert erkannte triviale oder häufige Passwörter. Längere Passphrasen sind möglich und empfehlenswert. Die Passwortprüfung läuft lokal; das Passwort wird nicht an einen Server übertragen.

- Passwort- und Recovery-Wrapper: Argon2id und AES-256-GCM.
- Index: authentifizierte Verschlüsselung mit lokalem Generation-/Integritätsanker.
- Neue Dateiobjekte: Dateiformat V3 mit per-Objekt über HKDF abgeleitetem AES-Schlüssel und Objekt-ID-AAD.
- Bestandsobjekte: V1/V2 bleiben lesbar. Ein Voll-Rewrite alter Objekte findet nicht automatisch statt; neue Imports und bearbeitete Objekte werden im V3-Format gespeichert.

Die lokale Drei-Versuche-Sperre ist eine Komfortbarriere, kein Schutz gegen Offline-Passwortangriffe. Wer `config.json` oder eine Sicherung besitzt, kann Passwortkandidaten offline prüfen. Nutze ein einzigartiges, starkes Passwort und bewahre Backup und Generalschlüssel getrennt auf.

## Parser-Prozess und Vorschauen

PDF-, Bild-, GIF- und Office-Vorschauen laufen in einem separaten Parser-Prozess. Der Master-Key, das Manifest und die Passwort-Wrapper werden nicht an diesen Prozess übergeben. Der Parser wird als PyInstaller-`onedir` gebaut. Unter Windows wird der Prozess mit `CREATE_SUSPENDED` gestartet, einem Job Object zugeordnet und die Job-Zugehörigkeit mit `IsProcessInJob` geprüft. Erst danach wird der primäre Thread freigegeben und Eingabedaten werden über stdin gesendet. Zeit-, Speicher- und Prozessanzahlgrenzen sowie Kill-on-Job-Close sind aktiviert.

**Wichtige Grenze:** Ein Windows Job Object ist keine vollständige Sicherheits-Sandbox. Der Parser läuft weiterhin unter demselben Windows-Benutzerkonto und hat keine garantierte AppContainer-/Restricted-Token-Dateisystem- oder Netzwerkisolation. Öffne nur Dateien aus vertrauenswürdigen Quellen. Die echte Betriebssystem-Sandbox bleibt ein offener Sicherheits-Release-Gate.

## Separat verschlüsselte Backups

Backups werden als `.cryobak` mit einem **eigenen Backup-Passwort** verschlüsselt. Das Backup-Passwort ist nicht das Tresor-Passwort. Der ZIP-Inhalt wird gestreamt mit AES-256-GCM geschützt; der Schlüssel wird mit Argon2id abgeleitet. Restore prüft Authentifizierung, ZIP-Struktur, Pfade, Links, Größe und Dateianzahl und schreibt nur in ein leeres Profil.

Wer das unabhängige Backup-Passwort verliert, kann die Sicherung nicht öffnen. Backup-Passwort getrennt vom PC und vom Backup aufbewahren. Beim Wiederherstellen wird das bisherige Tresor-Passwort einmal benötigt; anschließend werden neue Zugangsdaten für das V6.0-Datenprofil festgelegt.

## Datenwiederherstellung und Klartextgrenzen

Beim Wiederherstellen wird zunächst in einem privaten V6.0-Staging-Verzeichnis entschlüsselt und erst nach erfolgreicher GCM-Authentifizierung veröffentlicht. Bei einem Ziel auf einem anderen Volume wird die bereits authentifizierte Datei in eine registrierte temporäre Zieldatei kopiert und danach umbenannt. Registrierte `*.cryptora-tmp-*`-Dateien werden beim nächsten Start bereinigt.

Das ist keine forensische Löschung: SSD-Wear-Leveling, Dateisystem-Journale, Schattenkopien, Paging, Crash-Dumps und externe Backup-/Sync-Software können Datenreste behalten. Während eine Datei geöffnet/bearbeitet wird, befindet sich Klartext im Arbeitsspeicher.

## Release- und Deinstallationsliste

`release_files.json` ist die gemeinsame Allowlist für Paketierung und Deinstallation. Das Setup schreibt deren SHA-256-Wert in den lokalen Installationsmarker. Die Deinstallation verweigert das Löschen, wenn Marker, Version oder Manifest-Hash nicht zusammenpassen. Unbekannte Dateien im Programmordner werden nicht aus einer pauschalen Wildcard-Löschung entfernt.

## Verifikation und bekannte Grenzen

Siehe `TEST_REPORT.md`, `AUDIT_NOTES.md`, `KNOWN_ISSUES_RESOLVED.md` und `docs/RELEASE_READINESS.md`. GitHub-Arbeitsabläufe und Beitragsregeln stehen unter `.github/`.

Für den aktuellen gehärteten Quellstand siehe `TEST_REPORT.md`. Dort stehen die tatsächlich erneut ausgeführten Compile-, Unit-, GUI- und ZIP-Prüfungen samt Grenzen der Linux-/Windows-Testumgebung.

**Noch offen:**
- Dependency-Lockdateien enthalten aktualisierte, exakt gepinnte Versionen, aber noch keine plattformspezifischen Wheel-Hashes und keine `--require-hashes`-Installation.
- Der Parser ist keine vollständige Windows-Sandbox; Dateisystem- und Netzwerkzugriff sind nicht durch AppContainer/Restricted Token gesperrt.
- Der native Windows-PyInstaller-Build und die Windows-Job-Object-/Junction-Tests sind in CI hinterlegt, wurden in dieser Arbeitsumgebung aber nicht ausgeführt.
- Ein vollständiger unabhängiger Penetrationstest oder ein Kryptografie-Audit liegt nicht vor.

Cryptora 6.1 sollte daher als **Release Candidate**, nicht als unabhängig sicherheitszertifizierte Tresorsoftware, betrachtet werden.

## Tests lokal ausführen

```cmd
python -m py_compile cryptora.py vault_crypto.py cryptora_parser_worker.py profile_migration.py backup_crypto.py windows_job.py
python -m unittest discover -s tests -v
```

Unter Linux für GUI-Smokes eine virtuelle Anzeige verwenden, beispielsweise `xvfb-run -a python tests/gui_image_viewer_smoke_0510.py`.

## Lizenz

MIT – siehe `LICENSE`.
