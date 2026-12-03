# Cryptora 6.1 auf GitHub hochladen

## 1. Repository erstellen

1. Melde dich auf GitHub an und erstelle ein neues Repository mit dem Namen
   `Cryptora`.
2. Wähle bewusst **Public** oder **Private**. Prüfe vor einem öffentlichen Upload
   den vollständigen Quellcode und die Commit-Historie auf persönliche Daten und
   Zugangsdaten.
3. Erstelle das Repository zunächst ohne automatisch erzeugte README-, LICENSE-
   oder `.gitignore`-Dateien, weil diese Dateien bereits im Projekt enthalten sind.

## 2. Projekt hochladen (Git)

Entpacke `Cryptora_GitHub_v6.1.zip`. Öffne ein Terminal im entpackten Ordner
`Cryptora_V6.1` und führe diese Befehle aus. Ersetze `<GITHUB-USERNAME>` durch
deinen GitHub-Benutzernamen oder die Organisation:

```bash
git init
git add .
git commit -m "Initial Cryptora 6.1 release"
git branch -M main
git remote add origin https://github.com/<GITHUB-USERNAME>/Cryptora.git
git push -u origin main
```

## 3. Nach dem Upload

- Öffne den Tab **Actions** und kontrolliere alle Windows- und Ubuntu-Jobs.
- Öffne **Security → Settings** und aktiviere Private vulnerability reporting.
- Lies `.github/RELEASE_CHECKLIST.md` vollständig durch.
- Veröffentliche den Windows-Package-ZIP nicht als stabile Version, bevor die
  Windows-CI, der Windows-Build und die Installations-/Update-Abnahme erfolgreich
  geprüft wurden.

## Wichtige Versionsregel

Die Programmversion ist **6.1**. Der lokale Tresor-Datenpfad bleibt absichtlich
`%LOCALAPPDATA%\Cryptora\V6.0`, damit ein kompatibles 6.0-zu-6.1-Update keine
vorhandenen Tresordaten ausblendet. Das ist kein Versehen und darf nicht einfach
auf `V6.1` umgestellt werden.
