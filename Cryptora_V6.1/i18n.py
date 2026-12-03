"""Dependency-free UI localization for Cryptora with native-language names.

Only presentation strings are translated. Vault paths, file names, crypto metadata,
serialized settings and cryptographic inputs are never translated.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

LANGUAGES = {
    "de": "Deutsch",
    "en": "English",
    "fr": "French",
    "es": "Español",
    "it": "Italiano",
    "nl": "Nederlands",
    "pt": "Português",
    "pl": "Polski",
    "tr": "Türkçe",
    "uk": "Українська",
    "ru": "Русский",
    "ar": "العربية",
    "zh": "中文（简体）",
    "ja": "日本語",
    "ko": "한국어",
    "hi": "हिन्दी",
    "sv": "Svenska",
    "ro": "Română",
}
_CURRENT_LANGUAGE = "de"

# Exact source-string translations. Missing entries deliberately fall back to German
# instead of guessing at technical/security wording.
_TRANSLATIONS: dict[str, dict[str, str]] = {
    "en": {
        "LOCAL ENCRYPTED VAULT": "LOCAL ENCRYPTED VAULT",
        "LOCAL ENCRYPTED FILE SPACE": "LOCAL ENCRYPTED FILE SPACE",
        "DATENPROFIL GESCHÜTZT": "PROTECTED DATA PROFILE",
        "Tresor-Profil kann nicht geöffnet werden": "The vault profile cannot be opened",
        "Cryptora schließen": "Close Cryptora",
        "Deinen lokalen Tresor erstellen": "Create your local vault",
        "Alles bleibt auf diesem PC. Cryptora 6.1 verwendet das getrennte V6.0-Datenprofil und verlangt für eine neue Einrichtung ein neues Passwort und einen neuen Generalschlüssel. Daten und Zugangsdaten aus älteren Cryptora-Versionen werden nicht übernommen.": "Everything stays on this PC. Cryptora 6.1 uses the separate V6.0 data profile and requires a new password and recovery key for a fresh setup. Data and credentials from older Cryptora releases are not imported.",
        "Neues Passwort · mindestens 10 Zeichen": "New password · at least 10 characters",
        "Passwort wiederholen": "Repeat password",
        "Wichtig: Ohne Passwort oder Generalschlüssel gibt es keine technische Hintertür.": "Important: There is no technical back door without the password or recovery key.",
        "Tresor erstellen": "Create vault",
        "Generalschlüssel sicher aufbewahren": "Store your recovery key safely",
        "Dieser Schlüssel ist dein Reset-Weg, wenn du dein Passwort dreimal falsch eingibst. Speichere ihn außerhalb dieses PCs, zum Beispiel auf Papier oder in einem Passwortmanager.": "This key is your recovery method after three incorrect password attempts. Store it somewhere outside this PC, for example on paper or in a password manager.",
        "Generalschlüssel kopieren": "Copy recovery key",
        "Generalschlüssel wurde kopiert. Achte darauf, die Zwischenablage nicht auf einem fremden PC zu verwenden.": "The recovery key was copied. Do not use the clipboard on an untrusted PC.",
        "Cryptora zeigt diesen Schlüssel später nicht erneut an. Verlierst du ihn und dein Passwort, sind die Daten nicht wiederherstellbar.": "Cryptora will not show this key again. If you lose both the key and your password, the data cannot be recovered.",
        "Ich habe den Generalschlüssel sicher gespeichert": "I have stored the recovery key safely",
        "Willkommen zurück": "Welcome back",
        "Gib dein Cryptora-Passwort ein, um den Tresor zu entsperren.": "Enter your Cryptora password to unlock the vault.",
        "Passwort": "Password",
        "Entsperren": "Unlock",
        "Drei falsche Passwortversuche": "Three incorrect password attempts",
        "ZUGANG GESPERRT · WIEDERHERSTELLUNG": "ACCESS LOCKED · RECOVERY",
        "Der Tresor ist gesperrt. Deine verschlüsselten Dateien wurden nicht gelöscht oder verändert. Gib jetzt deinen Generalschlüssel ein, um das Passwort zurückzusetzen.": "The vault is locked. Your encrypted files have not been deleted or changed. Enter your recovery key to reset your password.",
        "Generalschlüssel prüfen": "Verify recovery key",
        "Neues Passwort festlegen": "Set a new password",
        "Der Generalschlüssel hat den Tresor freigeschaltet. Lege jetzt ein neues Passwort fest.": "The recovery key unlocked the vault. Set a new password now.",
        "Passwort zurücksetzen und Tresor öffnen": "Reset password and open vault",
        "● ENTSPERRT": "● UNLOCKED",
        "Öffnen": "Open",
        "Einstellungen": "Settings",
        "Jetzt sperren": "Lock now",
        "Suchen": "Search",
        "Sortieren": "Sort",
        "Name": "Name",
        "Größe": "Size",
        "Datum": "Date",
        "Meine Dateien": "My files",
        "Ordner aufklappen · Dateien direkt in Cryptora öffnen · Struktur selbst verwalten.": "Expand folders · open files directly in Cryptora · organize your own structure.",
        "NAME": "NAME",
        "TYP": "TYPE",
        "GRÖSSE": "SIZE",
        "HINZUGEFÜGT": "ADDED",
        "DETAILS": "DETAILS",
        "Nichts ausgewählt": "Nothing selected",
        "Wähle eine Datei oder einen Ordner aus.": "Select a file or folder.",
        "In Cryptora öffnen": "Open in Cryptora",
        "Importieren, Erstellen und Exportieren findest du gesammelt im Plus-Menü.": "Import, create and export actions are grouped in the plus menu.",
        "Dateien oder Ordner hier hineinziehen  ·  oder oben hinzufügen": "Drop files or folders here · or add them using the button above",
        "Drag & Drop nicht verfügbar · nutze die Schaltflächen oben": "Drag and drop is unavailable · use the buttons above",
        "Drag & Drop wird nach Setup_Cryptora.bat aktiviert · nutze bis dahin die Schaltflächen oben": "Drag and drop is enabled after running Setup_Cryptora.bat · use the buttons above for now",
        "Datei(en) nach Cryptora importieren …": "Import file(s) into Cryptora …",
        "Ordner nach Cryptora importieren …": "Import folder into Cryptora …",
        "Neue TXT-Datei erstellen …": "Create new TXT file …",
        "Neue JSON-Datei erstellen …": "Create new JSON file …",
        "Neuen Ordner erstellen …": "Create new folder …",
        "Datei exportieren …": "Export file …",
        "Ordner exportieren …": "Export folder …",
        "Datei / Ordner exportieren …": "Export file / folder …",
        "Neue Textdatei hier erstellen …": "Create new text file here …",
        "Neuen Unterordner erstellen …": "Create subfolder …",
        "Umbenennen …": "Rename …",
        "Aus Cryptora löschen …": "Delete from Cryptora …",
        "Datei": "File",
        "Ordner": "Folder",
        "Typ: ": "Type: ",
        "Größe: ": "Size: ",
        "Dateien im Import: ": "Files in import: ",
        "Ordner ausgewählt. Zum Öffnen auf den Pfeil oder Doppelklick klicken.": "Folder selected. Click the arrow or double-click to expand it.",
        "Dieses Dateiformat kann in dieser Version noch nicht direkt angezeigt oder bearbeitet werden.\n\nDie Datei bleibt vollständig verschlüsselt. Nutze 'Datei / Ordner exportieren', um eine unverschlüsselte Kopie außerhalb von Cryptora zu erstellen.": "This file format cannot yet be viewed or edited directly in this version.\n\nThe file remains encrypted. Use 'Export file / folder' to create an unencrypted copy outside Cryptora.",
        "Datei konnte nicht in Cryptora geöffnet werden.\n": "The file could not be opened in Cryptora.\n",
        "Die Datei ist kein UTF-8-Textdokument und kann nicht im integrierten Editor geöffnet werden.": "This file is not a UTF-8 text document and cannot be opened in the built-in editor.",
        "Änderungen wurden verschlüsselt gespeichert.": "Changes were saved encrypted.",
        "Änderungen konnten nicht verschlüsselt gespeichert werden.\nDer Editor bleibt geöffnet.\n\n": "Changes could not be saved encrypted.\nThe editor will remain open.\n\n",
        "Gespeichert und wieder verschlüsselt.": "Saved and encrypted again.",
        "Speichern fehlgeschlagen – Inhalt bleibt im Editor geöffnet.": "Save failed – the content remains open in the editor.",
        "Änderungen erkannt · automatische Verschlüsselung läuft nach kurzer Pause.": "Changes detected · encryption will run after a short pause.",
        "An Fenster anpassen": "Fit to window",
        "Verschlüsselt speichern": "Save encrypted",
        "Text am Dokumentende hinzufügen": "Add text at the end of the document",
        "Zusatztext verschlüsselt speichern": "Save added text encrypted",
        "Kein zusätzlicher Text eingegeben.": "No additional text was entered.",
        "Zusatztext gespeichert und wieder verschlüsselt.": "Additional text saved and encrypted again.",
        "Der zusätzliche Text wurde in Cryptora gespeichert.": "The additional text was saved in Cryptora.",
        "Arbeitsmappe verschlüsselt gespeichert.": "Workbook saved encrypted.",
        "Die Arbeitsmappe wurde in Cryptora gespeichert.": "The workbook was saved in Cryptora.",
        "Zelle übernehmen": "Apply cell",
        "Jetzt speichern": "Save now",
        "Eintrag aus Cryptora gelöscht.": "Entry deleted from Cryptora.",
        "Einstellungen gespeichert.": "Settings saved.",
        "Einstellungen": "Settings",
        "Beim Import Originaldateien nach erfolgreicher Prüfung entfernen (Verschieben)": "Remove original files after successful verification during import (move)",
        "Automatische Sperre bei Inaktivität": "Automatic lock after inactivity",
        "Die Zeit gilt in Minuten ab der letzten Maus- oder Tastatureingabe in Cryptora. 0 = deaktiviert.": "The timer starts after the last mouse or keyboard input in Cryptora. Time is in minutes; 0 = disabled.",
        "Inkognito-Modus: nur die Desktop-Verknüpfung ausblenden": "Incognito mode: hide only the desktop shortcut",
        "Der Modus tarnt oder beendet Cryptora nicht. Das Programm bleibt in Windows sichtbar (z. B. Task-Manager und Installationsordner). Zum erneuten Starten kannst du Start_Cryptora.bat verwenden.": "This mode does not disguise or close Cryptora. The program remains visible in Windows (for example, in Task Manager and the installation folder). Use Start_Cryptora.bat to launch it again.",
        "Sprache": "Language",
        "Einstellungen speichern": "Save settings",
        "Passwort ändern": "Change password",
        "Generalschlüssel erneuern": "Replace recovery key",
        "Verschlüsselte Sicherung erstellen": "Create encrypted backup",
        "Erweitert …": "Advanced …",
        "Office-Unterstützung: DOCX (Text ergänzen), XLSX (Zellwerte ändern), PPTX (Folienbilder ansehen). Keine vollständige Microsoft-Office-Funktionalität.": "Office support: DOCX (append text), XLSX (edit cell values), PPTX (view slide images). This is not full Microsoft Office functionality.",
        "Erweiterte Einstellungen": "Advanced settings",
        "Vollständig zurücksetzen": "Full reset",
        "Der vollständige Reset löscht ausschließlich das separate V0.5.0-Profil mit seinen Tresordaten, Zugangsdaten und Einstellungen. Daten aus älteren Cryptora-Versionen bleiben unangetastet. Cryptora selbst bleibt installiert und die Desktop-Verknüpfung bleibt erhalten. Danach richtest du ein neues Passwort und einen neuen Generalschlüssel ein.": "A full reset deletes only the separate V0.5.0 profile, including its vault data, credentials and settings. Data from older Cryptora releases remains untouched. Cryptora itself stays installed and the desktop shortcut remains. You will then create a new password and recovery key.",
        "Cryptora-Daten vollständig zurücksetzen …": "Reset all Cryptora data …",
        "Cryptora vollständig deinstallieren …": "Fully uninstall Cryptora …",
        "Hinweis zum Datenschutz": "Privacy notice",
        "Bei der Deinstallation werden der Programmordner, die Desktop-Verknüpfung und ausschließlich das separate V0.5.0-Datenprofil einschließlich verschlüsselter Tresordateien und Zugangsdaten gelöscht. Daten älterer Cryptora-Versionen bleiben unangetastet. Andere Dateien außerhalb dieser Cryptora-Ordner bleiben unangetastet.": "Uninstalling deletes the program folder, desktop shortcut, and only the separate V0.5.0 data profile, including encrypted vault files and credentials. Data from older Cryptora releases remains untouched. Other files outside these Cryptora folders are not touched.",
        "Cryptora konnte nicht vollständig zurückgesetzt werden. Prüfe den Appdatenordner ": "Cryptora could not be fully reset. Check the app-data folder ",
        "Das aktuelle Passwort kann nicht geprüft werden. Bitte entsperre Cryptora erneut.": "The current password cannot be verified. Please unlock Cryptora again.",
        "Das Passwort ist falsch. Es wurde nichts gelöscht.": "The password is incorrect. Nothing was deleted.",
        "Das Passwort gehört nicht zu diesem entsperrten Tresor. Es wurde nichts gelöscht.": "The password does not belong to this unlocked vault. Nothing was deleted.",
        "CRYPTORA WIRD VOLLSTÄNDIG DEINSTALLIERT.\n\nGelöscht werden:\n• der Programmordner einschließlich der virtuellen Python-Umgebung,\n• die Desktop-Verknüpfung,\n• ausschließlich das separate V0.5.0-Datenprofil einschließlich verschlüsselter Dateien, Ordner, Passwort-/Generalschlüssel-Verpackungen und Einstellungen. Daten älterer Cryptora-Versionen bleiben unangetastet.\n\nAndere Dateien außerhalb des Programmordners und des V0.5.0-Profils bleiben unangetastet. Dieser Vorgang ist nicht rückgängig zu machen. Möchtest du fortfahren?": "CRYPTORA WILL BE FULLY UNINSTALLED.\n\nThe following will be deleted:\n• the program folder, including its Python virtual environment,\n• the desktop shortcut,\n• only the separate V0.5.0 data profile, including encrypted files, folders, password/recovery-key wrappers and settings. Data from older Cryptora releases remains untouched.\n\nOther files outside the program folder and V0.5.0 profile will not be touched. This cannot be undone. Continue?",
        "Die integrierte Komplett-Deinstallation ist nur unter Windows verfügbar.": "The built-in full uninstall is available on Windows only.",
        "Deinstallation abgebrochen. Es wurde nichts gelöscht.": "Uninstall cancelled. Nothing was deleted.",
        "Ein Dokument konnte nicht geschlossen werden. Cryptora bleibt geöffnet und nichts wurde gelöscht.": "A document could not be closed. Cryptora will remain open and nothing was deleted.",
        "Der Programmordner konnte nicht sicher identifiziert werden. Es wurde nichts gelöscht.": "The program folder could not be identified safely. Nothing was deleted.",
        "Deinstallation wurde gestartet. Cryptora schließt sich jetzt. Programmdateien, Desktop-Icon und Cryptora-Appdaten werden anschließend entfernt.": "Uninstall has started. Cryptora will now close. Program files, the desktop icon and Cryptora app data will then be removed.",
        "Cryptora-Daten wurden gelöscht.": "Cryptora data was deleted.",
        "Das V0.3-Datenprofil wurde gelöscht. Ein neuer Tresor kann jetzt eingerichtet werden.": "The V0.3 data profile was deleted. A new vault can now be set up.",
        "Beim Export entstehen wieder unverschlüsselte Dateien im gewählten Ordner. Fortfahren?": "Exporting creates unencrypted files in the selected folder. Continue?",
        "Die Auswahl wurde exportiert.": "The selection was exported.",
        "Keine Dateien verarbeitet.": "No files were processed.",
        "Import abgeschlossen.": "Import completed.",
        "Dateien für Cryptora auswählen": "Select files for Cryptora",
        "Ordner für Cryptora auswählen": "Select folder for Cryptora",
        "Export-Zielordner auswählen": "Select export destination folder",
        "Ort für die verschlüsselte Sicherung auswählen": "Choose a location for the encrypted backup",
        "Verschlüsselte Sicherung erstellt:\n": "Encrypted backup created:\n",
        "Backup konnte nicht erstellt werden.\n": "The backup could not be created.\n",
        "Die Sicherung darf nicht im Cryptora-Tresor selbst liegen.": "The backup cannot be stored inside the Cryptora vault.",
        "Ein Eintrag mit diesem Namen existiert bereits.": "An entry with this name already exists.",
        "Bitte einen gültigen Namen ohne Windows-Sonderzeichen oder reservierte Gerätenamen eingeben.": "Enter a valid name without Windows-invalid characters or reserved device names.",
        "Bitte einen gültigen Dateinamen ohne Windows-Sonderzeichen oder reservierte Gerätenamen eingeben.": "Enter a valid file name without Windows-invalid characters or reserved device names.",
        "Bitte einen gültigen Ordnernamen ohne Windows-Sonderzeichen oder reservierte Gerätenamen eingeben.": "Enter a valid folder name without Windows-invalid characters or reserved device names.",
        "Ein Vorgang läuft noch. Bitte warte, bis Import oder Export abgeschlossen ist.": "An operation is still running. Wait until the import or export has finished.",
        "Offene Änderungen konnten nicht gespeichert werden. Cryptora bleibt geöffnet.": "Pending changes could not be saved. Cryptora will remain open.",
        "Cryptora wurde aus Sicherheitsgründen automatisch gesperrt.": "Cryptora was locked automatically for security reasons.",
        "Aktuelles Passwort": "Current password",
        "Neues Passwort wiederholen": "Repeat new password",
        "Passwort aktualisieren": "Update password",
        "Passwort erfolgreich geändert.": "Password changed successfully.",
        "Der bisherige Generalschlüssel wird ungültig. Einen neuen Schlüssel erstellen?": "The current recovery key will become invalid. Create a new key?",
        "Neuen Generalschlüssel sichern": "Save the new recovery key",
        "Kopieren": "Copy",
        "Neuer Generalschlüssel kopiert.": "New recovery key copied.",
        "Der neue Generalschlüssel ist aktiv. Der alte ist ungültig.": "The new recovery key is active. The old key is invalid.",
        "Ich habe den neuen Schlüssel gesichert": "I have saved the new key",
        "Name:": "Name:",
        "Datei / Ordner exportieren …": "Export file / folder …",
        "Verschlüsselt gespeichert. Doppelklick öffnet die Datei in Cryptora, sofern das Format unterstützt wird.": "Stored encrypted. Double-click to open the file in Cryptora if the format is supported.",
    },
    "fr": {
        "LOCAL ENCRYPTED VAULT": "COFFRE-FORT LOCAL CHIFFRÉ",
        "LOCAL ENCRYPTED FILE SPACE": "ESPACE DE FICHIERS CHIFFRÉ LOCAL",
        "DATENPROFIL GESCHÜTZT": "PROFIL DE DONNÉES PROTÉGÉ",
        "Tresor-Profil kann nicht geöffnet werden": "Le profil du coffre-fort ne peut pas être ouvert",
        "Cryptora schließen": "Fermer Cryptora",
        "Deinen lokalen Tresor erstellen": "Créer votre coffre-fort local",
        "Alles bleibt auf diesem PC. Cryptora 6.1 verwendet das getrennte V6.0-Datenprofil und verlangt für eine neue Einrichtung ein neues Passwort und einen neuen Generalschlüssel. Daten und Zugangsdaten aus älteren Cryptora-Versionen werden nicht übernommen.": "Tout reste sur ce PC. Cryptora 6.1 utilise le profil de données séparé V6.0 et exige un nouveau mot de passe et une nouvelle clé de récupération lors d’une nouvelle configuration. Les données et identifiants des anciennes versions de Cryptora ne sont pas importés.",
        "Neues Passwort · mindestens 10 Zeichen": "Nouveau mot de passe · 10 caractères minimum",
        "Passwort wiederholen": "Répéter le mot de passe",
        "Wichtig: Ohne Passwort oder Generalschlüssel gibt es keine technische Hintertür.": "Important : sans mot de passe ni clé de récupération, il n'existe aucun moyen technique de contourner la protection.",
        "Tresor erstellen": "Créer le coffre-fort",
        "Generalschlüssel sicher aufbewahren": "Conserver la clé de récupération en lieu sûr",
        "Dieser Schlüssel ist dein Reset-Weg, wenn du dein Passwort dreimal falsch eingibst. Speichere ihn außerhalb dieses PCs, zum Beispiel auf Papier oder in einem Passwortmanager.": "Cette clé permet de récupérer l'accès après trois saisies incorrectes du mot de passe. Conservez-la en dehors de ce PC, par exemple sur papier ou dans un gestionnaire de mots de passe.",
        "Generalschlüssel kopieren": "Copier la clé de récupération",
        "Generalschlüssel wurde kopiert. Achte darauf, die Zwischenablage nicht auf einem fremden PC zu verwenden.": "La clé de récupération a été copiée. N'utilisez pas le presse-papiers sur un PC non fiable.",
        "Cryptora zeigt diesen Schlüssel später nicht erneut an. Verlierst du ihn und dein Passwort, sind die Daten nicht wiederherstellbar.": "Cryptora ne réaffichera pas cette clé. Si vous perdez la clé et le mot de passe, les données ne pourront pas être récupérées.",
        "Ich habe den Generalschlüssel sicher gespeichert": "J'ai conservé la clé de récupération en lieu sûr",
        "Willkommen zurück": "Bon retour",
        "Gib dein Cryptora-Passwort ein, um den Tresor zu entsperren.": "Saisissez votre mot de passe Cryptora pour déverrouiller le coffre-fort.",
        "Passwort": "Mot de passe",
        "Entsperren": "Déverrouiller",
        "Drei falsche Passwortversuche": "Trois tentatives de mot de passe incorrectes",
        "ZUGANG GESPERRT · WIEDERHERSTELLUNG": "ACCÈS BLOQUÉ · RÉCUPÉRATION",
        "Der Tresor ist gesperrt. Deine verschlüsselten Dateien wurden nicht gelöscht oder verändert. Gib jetzt deinen Generalschlüssel ein, um das Passwort zurückzusetzen.": "Le coffre-fort est verrouillé. Vos fichiers chiffrés n'ont été ni supprimés ni modifiés. Saisissez votre clé de récupération pour réinitialiser le mot de passe.",
        "Generalschlüssel prüfen": "Vérifier la clé de récupération",
        "Neues Passwort festlegen": "Définir un nouveau mot de passe",
        "Der Generalschlüssel hat den Tresor freigeschaltet. Lege jetzt ein neues Passwort fest.": "La clé de récupération a déverrouillé le coffre-fort. Définissez maintenant un nouveau mot de passe.",
        "Passwort zurücksetzen und Tresor öffnen": "Réinitialiser le mot de passe et ouvrir le coffre-fort",
        "● ENTSPERRT": "● DÉVERROUILLÉ",
        "Öffnen": "Ouvrir",
        "Einstellungen": "Paramètres",
        "Jetzt sperren": "Verrouiller maintenant",
        "Suchen": "Rechercher",
        "Sortieren": "Trier",
        "Name": "Nom",
        "Größe": "Taille",
        "Datum": "Date",
        "Meine Dateien": "Mes fichiers",
        "Ordner aufklappen · Dateien direkt in Cryptora öffnen · Struktur selbst verwalten.": "Développez les dossiers · ouvrez les fichiers dans Cryptora · organisez votre propre structure.",
        "NAME": "NOM",
        "TYP": "TYPE",
        "GRÖSSE": "TAILLE",
        "HINZUGEFÜGT": "AJOUTÉ",
        "DETAILS": "DÉTAILS",
        "Nichts ausgewählt": "Aucun élément sélectionné",
        "Wähle eine Datei oder einen Ordner aus.": "Sélectionnez un fichier ou un dossier.",
        "In Cryptora öffnen": "Ouvrir dans Cryptora",
        "Importieren, Erstellen und Exportieren findest du gesammelt im Plus-Menü.": "Les actions d'importation, de création et d'exportation sont regroupées dans le menu Plus.",
        "Dateien oder Ordner hier hineinziehen  ·  oder oben hinzufügen": "Déposez des fichiers ou dossiers ici · ou ajoutez-les avec le bouton ci-dessus",
        "Drag & Drop nicht verfügbar · nutze die Schaltflächen oben": "Glisser-déposer indisponible · utilisez les boutons ci-dessus",
        "Drag & Drop wird nach Setup_Cryptora.bat aktiviert · nutze bis dahin die Schaltflächen oben": "Le glisser-déposer sera activé après Setup_Cryptora.bat · utilisez les boutons ci-dessus en attendant",
        "Datei(en) nach Cryptora importieren …": "Importer un ou plusieurs fichiers dans Cryptora …",
        "Ordner nach Cryptora importieren …": "Importer un dossier dans Cryptora …",
        "Neue TXT-Datei erstellen …": "Créer un fichier TXT …",
        "Neue JSON-Datei erstellen …": "Créer un fichier JSON …",
        "Neuen Ordner erstellen …": "Créer un dossier …",
        "Datei exportieren …": "Exporter le fichier …",
        "Ordner exportieren …": "Exporter le dossier …",
        "Datei / Ordner exportieren …": "Exporter le fichier / dossier …",
        "Neue Textdatei hier erstellen …": "Créer un fichier texte ici …",
        "Neuen Unterordner erstellen …": "Créer un sous-dossier …",
        "Umbenennen …": "Renommer …",
        "Aus Cryptora löschen …": "Supprimer de Cryptora …",
        "Datei": "Fichier",
        "Ordner": "Dossier",
        "Typ: ": "Type : ",
        "Größe: ": "Taille : ",
        "Dateien im Import: ": "Fichiers importés : ",
        "Ordner ausgewählt. Zum Öffnen auf den Pfeil oder Doppelklick klicken.": "Dossier sélectionné. Cliquez sur la flèche ou double-cliquez pour le développer.",
        "Dieses Dateiformat kann in dieser Version noch nicht direkt angezeigt oder bearbeitet werden.\n\nDie Datei bleibt vollständig verschlüsselt. Nutze 'Datei / Ordner exportieren', um eine unverschlüsselte Kopie außerhalb von Cryptora zu erstellen.": "Ce format de fichier ne peut pas encore être affiché ou modifié directement dans cette version.\n\nLe fichier reste chiffré. Utilisez « Exporter le fichier / dossier » pour créer une copie non chiffrée hors de Cryptora.",
        "Datei konnte nicht in Cryptora geöffnet werden.\n": "Impossible d'ouvrir le fichier dans Cryptora.\n",
        "Die Datei ist kein UTF-8-Textdokument und kann nicht im integrierten Editor geöffnet werden.": "Ce fichier n'est pas un document texte UTF-8 et ne peut pas être ouvert dans l'éditeur intégré.",
        "Änderungen wurden verschlüsselt gespeichert.": "Les modifications ont été enregistrées sous forme chiffrée.",
        "Änderungen konnten nicht verschlüsselt gespeichert werden.\nDer Editor bleibt geöffnet.\n\n": "Impossible d'enregistrer les modifications sous forme chiffrée.\nL'éditeur reste ouvert.\n\n",
        "Gespeichert und wieder verschlüsselt.": "Enregistré et chiffré à nouveau.",
        "Speichern fehlgeschlagen – Inhalt bleibt im Editor geöffnet.": "Échec de l'enregistrement – le contenu reste ouvert dans l'éditeur.",
        "Änderungen erkannt · automatische Verschlüsselung läuft nach kurzer Pause.": "Modifications détectées · le chiffrement démarrera après une courte pause.",
        "An Fenster anpassen": "Ajuster à la fenêtre",
        "Verschlüsselt speichern": "Enregistrer de façon chiffrée",
        "Text am Dokumentende hinzufügen": "Ajouter du texte à la fin du document",
        "Zusatztext verschlüsselt speichern": "Enregistrer le texte ajouté de façon chiffrée",
        "Kein zusätzlicher Text eingegeben.": "Aucun texte supplémentaire saisi.",
        "Zusatztext gespeichert und wieder verschlüsselt.": "Le texte ajouté a été enregistré et chiffré à nouveau.",
        "Der zusätzliche Text wurde in Cryptora gespeichert.": "Le texte supplémentaire a été enregistré dans Cryptora.",
        "Arbeitsmappe verschlüsselt gespeichert.": "Classeur enregistré sous forme chiffrée.",
        "Die Arbeitsmappe wurde in Cryptora gespeichert.": "Le classeur a été enregistré dans Cryptora.",
        "Zelle übernehmen": "Appliquer la cellule",
        "Jetzt speichern": "Enregistrer maintenant",
        "Eintrag aus Cryptora gelöscht.": "Élément supprimé de Cryptora.",
        "Einstellungen gespeichert.": "Paramètres enregistrés.",
        "Beim Import Originaldateien nach erfolgreicher Prüfung entfernen (Verschieben)": "Supprimer les fichiers originaux après vérification réussie lors de l'importation (déplacer)",
        "Automatische Sperre bei Inaktivität": "Verrouillage automatique en cas d'inactivité",
        "Die Zeit gilt in Minuten ab der letzten Maus- oder Tastatureingabe in Cryptora. 0 = deaktiviert.": "Le délai commence après la dernière action de souris ou de clavier dans Cryptora. Durée en minutes ; 0 = désactivé.",
        "Inkognito-Modus: nur die Desktop-Verknüpfung ausblenden": "Mode incognito : masquer uniquement le raccourci du bureau",
        "Der Modus tarnt oder beendet Cryptora nicht. Das Programm bleibt in Windows sichtbar (z. B. Task-Manager und Installationsordner). Zum erneuten Starten kannst du Start_Cryptora.bat verwenden.": "Ce mode ne dissimule pas et ne ferme pas Cryptora. Le programme reste visible dans Windows (par exemple dans le Gestionnaire des tâches et le dossier d'installation). Utilisez Start_Cryptora.bat pour le relancer.",
        "Sprache": "Langue",
        "Einstellungen speichern": "Enregistrer les paramètres",
        "Passwort ändern": "Modifier le mot de passe",
        "Generalschlüssel erneuern": "Renouveler la clé de récupération",
        "Verschlüsselte Sicherung erstellen": "Créer une sauvegarde chiffrée",
        "Erweitert …": "Avancé …",
        "Office-Unterstützung: DOCX (Text ergänzen), XLSX (Zellwerte ändern), PPTX (Folienbilder ansehen). Keine vollständige Microsoft-Office-Funktionalität.": "Prise en charge d'Office : DOCX (ajouter du texte), XLSX (modifier des cellules), PPTX (voir les images des diapositives). Ce n'est pas une suite Microsoft Office complète.",
        "Erweiterte Einstellungen": "Paramètres avancés",
        "Vollständig zurücksetzen": "Réinitialisation complète",
        "Der vollständige Reset löscht ausschließlich das separate V0.5.0-Profil mit seinen Tresordaten, Zugangsdaten und Einstellungen. Daten aus älteren Cryptora-Versionen bleiben unangetastet. Cryptora selbst bleibt installiert und die Desktop-Verknüpfung bleibt erhalten. Danach richtest du ein neues Passwort und einen neuen Generalschlüssel ein.": "La réinitialisation complète supprime uniquement le profil V0.5.0 séparé, avec ses données de coffre, identifiants et paramètres. Les données des anciennes versions de Cryptora restent intactes. Cryptora reste installé et le raccourci du bureau est conservé. Vous devrez ensuite créer un nouveau mot de passe et une nouvelle clé de récupération.",
        "Cryptora-Daten vollständig zurücksetzen …": "Réinitialiser toutes les données Cryptora …",
        "Cryptora vollständig deinstallieren …": "Désinstaller complètement Cryptora …",
        "Hinweis zum Datenschutz": "Avis de confidentialité",
        "Bei der Deinstallation werden der Programmordner, die Desktop-Verknüpfung und ausschließlich das separate V0.5.0-Datenprofil einschließlich verschlüsselter Tresordateien und Zugangsdaten gelöscht. Daten älterer Cryptora-Versionen bleiben unangetastet. Andere Dateien außerhalb dieser Cryptora-Ordner bleiben unangetastet.": "La désinstallation supprime le dossier du programme, le raccourci du bureau et uniquement le profil de données V0.5.0 séparé, y compris les fichiers chiffrés et les identifiants. Les données des anciennes versions de Cryptora restent intactes. Les autres fichiers situés en dehors de ces dossiers ne sont pas modifiés.",
        "Das aktuelle Passwort kann nicht geprüft werden. Bitte entsperre Cryptora erneut.": "Impossible de vérifier le mot de passe actuel. Veuillez déverrouiller Cryptora à nouveau.",
        "Das Passwort ist falsch. Es wurde nichts gelöscht.": "Le mot de passe est incorrect. Rien n'a été supprimé.",
        "Das Passwort gehört nicht zu diesem entsperrten Tresor. Es wurde nichts gelöscht.": "Ce mot de passe ne correspond pas à ce coffre déverrouillé. Rien n'a été supprimé.",
        "Die integrierte Komplett-Deinstallation ist nur unter Windows verfügbar.": "La désinstallation complète intégrée est disponible uniquement sous Windows.",
        "Deinstallation abgebrochen. Es wurde nichts gelöscht.": "Désinstallation annulée. Rien n'a été supprimé.",
        "Ein Dokument konnte nicht geschlossen werden. Cryptora bleibt geöffnet und nichts wurde gelöscht.": "Un document n'a pas pu être fermé. Cryptora reste ouvert et rien n'a été supprimé.",
        "Der Programmordner konnte nicht sicher identifiziert werden. Es wurde nichts gelöscht.": "Impossible d'identifier le dossier du programme en toute sécurité. Rien n'a été supprimé.",
        "Deinstallation wurde gestartet. Cryptora schließt sich jetzt. Programmdateien, Desktop-Icon und Cryptora-Appdaten werden anschließend entfernt.": "La désinstallation a commencé. Cryptora va se fermer. Les fichiers du programme, le raccourci du bureau et les données Cryptora seront ensuite supprimés.",
        "Beim Export entstehen wieder unverschlüsselte Dateien im gewählten Ordner. Fortfahren?": "L'exportation crée des fichiers non chiffrés dans le dossier choisi. Continuer ?",
        "Die Auswahl wurde exportiert.": "La sélection a été exportée.",
        "Keine Dateien verarbeitet.": "Aucun fichier traité.",
        "Import abgeschlossen.": "Importation terminée.",
        "Dateien für Cryptora auswählen": "Sélectionner les fichiers pour Cryptora",
        "Ordner für Cryptora auswählen": "Sélectionner un dossier pour Cryptora",
        "Export-Zielordner auswählen": "Sélectionner le dossier de destination de l'exportation",
        "Ort für die verschlüsselte Sicherung auswählen": "Choisir l'emplacement de la sauvegarde chiffrée",
        "Die Sicherung darf nicht im Cryptora-Tresor selbst liegen.": "La sauvegarde ne peut pas être placée dans le coffre Cryptora lui-même.",
        "Ein Eintrag mit diesem Namen existiert bereits.": "Un élément portant ce nom existe déjà.",
        "Bitte einen gültigen Namen ohne Windows-Sonderzeichen oder reservierte Gerätenamen eingeben.": "Saisissez un nom valide, sans caractères interdits par Windows ni noms de périphériques réservés.",
        "Bitte einen gültigen Dateinamen ohne Windows-Sonderzeichen oder reservierte Gerätenamen eingeben.": "Saisissez un nom de fichier valide, sans caractères interdits par Windows ni noms de périphériques réservés.",
        "Bitte einen gültigen Ordnernamen ohne Windows-Sonderzeichen oder reservierte Gerätenamen eingeben.": "Saisissez un nom de dossier valide, sans caractères interdits par Windows ni noms de périphériques réservés.",
        "Ein Vorgang läuft noch. Bitte warte, bis Import oder Export abgeschlossen ist.": "Une opération est en cours. Attendez la fin de l'importation ou de l'exportation.",
        "Offene Änderungen konnten nicht gespeichert werden. Cryptora bleibt geöffnet.": "Les modifications en attente n'ont pas pu être enregistrées. Cryptora reste ouvert.",
        "Cryptora wurde aus Sicherheitsgründen automatisch gesperrt.": "Cryptora a été verrouillé automatiquement pour des raisons de sécurité.",
        "Aktuelles Passwort": "Mot de passe actuel",
        "Neues Passwort wiederholen": "Répéter le nouveau mot de passe",
        "Passwort aktualisieren": "Mettre à jour le mot de passe",
        "Passwort erfolgreich geändert.": "Mot de passe modifié avec succès.",
        "Der bisherige Generalschlüssel wird ungültig. Einen neuen Schlüssel erstellen?": "L'ancienne clé de récupération deviendra invalide. Créer une nouvelle clé ?",
        "Neuen Generalschlüssel sichern": "Conserver la nouvelle clé de récupération",
        "Kopieren": "Copier",
        "Neuer Generalschlüssel kopiert.": "Nouvelle clé de récupération copiée.",
        "Der neue Generalschlüssel ist aktiv. Der alte ist ungültig.": "La nouvelle clé de récupération est active. L'ancienne clé est invalide.",
        "Ich habe den neuen Schlüssel gesichert": "J'ai sauvegardé la nouvelle clé",
        "Name:": "Nom :",
        "Verschlüsselt gespeichert. Doppelklick öffnet die Datei in Cryptora, sofern das Format unterstützt wird.": "Enregistré de façon chiffrée. Double-cliquez pour ouvrir le fichier dans Cryptora si le format est pris en charge.",
    },
}

# Partial translations for dynamic messages whose suffix contains a filename, path or exception.


def set_language(code: str) -> str:
    global _CURRENT_LANGUAGE
    _CURRENT_LANGUAGE = code if code in LANGUAGES else "de"
    return _CURRENT_LANGUAGE


def get_language() -> str:
    return _CURRENT_LANGUAGE


def tr(value: object) -> str:
    """Translate complete UI strings only; filenames, paths and user data stay untouched."""
    original = str(value)
    language = get_language()
    if language == "de":
        return original
    localized = _TRANSLATIONS.get(language, {}).get(original)
    if localized is not None:
        return localized
    # New language packs are built out incrementally. For a string not yet
    # translated in that pack, prefer a known English UI string to a random
    # partial German phrase. Runtime filenames/paths remain untouched because
    # only exact source-string keys are looked up.
    return _TRANSLATIONS.get("en", {}).get(original, original)


def language_file_path() -> Path:
    base = os.environ.get("LOCALAPPDATA")
    if base:
        return Path(base) / "Cryptora" / "V6.0" / "ui_language.json"
    return Path.home() / ".local" / "share" / "Cryptora" / "V6.0" / "ui_language.json"


def load_language() -> str:
    path = language_file_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        code = str(data.get("language", "de")).lower()
        return code if code in LANGUAGES else "de"
    except (OSError, ValueError, TypeError):
        # No language migration from older releases: the installer selection
        # belongs to this isolated profile. Missing preference defaults to German.
        return "de"


def save_language(code: str) -> None:
    if code not in LANGUAGES:
        raise ValueError("Unsupported language code")
    path = language_file_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(".json.tmp")
    payload = json.dumps({"language": code}, ensure_ascii=False).encode("utf-8")
    with temp.open("wb") as handle:
        handle.write(payload)
        handle.flush()
        try:
            os.fsync(handle.fileno())
        except OSError:
            pass
    os.replace(temp, path)


class _ModuleProxy:
    """Per-application module facade; keeps Tkinter's global classes untouched."""
    def __init__(self, base: Any, replacements: dict[str, Any]):
        self._base = base
        self._replacements = replacements

    def __getattr__(self, name: str) -> Any:
        return self._replacements.get(name, getattr(self._base, name))


def install_tk_translation_hooks(tk_module: Any, ttk_module: Any,
                                 messagebox_module: Any, filedialog_module: Any,
                                 simpledialog_module: Any) -> tuple[Any, Any, Any, Any, Any]:
    """Return localized Tk facades without monkeypatching process-global tkinter classes."""
    def widget_class(base_class: Any):
        class LocalizedWidget(base_class):
            def __init__(self, *args, **kwargs):
                if isinstance(kwargs.get("text"), str):
                    kwargs["text"] = tr(kwargs["text"])
                if isinstance(kwargs.get("values"), (tuple, list)):
                    kwargs["values"] = tuple(tr(v) if isinstance(v, str) else v for v in kwargs["values"])
                super().__init__(*args, **kwargs)

            def configure(self, cnf=None, **kwargs):
                if isinstance(cnf, dict):
                    cnf = dict(cnf)
                    if isinstance(cnf.get("text"), str):
                        cnf["text"] = tr(cnf["text"])
                if isinstance(kwargs.get("text"), str):
                    kwargs["text"] = tr(kwargs["text"])
                if isinstance(kwargs.get("values"), (tuple, list)):
                    kwargs["values"] = tuple(tr(v) if isinstance(v, str) else v for v in kwargs["values"])
                return super().configure(cnf, **kwargs)

            config = configure
        return LocalizedWidget

    def localized_menu_class():
        class LocalizedMenu(tk_module.Menu):
            def add_command(self, *args, **kwargs):
                if isinstance(kwargs.get("label"), str): kwargs["label"] = tr(kwargs["label"])
                return super().add_command(*args, **kwargs)
            def add_cascade(self, *args, **kwargs):
                if isinstance(kwargs.get("label"), str): kwargs["label"] = tr(kwargs["label"])
                return super().add_cascade(*args, **kwargs)
        return LocalizedMenu

    def localized_tree_class():
        class LocalizedTreeview(ttk_module.Treeview):
            def heading(self, column, option=None, **kwargs):
                if isinstance(kwargs.get("text"), str): kwargs["text"] = tr(kwargs["text"])
                return super().heading(column, option, **kwargs)
            def insert(self, parent, index, **kwargs):
                values = kwargs.get("values")
                if isinstance(values, (tuple, list)):
                    kwargs["values"] = tuple(tr(v) if v in ("Datei", "Ordner") else v for v in values)
                # Treeview text may contain a user-controlled filename: exact-only tr is safe here.
                if isinstance(kwargs.get("text"), str): kwargs["text"] = tr(kwargs["text"])
                return super().insert(parent, index, **kwargs)
        return LocalizedTreeview

    tk_proxy = _ModuleProxy(tk_module, {
        "Label": widget_class(tk_module.Label),
        "Button": widget_class(tk_module.Button),
        "Checkbutton": widget_class(tk_module.Checkbutton),
        "Menu": localized_menu_class(),
    })
    ttk_proxy = _ModuleProxy(ttk_module, {
        "Label": widget_class(ttk_module.Label),
        "Button": widget_class(ttk_module.Button),
        "Combobox": widget_class(ttk_module.Combobox),
        "Treeview": localized_tree_class(),
    })

    def dialog_proxy(module: Any, names: tuple[str, ...]) -> Any:
        wrappers = {}
        for name in names:
            original = getattr(module, name)
            def make_wrapper(function):
                def localized(*args, **kwargs):
                    args = list(args)
                    if args and isinstance(args[0], str): args[0] = tr(args[0])
                    if len(args) > 1 and isinstance(args[1], str): args[1] = tr(args[1])
                    for key in ("title", "message", "prompt"):
                        if isinstance(kwargs.get(key), str): kwargs[key] = tr(kwargs[key])
                    return function(*args, **kwargs)
                return localized
            wrappers[name] = make_wrapper(original)
        return _ModuleProxy(module, wrappers)

    messagebox_proxy = dialog_proxy(messagebox_module, (
        "showinfo", "showwarning", "showerror", "askyesno", "askyesnocancel", "askokcancel", "askretrycancel"
    ))
    filedialog_proxy = dialog_proxy(filedialog_module, ("askopenfilename", "askopenfilenames", "asksaveasfilename", "askdirectory"))
    simpledialog_proxy = dialog_proxy(simpledialog_module, ("askstring", "askinteger", "askfloat"))
    return tk_proxy, ttk_proxy, messagebox_proxy, filedialog_proxy, simpledialog_proxy


_TRANSLATIONS["en"].update({
    "Bitte ein Passwort mit mindestens 10 Zeichen verwenden.": "Please use a password with at least 10 characters.",
    "Das Passwort ist zu schwach. Verwende eine längere, einzigartige Passphrase ohne häufige Wörter oder einfache Muster.": "This password is too weak. Use a longer, unique passphrase without common words or simple patterns.",
    "Das Passwort darf nicht nur aus Leerzeichen bestehen.": "The password cannot consist only of spaces.",
})
_TRANSLATIONS["fr"].update({
    "Bitte ein Passwort mit mindestens 10 Zeichen verwenden.": "Veuillez utiliser un mot de passe d'au moins 10 caractères.",
    "Das Passwort ist zu schwach. Verwende eine längere, einzigartige Passphrase ohne häufige Wörter oder einfache Muster.": "Ce mot de passe est trop faible. Utilisez une phrase secrète plus longue et unique, sans mots courants ni motifs simples.",
    "Das Passwort darf nicht nur aus Leerzeichen bestehen.": "Le mot de passe ne peut pas contenir uniquement des espaces.",
})


_TRANSLATIONS["en"].update({
    "Passwortstärke": "Password strength",
    "Noch kein Passwort": "No password entered yet",
    "Sehr schwach": "Very weak",
    "Schwach": "Weak",
    "Mittel": "Medium",
    "Stark": "Strong",
    "Sehr stark": "Very strong",
    "Längere, einzigartige Passphrasen sind sicherer.": "Longer, unique passphrases are more secure.",
    "Dieses Passwort ist häufig oder enthält ein leichtes Muster.": "This password is common or contains an obvious pattern.",
})
_TRANSLATIONS["fr"].update({
    "Passwortstärke": "Force du mot de passe",
    "Noch kein Passwort": "Aucun mot de passe saisi",
    "Sehr schwach": "Très faible",
    "Schwach": "Faible",
    "Mittel": "Moyen",
    "Stark": "Fort",
    "Sehr stark": "Très fort",
    "Längere, einzigartige Passphrasen sind sicherer.": "Les phrases secrètes longues et uniques sont plus sûres.",
    "Dieses Passwort ist häufig oder enthält ein leichtes Muster.": "Ce mot de passe est courant ou contient un motif évident.",
})


# Core workspace translations for additional language packs. Advanced/specialist
# dialogs not yet present in a pack fall back to the exact English UI string.
_EXTRA_CORE_TRANSLATIONS: dict[str, dict[str, str]] = {
    "es": {
        "LOCAL ENCRYPTED FILE SPACE": "ESPACIO LOCAL DE ARCHIVOS CIFRADOS",
        "Öffnen": "Abrir", "Einstellungen": "Configuración", "Details": "Detalles",
        "Jetzt sperren": "Bloquear ahora", "Mein Tresor": "Mi bóveda", "ORDNERSTRUKTUR": "ESTRUCTURA DE CARPETAS",
        "PFAD": "RUTA", "Gehe zu": "Ir a", "Suchen": "Buscar", "Sortieren": "Ordenar",
        "Name": "Nombre", "Größe": "Tamaño", "Datum": "Fecha", "Meine Dateien": "Mis archivos",
        "NAME": "NOMBRE", "TYP": "TIPO", "GRÖSSE": "TAMAÑO", "GEÄNDERT": "MODIFICADO",
        "HINZUGEFÜGT": "AÑADIDO", "Nichts ausgewählt": "Nada seleccionado",
        "Wähle eine Datei oder einen Ordner aus.": "Selecciona un archivo o una carpeta.",
        "In Cryptora öffnen": "Abrir en Cryptora", "Datei": "Archivo", "Ordner": "Carpeta",
        "Typ: ": "Tipo: ", "Größe: ": "Tamaño: ", "Passwort": "Contraseña",
        "Passwortstärke": "Seguridad de la contraseña", "Entsperren": "Desbloquear",
        "Tresor erstellen": "Crear bóveda", "An Fenster anpassen": "Ajustar a la ventana",
        "Suchen": "Buscar", "Datei exportieren …": "Exportar archivo …",
        "Ordner exportieren …": "Exportar carpeta …", "Neuen Ordner erstellen …": "Crear carpeta …",
        "Umbenennen …": "Cambiar nombre …", "Aus Cryptora löschen …": "Eliminar de Cryptora …",
    },
    "it": {
        "LOCAL ENCRYPTED FILE SPACE": "ARCHIVIO LOCALE DI FILE CRITTOGRAFATI",
        "Öffnen": "Apri", "Einstellungen": "Impostazioni", "Details": "Dettagli",
        "Jetzt sperren": "Blocca ora", "Mein Tresor": "Il mio archivio", "ORDNERSTRUKTUR": "STRUTTURA CARTELLE",
        "PFAD": "PERCORSO", "Gehe zu": "Vai a", "Suchen": "Cerca", "Sortieren": "Ordina",
        "Name": "Nome", "Größe": "Dimensione", "Datum": "Data", "Meine Dateien": "I miei file",
        "NAME": "NOME", "TYP": "TIPO", "GRÖSSE": "DIMENSIONE", "GEÄNDERT": "MODIFICATO",
        "HINZUGEFÜGT": "AGGIUNTO", "Nichts ausgewählt": "Nessun elemento selezionato",
        "Wähle eine Datei oder einen Ordner aus.": "Seleziona un file o una cartella.",
        "In Cryptora öffnen": "Apri in Cryptora", "Datei": "File", "Ordner": "Cartella",
        "Typ: ": "Tipo: ", "Größe: ": "Dimensione: ", "Passwort": "Password",
        "Passwortstärke": "Sicurezza della password", "Entsperren": "Sblocca",
        "Tresor erstellen": "Crea archivio", "An Fenster anpassen": "Adatta alla finestra",
        "Datei exportieren …": "Esporta file …", "Ordner exportieren …": "Esporta cartella …",
        "Neuen Ordner erstellen …": "Crea cartella …", "Umbenennen …": "Rinomina …",
        "Aus Cryptora löschen …": "Elimina da Cryptora …",
    },
    "nl": {
        "LOCAL ENCRYPTED FILE SPACE": "LOKALE VERSLEUTELDE BESTANDSRUIMTE",
        "Öffnen": "Openen", "Einstellungen": "Instellingen", "Details": "Details",
        "Jetzt sperren": "Nu vergrendelen", "Mein Tresor": "Mijn kluis", "ORDNERSTRUKTUR": "MAPSTRUCTUUR",
        "PFAD": "PAD", "Gehe zu": "Ga naar", "Suchen": "Zoeken", "Sortieren": "Sorteren",
        "Name": "Naam", "Größe": "Grootte", "Datum": "Datum", "Meine Dateien": "Mijn bestanden",
        "NAME": "NAAM", "TYP": "TYPE", "GRÖSSE": "GROOTTE", "GEÄNDERT": "GEWIJZIGD",
        "HINZUGEFÜGT": "TOEGEVOEGD", "Nichts ausgewählt": "Niets geselecteerd",
        "Wähle eine Datei oder einen Ordner aus.": "Selecteer een bestand of map.",
        "In Cryptora öffnen": "Openen in Cryptora", "Datei": "Bestand", "Ordner": "Map",
        "Typ: ": "Type: ", "Größe: ": "Grootte: ", "Passwort": "Wachtwoord",
        "Passwortstärke": "Wachtwoordsterkte", "Entsperren": "Ontgrendelen",
        "Tresor erstellen": "Kluis maken", "An Fenster anpassen": "Aan venster aanpassen",
        "Datei exportieren …": "Bestand exporteren …", "Ordner exportieren …": "Map exporteren …",
        "Neuen Ordner erstellen …": "Nieuwe map maken …", "Umbenennen …": "Hernoemen …",
        "Aus Cryptora löschen …": "Verwijderen uit Cryptora …",
    },
    "pt": {
        "LOCAL ENCRYPTED FILE SPACE": "ESPAÇO LOCAL DE ARQUIVOS CRIPTOGRAFADOS",
        "Öffnen": "Abrir", "Einstellungen": "Configurações", "Details": "Detalhes",
        "Jetzt sperren": "Bloquear agora", "Mein Tresor": "Meu cofre", "ORDNERSTRUKTUR": "ESTRUTURA DE PASTAS",
        "PFAD": "CAMINHO", "Gehe zu": "Ir para", "Suchen": "Pesquisar", "Sortieren": "Ordenar",
        "Name": "Nome", "Größe": "Tamanho", "Datum": "Data", "Meine Dateien": "Meus arquivos",
        "NAME": "NOME", "TYP": "TIPO", "GRÖSSE": "TAMANHO", "GEÄNDERT": "ALTERADO",
        "HINZUGEFÜGT": "ADICIONADO", "Nichts ausgewählt": "Nada selecionado",
        "Wähle eine Datei oder einen Ordner aus.": "Selecione um arquivo ou uma pasta.",
        "In Cryptora öffnen": "Abrir no Cryptora", "Datei": "Arquivo", "Ordner": "Pasta",
        "Typ: ": "Tipo: ", "Größe: ": "Tamanho: ", "Passwort": "Senha",
        "Passwortstärke": "Força da senha", "Entsperren": "Desbloquear",
        "Tresor erstellen": "Criar cofre", "An Fenster anpassen": "Ajustar à janela",
        "Datei exportieren …": "Exportar arquivo …", "Ordner exportieren …": "Exportar pasta …",
        "Neuen Ordner erstellen …": "Criar pasta …", "Umbenennen …": "Renomear …",
        "Aus Cryptora löschen …": "Excluir do Cryptora …",
    },
    "pl": {
        "LOCAL ENCRYPTED FILE SPACE": "LOKALNA PRZESTRZEŃ ZASZYFROWANYCH PLIKÓW",
        "Öffnen": "Otwórz", "Einstellungen": "Ustawienia", "Details": "Szczegóły",
        "Jetzt sperren": "Zablokuj teraz", "Mein Tresor": "Mój sejf", "ORDNERSTRUKTUR": "STRUKTURA FOLDERÓW",
        "PFAD": "ŚCIEŻKA", "Gehe zu": "Przejdź do", "Suchen": "Szukaj", "Sortieren": "Sortuj",
        "Name": "Nazwa", "Größe": "Rozmiar", "Datum": "Data", "Meine Dateien": "Moje pliki",
        "NAME": "NAZWA", "TYP": "TYP", "GRÖSSE": "ROZMIAR", "GEÄNDERT": "ZMIENIONO",
        "HINZUGEFÜGT": "DODANO", "Nichts ausgewählt": "Nie wybrano elementu",
        "Wähle eine Datei oder einen Ordner aus.": "Wybierz plik lub folder.",
        "In Cryptora öffnen": "Otwórz w Cryptora", "Datei": "Plik", "Ordner": "Folder",
        "Typ: ": "Typ: ", "Größe: ": "Rozmiar: ", "Passwort": "Hasło",
        "Passwortstärke": "Siła hasła", "Entsperren": "Odblokuj",
        "Tresor erstellen": "Utwórz sejf", "An Fenster anpassen": "Dopasuj do okna",
        "Datei exportieren …": "Eksportuj plik …", "Ordner exportieren …": "Eksportuj folder …",
        "Neuen Ordner erstellen …": "Utwórz folder …", "Umbenennen …": "Zmień nazwę …",
        "Aus Cryptora löschen …": "Usuń z Cryptora …",
    },
    "tr": {
        "LOCAL ENCRYPTED FILE SPACE": "YEREL ŞİFRELİ DOSYA ALANI",
        "Öffnen": "Aç", "Einstellungen": "Ayarlar", "Details": "Ayrıntılar",
        "Jetzt sperren": "Şimdi kilitle", "Mein Tresor": "Kasam", "ORDNERSTRUKTUR": "KLASÖR YAPISI",
        "PFAD": "YOL", "Gehe zu": "Git", "Suchen": "Ara", "Sortieren": "Sırala",
        "Name": "Ad", "Größe": "Boyut", "Datum": "Tarih", "Meine Dateien": "Dosyalarım",
        "NAME": "AD", "TYP": "TÜR", "GRÖSSE": "BOYUT", "GEÄNDERT": "DEĞİŞTİRİLDİ",
        "HINZUGEFÜGT": "EKLENDİ", "Nichts ausgewählt": "Hiçbir şey seçilmedi",
        "Wähle eine Datei oder einen Ordner aus.": "Bir dosya veya klasör seçin.",
        "In Cryptora öffnen": "Cryptora'da aç", "Datei": "Dosya", "Ordner": "Klasör",
        "Typ: ": "Tür: ", "Größe: ": "Boyut: ", "Passwort": "Parola",
        "Passwortstärke": "Parola gücü", "Entsperren": "Kilidi aç",
        "Tresor erstellen": "Kasa oluştur", "An Fenster anpassen": "Pencereye sığdır",
        "Datei exportieren …": "Dosyayı dışa aktar …", "Ordner exportieren …": "Klasörü dışa aktar …",
        "Neuen Ordner erstellen …": "Yeni klasör oluştur …", "Umbenennen …": "Yeniden adlandır …",
        "Aus Cryptora löschen …": "Cryptora'dan sil …",
    },
    "uk": {
        "LOCAL ENCRYPTED FILE SPACE": "ЛОКАЛЬНЕ ЗАШИФРОВАНЕ СХОВИЩЕ ФАЙЛІВ",
        "Öffnen": "Відкрити", "Einstellungen": "Налаштування", "Details": "Деталі",
        "Jetzt sperren": "Заблокувати", "Mein Tresor": "Моє сховище", "ORDNERSTRUKTUR": "СТРУКТУРА ПАПОК",
        "PFAD": "ШЛЯХ", "Gehe zu": "Перейти", "Suchen": "Пошук", "Sortieren": "Сортувати",
        "Name": "Назва", "Größe": "Розмір", "Datum": "Дата", "Meine Dateien": "Мої файли",
        "NAME": "НАЗВА", "TYP": "ТИП", "GRÖSSE": "РОЗМІР", "GEÄNDERT": "ЗМІНЕНО",
        "HINZUGEFÜGT": "ДОДАНО", "Nichts ausgewählt": "Нічого не вибрано",
        "Wähle eine Datei oder einen Ordner aus.": "Виберіть файл або папку.",
        "In Cryptora öffnen": "Відкрити в Cryptora", "Datei": "Файл", "Ordner": "Папка",
        "Typ: ": "Тип: ", "Größe: ": "Розмір: ", "Passwort": "Пароль",
        "Passwortstärke": "Надійність пароля", "Entsperren": "Розблокувати",
        "Tresor erstellen": "Створити сховище", "An Fenster anpassen": "За розміром вікна",
        "Datei exportieren …": "Експортувати файл …", "Ordner exportieren …": "Експортувати папку …",
        "Neuen Ordner erstellen …": "Створити папку …", "Umbenennen …": "Перейменувати …",
        "Aus Cryptora löschen …": "Видалити з Cryptora …",
    },
    "ru": {
        "LOCAL ENCRYPTED FILE SPACE": "ЛОКАЛЬНОЕ ЗАШИФРОВАННОЕ ХРАНИЛИЩЕ",
        "Öffnen": "Открыть", "Einstellungen": "Настройки", "Details": "Подробности",
        "Jetzt sperren": "Заблокировать", "Mein Tresor": "Моё хранилище", "ORDNERSTRUKTUR": "СТРУКТУРА ПАПОК",
        "PFAD": "ПУТЬ", "Gehe zu": "Перейти", "Suchen": "Поиск", "Sortieren": "Сортировка",
        "Name": "Имя", "Größe": "Размер", "Datum": "Дата", "Meine Dateien": "Мои файлы",
        "NAME": "ИМЯ", "TYP": "ТИП", "GRÖSSE": "РАЗМЕР", "GEÄNDERT": "ИЗМЕНЕНО",
        "HINZUGEFÜGT": "ДОБАВЛЕНО", "Nichts ausgewählt": "Ничего не выбрано",
        "Wähle eine Datei oder einen Ordner aus.": "Выберите файл или папку.",
        "In Cryptora öffnen": "Открыть в Cryptora", "Datei": "Файл", "Ordner": "Папка",
        "Typ: ": "Тип: ", "Größe: ": "Размер: ", "Passwort": "Пароль",
        "Passwortstärke": "Надёжность пароля", "Entsperren": "Разблокировать",
        "Tresor erstellen": "Создать хранилище", "An Fenster anpassen": "По размеру окна",
        "Datei exportieren …": "Экспортировать файл …", "Ordner exportieren …": "Экспортировать папку …",
        "Neuen Ordner erstellen …": "Создать папку …", "Umbenennen …": "Переименовать …",
        "Aus Cryptora löschen …": "Удалить из Cryptora …",
    },
    "ar": {
        "LOCAL ENCRYPTED FILE SPACE": "مساحة ملفات محلية مشفّرة",
        "Öffnen": "فتح", "Einstellungen": "الإعدادات", "Details": "التفاصيل",
        "Jetzt sperren": "قفل الآن", "Mein Tresor": "خزينتي", "ORDNERSTRUKTUR": "هيكل المجلدات",
        "PFAD": "المسار", "Gehe zu": "انتقال", "Suchen": "بحث", "Sortieren": "ترتيب",
        "Name": "الاسم", "Größe": "الحجم", "Datum": "التاريخ", "Meine Dateien": "ملفاتي",
        "NAME": "الاسم", "TYP": "النوع", "GRÖSSE": "الحجم", "GEÄNDERT": "تاريخ التعديل",
        "HINZUGEFÜGT": "تاريخ الإضافة", "Nichts ausgewählt": "لم يتم تحديد عنصر",
        "Wähle eine Datei oder einen Ordner aus.": "اختر ملفًا أو مجلدًا.",
        "In Cryptora öffnen": "فتح في Cryptora", "Datei": "ملف", "Ordner": "مجلد",
        "Typ: ": "النوع: ", "Größe: ": "الحجم: ", "Passwort": "كلمة المرور",
        "Passwortstärke": "قوة كلمة المرور", "Entsperren": "إلغاء القفل",
        "Tresor erstellen": "إنشاء الخزنة", "An Fenster anpassen": "ملاءمة للنافذة",
        "Datei exportieren …": "تصدير الملف …", "Ordner exportieren …": "تصدير المجلد …",
        "Neuen Ordner erstellen …": "إنشاء مجلد …", "Umbenennen …": "إعادة تسمية …",
        "Aus Cryptora löschen …": "حذف من Cryptora …",
    },
    "zh": {
        "LOCAL ENCRYPTED FILE SPACE": "本地加密文件空间",
        "Öffnen": "打开", "Einstellungen": "设置", "Details": "详情",
        "Jetzt sperren": "立即锁定", "Mein Tresor": "我的保险库", "ORDNERSTRUKTUR": "文件夹结构",
        "PFAD": "路径", "Gehe zu": "前往", "Suchen": "搜索", "Sortieren": "排序",
        "Name": "名称", "Größe": "大小", "Datum": "日期", "Meine Dateien": "我的文件",
        "NAME": "名称", "TYP": "类型", "GRÖSSE": "大小", "GEÄNDERT": "修改时间",
        "HINZUGEFÜGT": "添加时间", "Nichts ausgewählt": "未选择项目",
        "Wähle eine Datei oder einen Ordner aus.": "请选择文件或文件夹。",
        "In Cryptora öffnen": "在 Cryptora 中打开", "Datei": "文件", "Ordner": "文件夹",
        "Typ: ": "类型：", "Größe: ": "大小：", "Passwort": "密码",
        "Passwortstärke": "密码强度", "Entsperren": "解锁",
        "Tresor erstellen": "创建保险库", "An Fenster anpassen": "适应窗口",
        "Datei exportieren …": "导出文件 …", "Ordner exportieren …": "导出文件夹 …",
        "Neuen Ordner erstellen …": "新建文件夹 …", "Umbenennen …": "重命名 …",
        "Aus Cryptora löschen …": "从 Cryptora 删除 …",
    },
    "ja": {
        "LOCAL ENCRYPTED FILE SPACE": "ローカル暗号化ファイル領域",
        "Öffnen": "開く", "Einstellungen": "設定", "Details": "詳細",
        "Jetzt sperren": "今すぐロック", "Mein Tresor": "マイ保管庫", "ORDNERSTRUKTUR": "フォルダー構成",
        "PFAD": "パス", "Gehe zu": "移動", "Suchen": "検索", "Sortieren": "並べ替え",
        "Name": "名前", "Größe": "サイズ", "Datum": "日付", "Meine Dateien": "マイファイル",
        "NAME": "名前", "TYP": "種類", "GRÖSSE": "サイズ", "GEÄNDERT": "更新日",
        "HINZUGEFÜGT": "追加日", "Nichts ausgewählt": "選択されていません",
        "Wähle eine Datei oder einen Ordner aus.": "ファイルまたはフォルダーを選択してください。",
        "In Cryptora öffnen": "Cryptora で開く", "Datei": "ファイル", "Ordner": "フォルダー",
        "Typ: ": "種類: ", "Größe: ": "サイズ: ", "Passwort": "パスワード",
        "Passwortstärke": "パスワードの強度", "Entsperren": "ロック解除",
        "Tresor erstellen": "保管庫を作成", "An Fenster anpassen": "ウィンドウに合わせる",
        "Datei exportieren …": "ファイルをエクスポート …", "Ordner exportieren …": "フォルダーをエクスポート …",
        "Neuen Ordner erstellen …": "新しいフォルダーを作成 …", "Umbenennen …": "名前を変更 …",
        "Aus Cryptora löschen …": "Cryptora から削除 …",
    },
    "ko": {
        "LOCAL ENCRYPTED FILE SPACE": "로컬 암호화 파일 공간",
        "Öffnen": "열기", "Einstellungen": "설정", "Details": "세부 정보",
        "Jetzt sperren": "지금 잠그기", "Mein Tresor": "내 금고", "ORDNERSTRUKTUR": "폴더 구조",
        "PFAD": "경로", "Gehe zu": "이동", "Suchen": "검색", "Sortieren": "정렬",
        "Name": "이름", "Größe": "크기", "Datum": "날짜", "Meine Dateien": "내 파일",
        "NAME": "이름", "TYP": "유형", "GRÖSSE": "크기", "GEÄNDERT": "수정됨",
        "HINZUGEFÜGT": "추가됨", "Nichts ausgewählt": "선택된 항목 없음",
        "Wähle eine Datei oder einen Ordner aus.": "파일 또는 폴더를 선택하세요.",
        "In Cryptora öffnen": "Cryptora에서 열기", "Datei": "파일", "Ordner": "폴더",
        "Typ: ": "유형: ", "Größe: ": "크기: ", "Passwort": "비밀번호",
        "Passwortstärke": "비밀번호 강도", "Entsperren": "잠금 해제",
        "Tresor erstellen": "금고 만들기", "An Fenster anpassen": "창에 맞추기",
        "Datei exportieren …": "파일 내보내기 …", "Ordner exportieren …": "폴더 내보내기 …",
        "Neuen Ordner erstellen …": "새 폴더 만들기 …", "Umbenennen …": "이름 바꾸기 …",
        "Aus Cryptora löschen …": "Cryptora에서 삭제 …",
    },
    "hi": {
        "LOCAL ENCRYPTED FILE SPACE": "स्थानीय एन्क्रिप्टेड फ़ाइल स्थान",
        "Öffnen": "खोलें", "Einstellungen": "सेटिंग्स", "Details": "विवरण",
        "Jetzt sperren": "अभी लॉक करें", "Mein Tresor": "मेरा वॉल्ट", "ORDNERSTRUKTUR": "फ़ोल्डर संरचना",
        "PFAD": "पथ", "Gehe zu": "जाएँ", "Suchen": "खोजें", "Sortieren": "क्रमबद्ध करें",
        "Name": "नाम", "Größe": "आकार", "Datum": "तारीख", "Meine Dateien": "मेरी फ़ाइलें",
        "NAME": "नाम", "TYP": "प्रकार", "GRÖSSE": "आकार", "GEÄNDERT": "बदला गया",
        "HINZUGEFÜGT": "जोड़ा गया", "Nichts ausgewählt": "कुछ भी चयनित नहीं",
        "Wähle eine Datei oder einen Ordner aus.": "कृपया फ़ाइल या फ़ोल्डर चुनें।",
        "In Cryptora öffnen": "Cryptora में खोलें", "Datei": "फ़ाइल", "Ordner": "फ़ोल्डर",
        "Typ: ": "प्रकार: ", "Größe: ": "आकार: ", "Passwort": "पासवर्ड",
        "Passwortstärke": "पासवर्ड की मज़बूती", "Entsperren": "अनलॉक करें",
        "Tresor erstellen": "वॉल्ट बनाएँ", "An Fenster anpassen": "विंडो में फ़िट करें",
        "Datei exportieren …": "फ़ाइल निर्यात करें …", "Ordner exportieren …": "फ़ोल्डर निर्यात करें …",
        "Neuen Ordner erstellen …": "नया फ़ोल्डर बनाएँ …", "Umbenennen …": "नाम बदलें …",
        "Aus Cryptora löschen …": "Cryptora से हटाएँ …",
    },
    "sv": {
        "LOCAL ENCRYPTED FILE SPACE": "LOKALT KRYPTERAT FILUTRYMME",
        "Öffnen": "Öppna", "Einstellungen": "Inställningar", "Details": "Detaljer",
        "Jetzt sperren": "Lås nu", "Mein Tresor": "Mitt valv", "ORDNERSTRUKTUR": "MAPPSTRUKTUR",
        "PFAD": "SÖKVÄG", "Gehe zu": "Gå till", "Suchen": "Sök", "Sortieren": "Sortera",
        "Name": "Namn", "Größe": "Storlek", "Datum": "Datum", "Meine Dateien": "Mina filer",
        "NAME": "NAMN", "TYP": "TYP", "GRÖSSE": "STORLEK", "GEÄNDERT": "ÄNDRAD",
        "HINZUGEFÜGT": "TILLAGD", "Nichts ausgewählt": "Inget valt",
        "Wähle eine Datei oder einen Ordner aus.": "Välj en fil eller mapp.",
        "In Cryptora öffnen": "Öppna i Cryptora", "Datei": "Fil", "Ordner": "Mapp",
        "Typ: ": "Typ: ", "Größe: ": "Storlek: ", "Passwort": "Lösenord",
        "Passwortstärke": "Lösenordsstyrka", "Entsperren": "Lås upp",
        "Tresor erstellen": "Skapa valv", "An Fenster anpassen": "Anpassa till fönstret",
        "Datei exportieren …": "Exportera fil …", "Ordner exportieren …": "Exportera mapp …",
        "Neuen Ordner erstellen …": "Skapa ny mapp …", "Umbenennen …": "Byt namn …",
        "Aus Cryptora löschen …": "Ta bort från Cryptora …",
    },
    "ro": {
        "LOCAL ENCRYPTED FILE SPACE": "SPAȚIU LOCAL DE FIȘIERE CRIPTATE",
        "Öffnen": "Deschide", "Einstellungen": "Setări", "Details": "Detalii",
        "Jetzt sperren": "Blochează acum", "Mein Tresor": "Seiful meu", "ORDNERSTRUKTUR": "STRUCTURA DOSARELOR",
        "PFAD": "CALE", "Gehe zu": "Mergi la", "Suchen": "Caută", "Sortieren": "Sortează",
        "Name": "Nume", "Größe": "Dimensiune", "Datum": "Dată", "Meine Dateien": "Fișierele mele",
        "NAME": "NUME", "TYP": "TIP", "GRÖSSE": "DIMENSIUNE", "GEÄNDERT": "MODIFICAT",
        "HINZUGEFÜGT": "ADĂUGAT", "Nichts ausgewählt": "Nimic selectat",
        "Wähle eine Datei oder einen Ordner aus.": "Selectează un fișier sau un dosar.",
        "In Cryptora öffnen": "Deschide în Cryptora", "Datei": "Fișier", "Ordner": "Dosar",
        "Typ: ": "Tip: ", "Größe: ": "Dimensiune: ", "Passwort": "Parolă",
        "Passwortstärke": "Puterea parolei", "Entsperren": "Deblochează",
        "Tresor erstellen": "Creează seiful", "An Fenster anpassen": "Potrivește la fereastră",
        "Datei exportieren …": "Exportă fișierul …", "Ordner exportieren …": "Exportă dosarul …",
        "Neuen Ordner erstellen …": "Creează dosar nou …", "Umbenennen …": "Redenumește …",
        "Aus Cryptora löschen …": "Șterge din Cryptora …",
    },
}
for _code, _mapping in _EXTRA_CORE_TRANSLATIONS.items():
    _TRANSLATIONS[_code] = _mapping


# Cryptora 6.1 first-run profile choice and encrypted backup workflow.
_TRANSLATIONS["en"].update({
    "CRYPTORA 6.1 · ERSTEINRICHTUNG": "CRYPTORA 6.1 · FIRST-TIME SETUP",
    "Wie möchtest du mit deinen bisherigen Cryptora-Daten umgehen?": "How would you like to handle your existing Cryptora data?",
    "Erkanntes älteres Profil": "Detected older profile",
    "Kein älteres Profil gefunden. Du kannst einen neuen Tresor einrichten oder eine separat verschlüsselte Sicherung wiederherstellen.": "No older profile was found. You can create a new vault or restore a separately encrypted backup.",
    "Komplett neu einrichten": "Set up completely new",
    "Ausgewähltes Profil übernehmen": "Migrate selected profile",
    "Verschlüsselte Sicherung wiederherstellen …": "Restore encrypted backup …",
    "Unabhängiges Backup-Passwort eingeben:": "Enter the separate backup password:",
    "Neues Backup-Passwort · mindestens 10 Zeichen": "New backup password · at least 10 characters",
    "Backup-Passwort wiederholen": "Repeat backup password",
    "Unabhängiges Backup-Passwort": "Separate backup password",
    "Verschlüsselte Sicherung erstellen": "Create encrypted backup",
    "Ort für die verschlüsselte Sicherung auswählen": "Choose a location for the encrypted backup",
    "Die Sicherung wurde in das neue V6.0-Profil wiederhergestellt.\n\nDie Backup-Datei und das ältere Profil bleiben unverändert. Melde dich anschließend mit dem bisherigen Tresor-Passwort an.\nDas unabhängige Backup-Passwort wird nur zum Öffnen der Sicherung verwendet.": "The backup was restored into the new V6.0 profile.\n\nThe backup file and older profile remain unchanged. Sign in with the previous vault password.\nThe separate backup password is only used to open the backup.",
})
_TRANSLATIONS["fr"].update({
    "CRYPTORA 6.1 · ERSTEINRICHTUNG": "CRYPTORA 6.1 · PREMIÈRE CONFIGURATION",
    "Wie möchtest du mit deinen bisherigen Cryptora-Daten umgehen?": "Que souhaitez-vous faire de vos anciennes données Cryptora ?",
    "Erkanntes älteres Profil": "Ancien profil détecté",
    "Kein älteres Profil gefunden. Du kannst einen neuen Tresor einrichten oder eine separat verschlüsselte Sicherung wiederherstellen.": "Aucun ancien profil n’a été trouvé. Vous pouvez créer un nouveau coffre ou restaurer une sauvegarde chiffrée séparément.",
    "Komplett neu einrichten": "Nouvelle configuration complète",
    "Ausgewähltes Profil übernehmen": "Importer le profil sélectionné",
    "Verschlüsselte Sicherung wiederherstellen …": "Restaurer une sauvegarde chiffrée …",
    "Unabhängiges Backup-Passwort eingeben:": "Saisissez le mot de passe indépendant de la sauvegarde :",
    "Neues Backup-Passwort · mindestens 10 Zeichen": "Nouveau mot de passe de sauvegarde · 10 caractères minimum",
    "Backup-Passwort wiederholen": "Confirmer le mot de passe de sauvegarde",
    "Unabhängiges Backup-Passwort": "Mot de passe indépendant de sauvegarde",
    "Verschlüsselte Sicherung erstellen": "Créer une sauvegarde chiffrée",
    "Ort für die verschlüsselte Sicherung auswählen": "Choisir l’emplacement de la sauvegarde chiffrée",
})
