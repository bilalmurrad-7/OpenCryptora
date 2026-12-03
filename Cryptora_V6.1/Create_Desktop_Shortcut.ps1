$ErrorActionPreference = 'Stop'
$project = Split-Path -Parent $MyInvocation.MyCommand.Path
$appExe = Join-Path $project 'dist\Cryptora\Cryptora.exe'
$icon = Join-Path $project 'cryptora.ico'

if (-not (Test-Path -LiteralPath $appExe)) {
    throw 'Cryptora.exe wurde nicht gefunden. Bitte Setup_Cryptora.bat erneut ausführen.'
}
if (-not (Test-Path -LiteralPath $icon)) {
    throw 'cryptora.ico wurde nicht gefunden.'
}

$shell = New-Object -ComObject WScript.Shell
function New-CryptoraShortcut([string]$Path) {
    $parent = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $shortcut = $shell.CreateShortcut($Path)
    $shortcut.TargetPath = $appExe
    $shortcut.WorkingDirectory = Split-Path -Parent $appExe
    $shortcut.Description = 'Cryptora 6.1 – lokaler verschlüsselter Dateitresor'
    $shortcut.IconLocation = "$icon,0"
    $shortcut.Save()
    # Reinstallation should also restore the desktop link if the old Incognito setting hid it.
    $created = Get-Item -LiteralPath $Path -Force
    if (($created.Attributes -band [IO.FileAttributes]::Hidden) -ne 0) {
        $created.Attributes = $created.Attributes -band (-bnot [IO.FileAttributes]::Hidden)
    }
}

# Desktop icon: same filename updates the previous Python-based shortcut in place.
$desktop = [Environment]::GetFolderPath('Desktop')
$desktopShortcut = Join-Path $desktop 'Cryptora.lnk'
New-CryptoraShortcut $desktopShortcut

# A Programs / Start Menu shortcut is indexed by Windows Search and appears by name.
$programs = [Environment]::GetFolderPath('Programs')
$startMenuShortcut = Join-Path $programs 'Cryptora.lnk'
New-CryptoraShortcut $startMenuShortcut

Write-Host "Desktop-Verknüpfung: $desktopShortcut"
Write-Host "Startmenü-Verknüpfung: $startMenuShortcut"
Write-Host 'Windows-Suche kann Cryptora jetzt über den Startmenü-Eintrag finden.'
