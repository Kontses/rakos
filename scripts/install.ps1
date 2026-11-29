# Αυτόματο script εγκατάστασης του SecMind για Windows 11 (PowerShell)
$ErrorActionPreference = "Stop"

Write-Host "[*] Έλεγχος Go toolchain..."
$goCmd = Get-Command go -ErrorAction SilentlyContinue
if (-not $goCmd) {
    if (Test-Path "C:\Program Files\Go\bin\go.exe") {
        $env:Path = "C:\Program Files\Go\bin;" + $env:Path
    } else {
        Write-Host "[*] Η Go δεν βρέθηκε. Αυτόματη εγκατάσταση μέσω winget..."
        winget install --id GoLang.Go --exact --silent --accept-package-agreements --accept-source-agreements
        $env:Path = "C:\Program Files\Go\bin;" + $env:Path
    }
}

$env:GOTOOLCHAIN = "auto"
$env:CGO_ENABLED = "0"

Write-Host "[*] Αυτόματη λήψη εξαρτήσεων Go (go.mod / go.sum)..."
go mod download

Write-Host "[*] Μεταγλώττιση secmind.exe..."
New-Item -ItemType Directory -Force -Path "dist" | Out-Null
go build -trimpath -ldflags="-s -w" -o "dist\secmind.exe" .\cmd\secmind

$installDir = Join-Path $env:LOCALAPPDATA "Programs\SecMind"
New-Item -ItemType Directory -Force -Path $installDir | Out-Null
Copy-Item -Force "dist\secmind.exe" (Join-Path $installDir "secmind.exe")

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($userPath -notlike "*$installDir*") {
    [Environment]::SetEnvironmentVariable("Path", "$userPath;$installDir", "User")
    Write-Host "[+] Προστέθηκε το $installDir στο User PATH (άνοιξε νέο τερματικό για να ισχύσει παντού)."
}

Write-Host "[+] Η εγκατάσταση ολοκληρώθηκε επιτυχώς!"
& (Join-Path $installDir "secmind.exe") version
