# Automated Rakos installer for Windows 11 (PowerShell)
$ErrorActionPreference = "Stop"

Write-Host "[*] Checking Go toolchain..."
$goCmd = Get-Command go -ErrorAction SilentlyContinue
if (-not $goCmd) {
    if (Test-Path "C:\Program Files\Go\bin\go.exe") {
        $env:Path = "C:\Program Files\Go\bin;" + $env:Path
    } else {
        Write-Host "[*] Go not found. Installing automatically via winget..."
        winget install --id GoLang.Go --exact --silent --accept-package-agreements --accept-source-agreements
        $env:Path = "C:\Program Files\Go\bin;" + $env:Path
    }
}

$env:GOTOOLCHAIN = "auto"
$env:CGO_ENABLED = "0"

Write-Host "[*] Downloading Go module dependencies (go.mod / go.sum)..."
go mod download

Write-Host "[*] Compiling rakos.exe..."
New-Item -ItemType Directory -Force -Path "dist" | Out-Null
go build -trimpath -ldflags="-s -w" -o "dist\rakos.exe" .\cmd\rakos

$installDir = Join-Path $env:LOCALAPPDATA "Programs\Rakos"
New-Item -ItemType Directory -Force -Path $installDir | Out-Null
Copy-Item -Force "dist\rakos.exe" (Join-Path $installDir "rakos.exe")

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($userPath -notlike "*$installDir*") {
    [Environment]::SetEnvironmentVariable("Path", "$userPath;$installDir", "User")
    Write-Host "[+] Added $installDir to User PATH (open a new terminal to apply everywhere)."
}

# Idempotently add Rakos Shell Integration (mktarget, settarget, lstargets) to PowerShell $PROFILE
if ($PROFILE) {
    $profileDir = Split-Path -Parent $PROFILE
    if (-not (Test-Path $profileDir)) {
        New-Item -ItemType Directory -Force -Path $profileDir | Out-Null
    }
    $existingProfile = ""
    if (Test-Path $PROFILE) {
        $existingProfile = Get-Content -Raw $PROFILE -ErrorAction SilentlyContinue
    }
    if ($existingProfile -notlike "*rakos shell*") {
        $hookSnippet = "`r`n# Rakos Shell Integration (mktarget, settarget, lstargets)`r`nif (Get-Command rakos -ErrorAction SilentlyContinue) { Invoke-Expression (& rakos shell powershell) }`r`n"
        Add-Content -Path $PROFILE -Value $hookSnippet -Encoding UTF8
        Write-Host "[+] Enabled mktarget / settarget / lstargets in $PROFILE!"
    }
}

Write-Host "[+] Installation completed successfully!"
& (Join-Path $installDir "rakos.exe") version
