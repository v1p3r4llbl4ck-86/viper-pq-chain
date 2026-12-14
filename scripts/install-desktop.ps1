# SPDX-License-Identifier: BUSL-1.1
# Viper PQ Chain - the graphical interface on a Windows desktop, with an icon.
# The same job as scripts/install-desktop.sh on Linux and macOS.
#
# Save this file, then in PowerShell:
#   powershell -ExecutionPolicy Bypass -File install-desktop.ps1
#
# For the computer of a person who seals and verifies documents and does not
# use a terminal (docs/gui.md). What it does, for the current user only, no
# administrator rights:
#   1. downloads the pqcd release for windows-x86_64, verifies the Sigstore
#      signature of SHA256SUMS (made by this repository's release workflow)
#      with `cosign`, then checks the zip against it;
#   2. installs the program in %LOCALAPPDATA%\Viper\bin\pqcd.exe;
#   3. adds "Viper - Sigilla e verifica" to the Start menu and to the desktop:
#      the icon opens a window running `pqcd gui`, which opens the page in the
#      browser.
# The first time, that window makes the wallet with the person: a passphrase
# and 24 words to write on paper. Closing the window stops the interface.
#
# Options:
#   -Version vX.Y.Z   a specific release (default: the latest)
#   -Binary <path>    install this pqcd.exe (one you built) instead of
#                     downloading a release
#   -From <url>       take the release files from this address instead of
#                     GitHub (a mirror, or a folder served for a test); it
#                     needs -Version
#   -SkipSignature    run without cosign: the zip is then checked only against
#                     a SHA256SUMS file that is itself unverified
#   -Uninstall        remove the program and the icons (wallets and evidence
#                     files under %USERPROFILE%\.viper are never touched)
param(
  [string]$Version = "latest",
  [string]$Binary = "",
  [string]$From = "",
  [switch]$SkipSignature,
  [switch]$Uninstall
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Repo = "v1p3r4llbl4ck-86/viper-pq-chain"
$Dir = Join-Path $env:LOCALAPPDATA "Viper"
$Bin = Join-Path $Dir "bin"
$Exe = Join-Path $Bin "pqcd.exe"
$Launcher = Join-Path $Bin "viper-gui.cmd"
$LinkName = "Viper - Sigilla e verifica.lnk"
$Links = @(
  (Join-Path ([Environment]::GetFolderPath("Programs")) $LinkName),
  (Join-Path ([Environment]::GetFolderPath("Desktop")) $LinkName)
)

function Say($text) { Write-Host "==> $text" -ForegroundColor Cyan }
function Die($text) { Write-Host "error: $text" -ForegroundColor Red; exit 1 }

if ($Uninstall) {
  foreach ($f in @($Exe, $Launcher) + $Links) {
    if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force }
  }
  foreach ($d in @($Bin, $Dir)) {
    if ((Test-Path -LiteralPath $d) -and -not (Get-ChildItem -LiteralPath $d -Force)) {
      Remove-Item -LiteralPath $d -Force
    }
  }
  Say "removed. Wallets and evidence files under $env:USERPROFILE\.viper were not touched."
  exit 0
}

New-Item -ItemType Directory -Force -Path $Bin | Out-Null

if ($Binary) {
  if (-not (Test-Path -LiteralPath $Binary -PathType Leaf)) { Die "$Binary is not a file" }
  Copy-Item -LiteralPath $Binary -Destination $Exe -Force
  $Version = "from $Binary"
} else {
  if ($env:PROCESSOR_ARCHITECTURE -notin @("AMD64", "ARM64")) {
    Die "the release is built for 64-bit Windows, this machine is $env:PROCESSOR_ARCHITECTURE"
  }
  if (-not $SkipSignature -and -not (Get-Command cosign -ErrorAction SilentlyContinue)) {
    Die "cosign not found. Install it (https://docs.sigstore.dev/cosign/system_config/installation/) or run again with -SkipSignature (the download is then not authenticated)."
  }
  if ($From -and $Version -eq "latest") { Die "-From needs -Version" }
  if ($Version -eq "latest") {
    $Version = (Invoke-RestMethod -UseBasicParsing "https://api.github.com/repos/$Repo/releases/latest").tag_name
    if (-not $Version) { Die "could not read the latest release" }
  }
  if ($Version -notmatch '^v\d+\.\d+\.\d+$') { Die "not a release name: $Version" }
  $Rel = if ($From) { $From.TrimEnd("/") } else { "https://github.com/$Repo/releases/download/$Version" }
  $Tmp = Join-Path ([IO.Path]::GetTempPath()) ("viper-" + [Guid]::NewGuid().ToString("N"))
  New-Item -ItemType Directory -Path $Tmp | Out-Null
  try {
    Say "pqcd ${Version}: download and verify"
    $Zip = "pqcd-$Version-windows-x86_64.zip"
    Invoke-WebRequest -UseBasicParsing -Uri "$Rel/$Zip" -OutFile (Join-Path $Tmp $Zip)
    Invoke-WebRequest -UseBasicParsing -Uri "$Rel/SHA256SUMS" -OutFile (Join-Path $Tmp "SHA256SUMS")
    if (-not $SkipSignature) {
      try {
        Invoke-WebRequest -UseBasicParsing -Uri "$Rel/SHA256SUMS.sigstore.json" -OutFile (Join-Path $Tmp "SHA256SUMS.sigstore.json")
      } catch { Die "release $Version has no SHA256SUMS signature" }
      $identity = "^https://github\.com/" + [Regex]::Escape($Repo) + "/\.github/workflows/release\.yml@refs/tags/v"
      $ErrorActionPreference = "Continue"
      & cosign verify-blob --bundle (Join-Path $Tmp "SHA256SUMS.sigstore.json") `
        --certificate-identity-regexp $identity `
        --certificate-oidc-issuer https://token.actions.githubusercontent.com `
        (Join-Path $Tmp "SHA256SUMS") 2>&1 | Out-Null
      $verified = $LASTEXITCODE
      $ErrorActionPreference = "Stop"
      if ($verified -ne 0) { Die "SHA256SUMS signature does not verify - do not run this release" }
      Write-Host "SHA256SUMS signed by $Repo release workflow (Sigstore)"
    } else {
      Write-Host "WARNING: signature not checked (-SkipSignature)"
    }
    $want = $null
    foreach ($line in Get-Content -LiteralPath (Join-Path $Tmp "SHA256SUMS")) {
      $parts = $line.Trim() -split '\s+', 2
      if ($parts.Count -eq 2 -and $parts[1].TrimStart("*") -eq $Zip) { $want = $parts[0].ToLower() }
    }
    $have = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $Tmp $Zip)).Hash.ToLower()
    if (-not $want -or $want -ne $have) { Die "checksum mismatch for $Zip - do not run it" }
    Expand-Archive -LiteralPath (Join-Path $Tmp $Zip) -DestinationPath (Join-Path $Tmp "x") -Force
    $found = Get-ChildItem -LiteralPath (Join-Path $Tmp "x") -Recurse -Filter pqcd.exe | Select-Object -First 1
    if (-not $found) { Die "$Zip holds no pqcd.exe" }
    Copy-Item -LiteralPath $found.FullName -Destination $Exe -Force
  } finally {
    Remove-Item -LiteralPath $Tmp -Recurse -Force -ErrorAction SilentlyContinue
  }
}

$ErrorActionPreference = "Continue"
& $Exe version 2>&1 | Out-Null
$runs = $LASTEXITCODE
$ErrorActionPreference = "Stop"
if ($runs -ne 0) { Die "this system cannot run pqcd.exe (it needs 64-bit Windows 10 or later)" }

# The window the icon opens. It stays open when pqcd stops on an error, so
# that the person can read why.
Set-Content -LiteralPath $Launcher -Encoding ASCII -Value @(
  '@echo off',
  'title Viper - Sigilla e verifica',
  '"%~dp0pqcd.exe" gui %*',
  'if errorlevel 1 pause'
)

$shell = New-Object -ComObject WScript.Shell
foreach ($link in $Links) {
  $parent = Split-Path -Parent $link
  if (-not (Test-Path -LiteralPath $parent)) { continue }
  $s = $shell.CreateShortcut($link)
  $s.TargetPath = $Launcher
  $s.WorkingDirectory = $env:USERPROFILE
  $s.Description = "Sigilla un documento su Viper PQ Chain, verificalo, stampa il QR"
  $s.Save()
}

Say "installed pqcd ($Version)"
Write-Host "Open ""Viper - Sigilla e verifica"" from the Start menu or from the desktop."
Write-Host "The first time, the window that opens makes the wallet with you: a passphrase and"
Write-Host "24 words to write on paper. Then the page opens in the browser."
Write-Host "To remove it: run this script with -Uninstall."
