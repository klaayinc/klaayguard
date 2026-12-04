# Verifies windows/uninstall.ps1 removes every KlaayGuard install and every
# login entry, stored sign-in and file an earlier build wrote, and spares what
# is not ours. Runs on a throwaway CI runner: it installs the real NSIS and .msi
# builds, plants the leftovers, and runs the script.
# Usage: test-uninstall-windows.ps1 -Installer <nsis.exe> -Msi <app.msi>
param(
    [Parameter(Mandatory = $true)][string]$Installer,
    [Parameter(Mandatory = $true)][string]$Msi
)
$ErrorActionPreference = 'Stop'
$failures = 0
function Fail($msg) { Write-Host "FAIL: $msg"; $script:failures++ }
function Pass($msg) { Write-Host "  ok: $msg" }

$Uninstall = Join-Path $PSScriptRoot '..\windows\uninstall.ps1'
$Installer = (Resolve-Path $Installer).Path
$Msi = (Resolve-Path $Msi).Path
$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'

function Invoke-Bounded([string]$Path, [string[]]$Arguments, [int]$TimeoutSeconds = 240) {
    $p = Start-Process -FilePath $Path -ArgumentList $Arguments -PassThru
    if (-not $p.WaitForExit($TimeoutSeconds * 1000)) {
        try { $p.Kill() } catch { }
        throw "'$Path $($Arguments -join ' ')' did not finish in $TimeoutSeconds s"
    }
    return $p.ExitCode
}

function Get-Entries {
    foreach ($root in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall',
                      'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall',
                      'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall') {
        Get-ChildItem $root -ErrorAction SilentlyContinue | ForEach-Object {
            $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
            if ($p -and ($p.DisplayName -eq 'KlaayGuard' -or $p.DisplayName -eq 'klaay')) { $_.Name }
        }
    }
}

function Get-Credentials {
    cmdkey /list | ForEach-Object { if ($_ -match 'target=(\S+)\s*$') { $Matches[1] } }
}

# --- Two installs: the .msi early releases shipped, then the NSIS build ------
# The NSIS installer removes an .msi install it finds, so the .msi goes in
# second, beside it, as a machine that ran both can hold them.
$code = Invoke-Bounded $Installer @('/S')
if ($code -ne 0) { throw "the NSIS install exited $code" }
$code = Invoke-Bounded "$env:SystemRoot\System32\msiexec.exe" @('/i', $Msi, '/qn', '/norestart')
if ($code -notin 0, 3010) { throw "the .msi install exited $code" }
$entries = @(Get-Entries)
if ($entries.Count -lt 2) { throw "expected two KlaayGuard installs, found: $($entries -join ', ')" }
$deadline = (Get-Date).AddSeconds(30)
while (-not (Get-Process KlaayGuard -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 200 }

# --- The leftovers of earlier builds, and things that are not ours ----------
foreach ($t in 'auth_token.com.klaay.klaayguard', 'device_identity.com.klaay.klaayguard',
               'auth_token.com.klaay.klaayguard.f14f5bbe', 'other.service.target') {
    cmdkey /generic:$t /user:test /pass:test | Out-Null
}
Set-ItemProperty -Path $runKey -Name 'klaay' -Value '"C:\Users\x\AppData\Local\klaay\klaay.exe"'
Set-ItemProperty -Path $runKey -Name 'KlaayGuard-Dev' -Value '"C:\Users\x\AppData\Local\KlaayGuard-Dev\KlaayGuard-Dev.exe"'
Set-ItemProperty -Path $runKey -Name 'Other' -Value '"C:\Other\other.exe"'
$ours = @(
    (Join-Path $env:LOCALAPPDATA 'com.klaay.app.development'),
    (Join-Path $env:LOCALAPPDATA 'KlaayGuard-Dev'),
    (Join-Path $env:APPDATA 'com.klaay.app'),
    (Join-Path $env:TEMP 'KlaayGuard-update.exe'),
    (Join-Path $env:USERPROFILE 'Library\Logs\com.klaay.app')
)
$theirs = @(
    (Join-Path $env:LOCALAPPDATA 'Other\x.txt'),
    (Join-Path $env:LOCALAPPDATA 'klaay\cli.json')
)
foreach ($p in $ours + $theirs) {
    New-Item -ItemType Directory -Force -Path (Split-Path $p) | Out-Null
    if ($p -match '\.(exe|txt|json)$') { Set-Content -Path $p -Value x } else { New-Item -ItemType Directory -Force -Path $p | Out-Null }
}
# An install in a folder the user chose, which holds the user's own files.
$customDir = Join-Path $env:LOCALAPPDATA 'Tools'
$customFile = Join-Path $customDir 'notes.txt'
New-Item -ItemType Directory -Force -Path $customDir | Out-Null
Set-Content -Path $customFile -Value x
$customKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\KlaayGuard-custom-folder'
New-Item -Path $customKey -Force | Out-Null
Set-ItemProperty -Path $customKey -Name DisplayName -Value 'KlaayGuard'
Set-ItemProperty -Path $customKey -Name Publisher -Value 'Klaay'
Set-ItemProperty -Path $customKey -Name InstallLocation -Value $customDir

# --- Dry run --------------------------------------------------------------
Write-Host '==> a dry run lists everything and removes nothing'
& powershell -NoProfile -ExecutionPolicy Bypass -File $Uninstall -DryRun
if ($LASTEXITCODE -ne 0) { Fail "the dry run exited $LASTEXITCODE" }
if (@(Get-Entries).Count -lt 2) { Fail 'the dry run removed an install' }
foreach ($p in $ours) { if (-not (Test-Path $p)) { Fail "the dry run removed $p" } }
if (-not ((Get-Credentials) -contains 'auth_token.com.klaay.klaayguard')) { Fail 'the dry run deleted a credential' }

# --- Uninstall --------------------------------------------------------------
Write-Host '==> the uninstall removes every KlaayGuard trace'
& powershell -NoProfile -ExecutionPolicy Bypass -File $Uninstall
if ($LASTEXITCODE -ne 0) { Fail "the uninstall exited $LASTEXITCODE" }

$left = @(Get-Entries)
if ($left.Count -gt 0) { Fail "installs survived: $($left -join ', ')" } else { Pass 'no KlaayGuard entry in Add/Remove Programs' }
$deadline = (Get-Date).AddSeconds(10)
while ((Get-Process KlaayGuard -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 200 }
if (Get-Process KlaayGuard -ErrorAction SilentlyContinue) { Fail 'KlaayGuard.exe still runs' } else { Pass 'no KlaayGuard process runs' }
$creds = @(Get-Credentials)
foreach ($t in 'auth_token.com.klaay.klaayguard', 'device_identity.com.klaay.klaayguard', 'auth_token.com.klaay.klaayguard.f14f5bbe') {
    if ($creds -contains $t) { Fail "the credential $t survived" }
}
if ($creds -contains 'other.service.target') { Pass 'the unrelated credential stays' } else { Fail 'the uninstall deleted a credential that is not ours' }
$run = Get-ItemProperty $runKey -ErrorAction SilentlyContinue
foreach ($n in 'KlaayGuard', 'KlaayGuard-Dev', 'klaay') { if ($null -ne $run.$n) { Fail "the Run value $n survived" } }
if ($null -eq $run.Other) { Fail 'the uninstall removed the Run value Other' }
foreach ($p in $ours) { if (Test-Path $p) { Fail "$p survived" } }
foreach ($p in $theirs) { if (-not (Test-Path $p)) { Fail "the uninstall removed $p, which is not KlaayGuard's" } }
if (Test-Path $customFile) { Pass 'a custom install folder keeps the user files' } else { Fail "the uninstall deleted $customFile in the custom install folder" }
foreach ($p in (Join-Path $env:LOCALAPPDATA 'KlaayGuard'), (Join-Path $env:LOCALAPPDATA 'com.klaay.app')) {
    if (Test-Path $p) { Fail "$p survived" }
}

# --- Second run ---------------------------------------------------------------
Write-Host '==> a second run on a clean machine is a no-op that succeeds'
$out = & powershell -NoProfile -ExecutionPolicy Bypass -File $Uninstall | Out-String
if ($LASTEXITCODE -ne 0) { Fail "the second run exited $LASTEXITCODE`n$out" }
if ($out -match '(?m)^(removed|ran|uninstalled|deleted|stopped) ') { Fail "the second run changed something:`n$out" }

# --- A "klaay" login value of another program ---------------------------------
Write-Host '==> the uninstall keeps a klaay login value that starts another program'
$approvedKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run'
New-Item -Path $approvedKey -Force -ErrorAction SilentlyContinue | Out-Null
Set-ItemProperty -Path $runKey -Name 'klaay' -Value '"C:\Tools\klaay.exe"'
Set-ItemProperty -Path $approvedKey -Name 'klaay' -Type Binary -Value ([byte[]](2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
& powershell -NoProfile -ExecutionPolicy Bypass -File $Uninstall | Out-Null
if ($LASTEXITCODE -ne 0) { Fail "the run with another klaay value exited $LASTEXITCODE" }
if ($null -eq (Get-ItemProperty $runKey -ErrorAction SilentlyContinue).klaay) { Fail 'the uninstall removed the Run value klaay of another program' }
if ($null -eq (Get-ItemProperty $approvedKey -ErrorAction SilentlyContinue).klaay) { Fail 'the uninstall removed the StartupApproved value klaay of another program' }
else { Pass 'the klaay values of another program stay' }
Remove-ItemProperty -Path $runKey -Name 'klaay' -ErrorAction SilentlyContinue
Remove-ItemProperty -Path $approvedKey -Name 'klaay' -ErrorAction SilentlyContinue

# --- An uninstaller that fails ----------------------------------------------
Write-Host '==> an install whose uninstaller fails stays listed for a later run'
$brokenDir = Join-Path $env:LOCALAPPDATA 'Broken'
$brokenExe = Join-Path $brokenDir 'uninstall.exe'
New-Item -ItemType Directory -Force -Path $brokenDir | Out-Null
# whoami.exe refuses the uninstaller arguments and exits non-zero.
Copy-Item "$env:SystemRoot\System32\whoami.exe" $brokenExe
$brokenKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\KlaayGuard-broken'
New-Item -Path $brokenKey -Force | Out-Null
Set-ItemProperty -Path $brokenKey -Name DisplayName -Value 'KlaayGuard'
Set-ItemProperty -Path $brokenKey -Name Publisher -Value 'Klaay'
Set-ItemProperty -Path $brokenKey -Name InstallLocation -Value $brokenDir
& powershell -NoProfile -ExecutionPolicy Bypass -File $Uninstall | Out-Host
if ($LASTEXITCODE -eq 0) { Fail 'the uninstall succeeded although an uninstaller failed' }
if (-not (Test-Path $brokenExe)) { Fail 'the uninstall deleted the uninstaller that failed' }
if (Test-Path $brokenKey) { Pass 'the failed install stays listed' } else { Fail 'the uninstall removed the entry of the failed install' }
Remove-Item -LiteralPath $brokenKey -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $brokenDir -Recurse -Force -ErrorAction SilentlyContinue

Remove-Item -LiteralPath $customDir -Recurse -Force -ErrorAction SilentlyContinue
cmdkey /delete:other.service.target | Out-Null
Remove-ItemProperty -Path $runKey -Name 'Other' -ErrorAction SilentlyContinue

if ($failures -gt 0) { Write-Host "$failures check(s) failed"; exit 1 }
Write-Host 'PASS: the Windows uninstall removes every KlaayGuard install, credential and file, and spares what is not ours'
