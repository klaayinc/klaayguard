# Remove every KlaayGuard install from this Windows machine, with every file,
# login entry and stored sign-in that any build ever wrote.
#
# Run it in PowerShell as the user who uses KlaayGuard:
#
#   powershell -ExecutionPolicy Bypass -File uninstall.ps1            remove everything
#   powershell -ExecutionPolicy Bypass -File uninstall.ps1 -DryRun    list what it would remove
#
# Run it as administrator to also remove a per-machine install. Credential
# Manager and the HKCU registry hive belong to one user, so each user who
# signed in to KlaayGuard runs it once.
#
# An Add/Remove Programs entry is ours when its publisher is Klaay and its name
# is KlaayGuard or the pre-rename klaay, as in windows/hooks.nsi.
[CmdletBinding()]
param([switch]$DryRun)

$ErrorActionPreference = 'Continue'
$script:Failed = 0

function Log([string]$Message) { Write-Output $Message }
function Fail([string]$Message) { Write-Output "ERROR $Message"; $script:Failed++ }

function Remove-PathItem([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    if ($DryRun) { Log "would remove $Path"; return }
    Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $Path) { Fail "could not remove $Path" } else { Log "removed $Path" }
}

# Run an uninstaller and wait at most $TimeoutSeconds. A dialog nobody can
# answer looks like a slow uninstall, so an unbounded wait never ends.
function Invoke-Uninstaller([string]$Path, [string[]]$Arguments, [int]$TimeoutSeconds = 240) {
    # One string, never an array: PowerShell 7 quotes an array element with a
    # space, and NSIS reads _?= only when it is last and unquoted.
    $p = Start-Process -FilePath $Path -ArgumentList ($Arguments -join ' ') -PassThru
    if (-not $p.WaitForExit($TimeoutSeconds * 1000)) {
        try { $p.Kill() } catch { }
        Fail "'$Path $($Arguments -join ' ')' did not finish in $TimeoutSeconds s"
        return $null
    }
    return $p.ExitCode
}

# --- Installs in Add/Remove Programs -----------------------------------------

$UninstallRoots = @(
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall',
    'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
)

function Get-KlaayGuardEntries {
    foreach ($root in $UninstallRoots) {
        if (-not (Test-Path $root)) { continue }
        foreach ($key in Get-ChildItem $root -ErrorAction SilentlyContinue) {
            $p = Get-ItemProperty $key.PSPath -ErrorAction SilentlyContinue
            if (-not $p) { continue }
            # KlaayGuard-Dev and KlaayGuard-Staging are the development and staging builds.
            if ($p.Publisher -ieq 'Klaay' -and $p.DisplayName -match '^(?i)(KlaayGuard(-Dev|-Staging)?|klaay)$') {
                $p
            }
        }
    }
}

# Every folder a KlaayGuard install used, from its entry, for the file sweep.
$script:InstallDirs = New-Object System.Collections.Generic.List[string]

function Remove-Installs {
    foreach ($entry in @(Get-KlaayGuardEntries)) {
        $name = $entry.PSChildName
        if ($entry.WindowsInstaller -eq 1) {
            # An .msi install, which early releases shipped. The key is its product code.
            if ($DryRun) { Log "would uninstall the MSI install $name"; continue }
            # 3010 is success with a reboot pending; 1605 means it is already gone.
            $code = Invoke-Uninstaller "$env:SystemRoot\System32\msiexec.exe" @('/x', $name, '/qn', '/norestart')
            if ($null -eq $code) { continue }
            if ($code -in 0, 1605, 3010) { Log "uninstalled the MSI install $name" }
            else { Fail "msiexec /x $name exited $code" }
            continue
        }
        $dir = $entry.InstallLocation
        if (-not $dir -and $entry.UninstallString) { $dir = Split-Path ($entry.UninstallString -replace '"', '') }
        if ($dir) {
            $dir = $dir -replace '"', ''
            # The sweep deletes the folder with everything in it, so it takes only
            # a folder named for the product. A custom install folder such as
            # D:\Tools, or %LOCALAPPDATA%\klaay (the pre-rename install folder,
            # which the klaay CLI also writes to), is left to the uninstaller.
            if ((Split-Path -Leaf $dir) -match '^(?i)KlaayGuard(-Dev|-Staging)?$') { $script:InstallDirs.Add($dir) }
        }
        $uninstaller = if ($dir) { Join-Path $dir 'uninstall.exe' } else { $null }
        if ($uninstaller -and (Test-Path -LiteralPath $uninstaller)) {
            if ($DryRun) { Log "would run $uninstaller /S"; continue }
            # _?= runs the uninstaller in place, so the wait covers the whole uninstall.
            $code = Invoke-Uninstaller $uninstaller @('/S', "_?=$dir")
            if ($code -ne 0) {
                # Keep the entry, so Windows still lists the install and a later
                # run tries again. $null is a time-out, which already counts.
                if ($null -ne $code) { Fail "$uninstaller exited $code" }
                continue
            }
            Log "ran $uninstaller"
            Remove-PathItem $uninstaller
        }
        # An uninstaller removes only the key it was built with.
        if ($DryRun) { Log "would remove the entry $($entry.PSPath)" }
        else {
            Remove-Item -LiteralPath $entry.PSPath -Recurse -Force -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $entry.PSPath) { Fail "could not remove the entry $name" } else { Log "removed the entry $name" }
        }
    }
}

# --- Processes ---------------------------------------------------------------

function Stop-Agents {
    $procs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object {
        $_.Path -and (
            $_.Path -match '\\KlaayGuard(-Dev|-Staging)?\.exe$' -or
            $_.Path -match '\\klaayguard-osqueryi[^\\]*\.exe$' -or
            ($_.Path -match '\\klaay\.exe$' -and $_.Path -match '\\(KlaayGuard|klaay)\\klaay\.exe$')
        )
    })
    foreach ($p in $procs) {
        if ($DryRun) { Log "would stop $($p.Path) (pid $($p.Id))"; continue }
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        # A process that still ends holds its files, so the sweep must wait.
        Wait-Process -Id $p.Id -Timeout 10 -ErrorAction SilentlyContinue
        if (Get-Process -Id $p.Id -ErrorAction SilentlyContinue) { Fail "could not stop $($p.Path) (pid $($p.Id))" }
        else { Log "stopped $($p.Path) (pid $($p.Id))" }
    }
}

# --- Login entries -----------------------------------------------------------

function Remove-RunValues {
    $keys = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
    )
    $klaayRun = '\\(KlaayGuard|klaay)\\klaay\.exe'
    # The StartupApproved value holds flags, not a command, so its owner is the
    # Run value beside it. Read that value before the loop removes it. With no
    # Run value, the flag starts nothing, and the uninstall removes it.
    $runKlaay = (Get-ItemProperty $keys[0] -ErrorAction SilentlyContinue).klaay
    $approvedKlaayIsOurs = ($null -eq $runKlaay) -or ("$runKlaay" -match $klaayRun)
    foreach ($key in $keys) {
        if (-not (Test-Path $key)) { continue }
        $props = Get-ItemProperty $key -ErrorAction SilentlyContinue
        # KlaayGuard-Dev and KlaayGuard-Staging are the tauri-plugin-autostart
        # values of the development and staging builds.
        foreach ($name in 'KlaayGuard', 'KlaayGuard-Dev', 'KlaayGuard-Staging', 'klaay') {
            if ($null -eq $props.$name) { continue }
            # "klaay" is ours only when it starts a KlaayGuard or klaay install.
            if ($name -eq 'klaay') {
                if ($key -match 'StartupApproved') { if (-not $approvedKlaayIsOurs) { continue } }
                elseif ("$($props.$name)" -notmatch $klaayRun) { continue }
            }
            if ($DryRun) { Log "would remove the value $name in $key"; continue }
            Remove-ItemProperty -Path $key -Name $name -ErrorAction SilentlyContinue
            # HKLM refuses a user without administrator rights; read it back.
            if ($null -ne (Get-ItemProperty $key -ErrorAction SilentlyContinue).$name) { Fail "could not remove the value $name in $key" }
            else { Log "removed the value $name in $key" }
        }
    }
}

# The klaayguard:// handler that early installers declared. Only a key whose
# command starts klaayguard.exe or KlaayGuard.exe is ours.
function Remove-UrlScheme {
    foreach ($key in 'HKCU:\Software\Classes\klaayguard', 'HKLM:\Software\Classes\klaayguard') {
        $cmd = (Get-ItemProperty -LiteralPath "$key\shell\open\command" -ErrorAction SilentlyContinue).'(default)'
        if (-not $cmd -or $cmd -notmatch '(?i)\\klaayguard\.exe') { continue }
        if ($DryRun) { Log "would remove $key"; continue }
        Remove-Item -LiteralPath $key -Recurse -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $key) { Fail "could not remove $key" } else { Log "removed $key" }
    }
}

# --- Stored sign-in ----------------------------------------------------------

# The keyring crate names each Credential Manager entry "<account>.<service>":
# auth_token.com.klaay.klaayguard, device_identity.com.klaay.klaayguard and the
# same with a .<suffix> service for every other API target.
function Remove-Credentials {
    $targets = cmdkey /list | ForEach-Object {
        if ($_ -match 'target=((auth_token|device_identity)\.com\.klaay\.klaayguard(\.\S+)?)\s*$') { $Matches[1] }
    } | Sort-Object -Unique
    foreach ($t in $targets) {
        if ($DryRun) { Log "would delete the credential $t"; continue }
        cmdkey /delete:$t | Out-Null
        if ($LASTEXITCODE -eq 0) { Log "deleted the credential $t" } else { Fail "could not delete the credential $t" }
    }
}

# --- Files -------------------------------------------------------------------

function Remove-Files {
    $paths = New-Object System.Collections.Generic.List[string]
    foreach ($base in @($env:LOCALAPPDATA, $env:APPDATA)) {
        if (-not $base) { continue }
        # The data folder: logs, the credential fallback, staged installers,
        # and the WebView2 profile (EBWebView).
        Get-ChildItem -LiteralPath $base -Directory -Filter 'com.klaay.app*' -ErrorAction SilentlyContinue |
            ForEach-Object { $paths.Add($_.FullName) }
        foreach ($d in 'KlaayGuard', 'klaay\KlaayGuard') { $paths.Add((Join-Path $base $d)) }
    }
    foreach ($dir in $script:InstallDirs) { $paths.Add($dir) }
    # v0.1.6 to v0.1.19 wrote the early log to the macOS path on every OS.
    if ($env:USERPROFILE) { $paths.Add((Join-Path $env:USERPROFILE 'Library\Logs\com.klaay.app')) }
    $products = 'KlaayGuard', 'KlaayGuard-Dev', 'KlaayGuard-Staging'
    foreach ($root in @($env:LOCALAPPDATA, $env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if ($root) { foreach ($n in $products) { $paths.Add((Join-Path $root $n)) } }
    }
    foreach ($menu in @([Environment]::GetFolderPath('Programs'), [Environment]::GetFolderPath('CommonPrograms'),
                        [Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('CommonDesktopDirectory'))) {
        if ($menu) { foreach ($n in $products) { $paths.Add((Join-Path $menu "$n.lnk")); $paths.Add((Join-Path $menu $n)) } }
    }
    if ($env:TEMP) {
        Get-ChildItem -LiteralPath $env:TEMP -Filter 'KlaayGuard*' -ErrorAction SilentlyContinue |
            ForEach-Object { $paths.Add($_.FullName) }
    }
    foreach ($p in $paths | Sort-Object -Unique) { Remove-PathItem $p }
}

# Stop first: an .msi uninstall cannot delete a running .exe, and only
# schedules the delete for a reboot.
Stop-Agents
Remove-Installs
Remove-RunValues
Remove-UrlScheme
Remove-Credentials
Remove-Files

if ($script:Failed -gt 0) {
    Log "KlaayGuard uninstall finished with $($script:Failed) error(s)"
    exit 1
}
if ($DryRun) { Log 'KlaayGuard uninstall dry run finished; nothing was removed' }
else { Log 'KlaayGuard is removed from this machine' }
exit 0
