#Requires -Version 7.0
<#
.SYNOPSIS
    Replaces the installed C:\Program Files\Argus\argus.exe with our fork build
    and refreshes Argus Admin Run, Privileged Service, and Task Manager copies
    using Argus's official post-install hooks.
.EXAMPLE
    ./scripts/deploy-fork.ps1
    ./scripts/deploy-fork.ps1 -Profile release
    ./scripts/deploy-fork.ps1 -Rollback
#>
[CmdletBinding()]
param(
    [ValidateSet('quick', 'release')]
    [string]$Profile = 'quick',
    [string]$InstallDir = 'C:\Program Files\Argus',
    [switch]$Rollback,
    [switch]$NoRelaunch,
    [string]$LogFile
)

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$sourceExe = Join-Path $repoRoot "target\$Profile\argus.exe"
$targetExe = Join-Path $InstallDir 'argus.exe'
$backupExe = Join-Path $InstallDir 'argus.orig-backup.exe'

if (!$Rollback -and !(Test-Path -LiteralPath $sourceExe)) {
    throw "Built binary not found: $sourceExe. Run ./scripts/build-fork.ps1 -Mode $Profile first."
}
if (!(Test-Path -LiteralPath $InstallDir)) {
    throw "Argus install directory not found: $InstallDir"
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)

if (!$isAdmin) {
    $effectiveLog = if ($LogFile) { $LogFile } else { Join-Path $env:TEMP 'argus-deploy-fork.log' }
    if (Test-Path -LiteralPath $effectiveLog) { Remove-Item -LiteralPath $effectiveLog -Force }
    $argList = @(
        '-NoLogo', '-NoProfile', '-File', "`"$PSCommandPath`"",
        '-Profile', $Profile,
        '-InstallDir', "`"$InstallDir`"",
        '-LogFile', "`"$effectiveLog`"",
        '-NoRelaunch'
    )
    if ($Rollback) { $argList += '-Rollback' }
    Write-Host "Requesting administrator elevation (UAC) to update $targetExe..." -ForegroundColor Cyan
    $proc = Start-Process -FilePath (Get-Process -Id $PID).Path -ArgumentList $argList -Verb RunAs -Wait -PassThru
    if (Test-Path -LiteralPath $effectiveLog) {
        Get-Content -LiteralPath $effectiveLog | Write-Host
    }
    if ($proc.ExitCode -ne 0) {
        throw "Elevated deploy failed with exit code $($proc.ExitCode)."
    }
    if (!$NoRelaunch) {
        Write-Host "Launching updated Argus from $targetExe..." -ForegroundColor Cyan
        Start-Process -FilePath 'explorer.exe' -ArgumentList "`"$targetExe`""
    }
    return
}

function Write-Log([string]$Msg) {
    $line = "[$(Get-Date -Format 'HH:mm:ss')] $Msg"
    Write-Host $line
    if ($LogFile) { Add-Content -LiteralPath $LogFile -Value $line -Encoding utf8 }
}

function Invoke-Hook([string]$Exe, [string]$Arg, [switch]$AllowNonZero) {
    Write-Log "Running: `"$Exe`" $Arg"
    $p = Start-Process -FilePath $Exe -ArgumentList $Arg -Wait -PassThru -WindowStyle Hidden
    Write-Log "  -> exit code: $($p.ExitCode)"
    if (!$AllowNonZero -and $p.ExitCode -ne 0) {
        throw "Hook $Arg failed with exit code $($p.ExitCode)"
    }
}

try {
    if ($Rollback) {
        if (!(Test-Path -LiteralPath $backupExe)) {
            throw "Backup not found: $backupExe"
        }
        Write-Log "Rolling back $targetExe from $backupExe..."
        Invoke-Hook $backupExe '--argus-close-copies' -AllowNonZero
        Get-Process -Name 'argus','argus-admin','argus-taskmgr-ui' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 500
        Copy-Item -LiteralPath $backupExe -Destination $targetExe -Force
    } else {
        if (!(Test-Path -LiteralPath $backupExe) -and (Test-Path -LiteralPath $targetExe)) {
            Write-Log "Backing up original Argus to $backupExe..."
            Copy-Item -LiteralPath $targetExe -Destination $backupExe -Force
        }
        Write-Log "Closing running Argus UI copies..."
        Invoke-Hook $sourceExe '--argus-close-copies' -AllowNonZero
        Get-Process -Name 'argus','argus-admin','argus-taskmgr-ui' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 500

        Write-Log "Copying $sourceExe -> $targetExe..."
        $tmpExe = Join-Path $InstallDir 'argus.new.tmp'
        Copy-Item -LiteralPath $sourceExe -Destination $tmpExe -Force
        Move-Item -LiteralPath $tmpExe -Destination $targetExe -Force
    }

    Write-Log "Refreshing Admin Run protected runtime..."
    Invoke-Hook $targetExe '--argus-admin-refresh' -AllowNonZero

    if (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\ArgusPrivileged') {
        Write-Log "Refreshing ArgusPrivileged service & Task Manager replacement..."
        Invoke-Hook $targetExe '--argus-service-refresh' -AllowNonZero
    }

    Write-Log "Refreshing shell icons..."
    Invoke-Hook $targetExe '--argus-refresh-icons' -AllowNonZero

    Write-Log "Deploy succeeded."
    if (!$NoRelaunch) {
        Start-Process -FilePath $targetExe -WorkingDirectory $InstallDir
    }
}
catch {
    Write-Log "ERROR: $($_.Exception.Message)"
    exit 1
}
