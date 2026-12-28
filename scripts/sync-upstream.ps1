#Requires -Version 7.0
<#
.SYNOPSIS
    Fast-forwards `main` from upstream Ray-lea/Argus and rebases `ai-background` cleanly on top.
.EXAMPLE
    ./scripts/sync-upstream.ps1
    ./scripts/sync-upstream.ps1 -Push -BuildQuick
#>
[CmdletBinding()]
param(
    [string]$UpstreamRemote = 'upstream',
    [string]$OriginRemote = 'origin',
    [string]$UpstreamBranch = 'main',
    [string]$FeatureBranch = 'ai-background',
    [switch]$Push,
    [switch]$Test,
    [switch]$BuildQuick,
    [switch]$BuildRelease
)

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path

Push-Location $repoRoot
try {
    $dirty = git status --porcelain
    if ($dirty) {
        throw "Working tree is not clean. Commit or stash changes before syncing.`n$dirty"
    }

    Write-Host "Fetching $UpstreamRemote (delta fetch)..." -ForegroundColor Cyan
    git fetch $UpstreamRemote --prune

    $currentBranch = (git rev-parse --abbrev-ref HEAD).Trim()

    Write-Host "Fast-forwarding local $UpstreamBranch to $UpstreamRemote/$UpstreamBranch..." -ForegroundColor Cyan
    git checkout $UpstreamBranch
    git merge --ff-only "$UpstreamRemote/$UpstreamBranch"

    if ($Push) {
        Write-Host "Pushing fast-forwarded $UpstreamBranch to $OriginRemote..." -ForegroundColor Cyan
        git push $OriginRemote $UpstreamBranch
    }

    Write-Host "Rebasing $FeatureBranch onto $UpstreamBranch..." -ForegroundColor Cyan
    git checkout $FeatureBranch
    git rebase $UpstreamBranch

    if ($Push) {
        Write-Host "Updating $OriginRemote/$FeatureBranch (with --force-with-lease)..." -ForegroundColor Cyan
        git push --force-with-lease $OriginRemote $FeatureBranch
    }

    if ($Test) {
        & (Join-Path $PSScriptRoot 'build-fork.ps1') -Mode test
    }
    if ($BuildQuick) {
        & (Join-Path $PSScriptRoot 'build-fork.ps1') -Mode quick
    }
    if ($BuildRelease) {
        & (Join-Path $PSScriptRoot 'build-fork.ps1') -Mode release
    }

    Write-Host "Sync complete. Current HEAD on $FeatureBranch:" -ForegroundColor Green
    git log -n 5 --oneline
}
finally {
    Pop-Location
}
