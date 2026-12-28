#Requires -Version 7.0
<#
.SYNOPSIS
    Configures the local Rust + MSVC toolchain (using system rustup if available,
    otherwise portable Rust/MSVC in D:\devtools) and builds or tests the Argus fork.
#>
[CmdletBinding()]
param(
    [ValidateSet('test', 'dev', 'quick', 'release', 'check')]
    [string]$Mode = 'dev',
    [int]$Jobs = 3,
    [string]$PortableRustRoot = 'D:\devtools\portable-rust-1.101.0',
    [string]$PortableMsvcRoot = 'D:\devtools\screencapture-build\msvc',
    [string]$CargoHome = 'D:\devtools\screencapture-build\cargo-cache'
)

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path

if (!(Get-Command cargo -ErrorAction SilentlyContinue)) {
    $ver = (Get-Content (Join-Path $repoRoot '.rust-version') -Raw).Trim()
    $triple = 'x86_64-pc-windows-msvc'
    $rustcBin = Join-Path $PortableRustRoot "rustc-$ver-$triple\rustc\bin"
    $cargoBin = Join-Path $PortableRustRoot "cargo-$ver-$triple\cargo\bin"
    $lldBin = Join-Path $PortableRustRoot "rustc-$ver-$triple\rustc\lib\rustlib\$triple\bin"
    if (!(Test-Path (Join-Path $cargoBin 'cargo.exe'))) {
        throw "cargo.exe not found on PATH or at $cargoBin"
    }
    $env:PATH = "$cargoBin;$rustcBin;$lldBin;$env:PATH"
    if (Test-Path $CargoHome) {
        $env:CARGO_HOME = $CargoHome
    }
}

if (!(Get-Command cl.exe -ErrorAction SilentlyContinue) -and (Test-Path $PortableMsvcRoot)) {
    $vcDir = Get-ChildItem (Join-Path $PortableMsvcRoot 'VC\Tools\MSVC') -Directory | Sort-Object Name -Descending | Select-Object -First 1
    $sdkRoot = Join-Path $PortableMsvcRoot 'Windows Kits\10'
    $sdkVer = (Get-ChildItem (Join-Path $sdkRoot 'Include') -Directory | Sort-Object Name -Descending | Select-Object -First 1).Name
    $compiler = Join-Path $vcDir.FullName 'bin\Hostx64\x64'
    $sdkBin = Join-Path $sdkRoot "bin\$sdkVer\x64"
    $env:PATH = "$compiler;$sdkBin;$env:PATH"
    $fxcPath = Join-Path $sdkBin 'fxc.exe'
    if (!$env:GPUI_FXC_PATH -and (Test-Path $fxcPath)) {
        $env:GPUI_FXC_PATH = $fxcPath
    }
    $env:INCLUDE = (@("$($vcDir.FullName)\include", "$($vcDir.FullName)\atlmfc\include") + ('ucrt', 'shared', 'um', 'winrt', 'cppwinrt' | ForEach-Object { "$sdkRoot\Include\$sdkVer\$_" })) -join ';'
    $env:LIB = "$($vcDir.FullName)\lib\x64;$($vcDir.FullName)\atlmfc\lib\x64;$sdkRoot\Lib\$sdkVer\ucrt\x64;$sdkRoot\Lib\$sdkVer\um\x64"
}

Push-Location $repoRoot
try {
    $env:CARGO_BUILD_JOBS = "$Jobs"
    switch ($Mode) {
        'test' {
            cargo test -j $Jobs -p argus-background -p argus-view-logic
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
        'check' {
            node scripts/i18n.mjs
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            cargo fetch
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            node scripts/feature-sharing.mjs
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            cargo test -j $Jobs -p argus-background -p argus-view-logic
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
        'dev' {
            cargo build -j $Jobs -p argus --bin argus
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
        'quick' {
            $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER = 'link.exe'
            cargo build --locked --profile quick --config 'profile.quick.debug=false' --config 'profile.quick.strip=true' --config 'profile.quick.package.windows.opt-level=2' -j $Jobs -p argus-service --bins
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            cargo build --locked --profile quick --config 'profile.quick.debug=false' --config 'profile.quick.strip=true' --config 'profile.quick.package.windows.opt-level=2' -j $Jobs -p argus --bin argus
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
        'release' {
            node scripts/build.mjs
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
    }
}
finally {
    Pop-Location
}
