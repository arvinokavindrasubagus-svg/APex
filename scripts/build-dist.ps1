param(
    [switch]$SkipTests
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    if (-not $SkipTests) {
        & cargo test
        if ($LASTEXITCODE -ne 0) { throw "cargo test failed ($LASTEXITCODE)" }
    }

    & cargo build --release
    if ($LASTEXITCODE -ne 0) { throw "APex release build failed ($LASTEXITCODE)" }
    if (-not (Test-Path 'target\release\APex.exe')) { throw 'target\release\APex.exe was not produced' }

    & cargo build --release --manifest-path installer\Cargo.toml --target-dir target\installer
    if ($LASTEXITCODE -ne 0) { throw "installer build failed ($LASTEXITCODE)" }
    if (-not (Test-Path 'target\installer\release\APexSetup.exe')) { throw 'APexSetup.exe was not produced' }

    New-Item -ItemType Directory -Force -Path dist | Out-Null
    Copy-Item 'target\release\APex.exe' 'dist\APexPortable.exe' -Force
    Copy-Item 'target\installer\release\APexSetup.exe' 'dist\APexSetup.exe' -Force

    Write-Host ''
    Write-Host 'Distribution artifacts:'
    Get-ChildItem dist -File | Sort-Object Name | ForEach-Object {
        $hash = (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower()
        '{0,-18} {1,10} bytes  sha256 {2}' -f $_.Name, $_.Length, $hash
    }
}
finally {
    Pop-Location
}
