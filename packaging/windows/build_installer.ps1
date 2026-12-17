param(
    [string]$Version = "0.5.0",
    [string]$Target = "",
    [switch]$SkipCargoBuild
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Push-Location $RepoRoot

try {
    $Version = $Version.TrimStart('v')
    $archLabel = switch ($Target) {
        "aarch64-pc-windows-msvc" { "arm64" }
        "i686-pc-windows-msvc"    { "x86" }
        default                   { "x64" }
    }

    if ($Target) {
        $binaryPath = Join-Path $RepoRoot "target\$Target\release\shuddhi.exe"
    } else {
        $binaryPath = Join-Path $RepoRoot "target\release\shuddhi.exe"
    }

    if (-not $SkipCargoBuild) {
        $targetArgs = if ($Target) { "--target $Target" } else { "" }
        $vcvars = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
        if (-not $Target -and (Test-Path $vcvars)) {
            cmd /c "call `"$vcvars`" && cargo build --release --locked"
        } elseif ($Target) {
            cargo build --release --locked --target $Target
        } else {
            cargo build --release --locked
        }
        if ($LASTEXITCODE -ne 0) {
            throw "Cargo release build failed with exit code $LASTEXITCODE"
        }
    }

    if (-not (Test-Path $binaryPath)) {
        throw "Expected compiled binary at $binaryPath"
    }

    $distDir = Join-Path $RepoRoot "dist"
    New-Item -ItemType Directory -Force -Path $distDir | Out-Null

    $makensis = Get-Command "makensis.exe" -ErrorAction SilentlyContinue
    if (-not $makensis) {
        $defaultNsis = "C:\Program Files (x86)\NSIS\makensis.exe"
        if (Test-Path $defaultNsis) {
            $makensisPath = $defaultNsis
        } else {
            throw "NSIS makensis.exe not found. Install NSIS 3.x to build the Windows setup executable."
        }
    } else {
        $makensisPath = $makensis.Source
    }

    $setupExe = Join-Path $distDir "Shuddhi-Setup-$Version-windows-$archLabel.exe"
    & $makensisPath /V3 "/DAPP_VERSION=$Version" "/DAPP_ARCH=$archLabel" "/DBINARY_PATH=$binaryPath" "/DOUT_EXE=$setupExe" (Join-Path $PSScriptRoot "shuddhi.nsi")
    if ($LASTEXITCODE -ne 0) {
        throw "NSIS compilation failed with exit code $LASTEXITCODE"
    }

    # Build portable Windows ZIP bundle alongside the Setup executable.
    $portableStage = Join-Path $distDir "stage_windows_portable_$archLabel"
    if (Test-Path $portableStage) { Remove-Item -Recurse -Force $portableStage }
    New-Item -ItemType Directory -Force -Path $portableStage | Out-Null
    Copy-Item $binaryPath (Join-Path $portableStage "shuddhi.exe")
    Copy-Item "LICENSE" (Join-Path $portableStage "LICENSE") -ErrorAction SilentlyContinue

    $zipPath = Join-Path $distDir "shuddhi-$Version-windows-$archLabel-portable.zip"
    if (Test-Path $zipPath) { Remove-Item -Force $zipPath }
    Compress-Archive -Path "$portableStage\*" -DestinationPath $zipPath
    Remove-Item -Recurse -Force $portableStage

    Get-FileHash $setupExe, $zipPath -Algorithm SHA256 | Format-Table -AutoSize
    Write-Output "Built Windows ($archLabel) artifacts in $distDir"
} finally {
    Pop-Location
}
