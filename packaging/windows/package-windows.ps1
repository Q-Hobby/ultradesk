[CmdletBinding()]
param(
    [string]$Target = 'x86_64-pc-windows-msvc',
    [string]$Arch = 'x86_64',
    [string]$Version = 'v1.0.10'
)

$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($Target)) {
    throw 'Parameter -Target cannot be empty.'
}
if ([string]::IsNullOrWhiteSpace($Arch)) {
    throw 'Parameter -Arch cannot be empty.'
}

$CleanVersion = ($Version -replace '^v', '').Replace('/', '-')
if ([string]::IsNullOrWhiteSpace($CleanVersion)) {
    throw "Invalid version string '$Version'."
}

$TargetExe = [IO.Path]::Combine('target', $Target, 'release', 'ultradesk-rust.exe')
$FallbackExe = [IO.Path]::Combine('target', 'release', 'ultradesk-rust.exe')
if (Test-Path -LiteralPath $TargetExe -PathType Leaf) {
    $ExePath = $TargetExe
} elseif (Test-Path -LiteralPath $FallbackExe -PathType Leaf) {
    $ExePath = $FallbackExe
} else {
    throw "Release binary not found at '$TargetExe' or '$FallbackExe'."
}

$RequiredAssets = @(
    'viewer.html',
    '8bit.dat',
    'LICENSE',
    'THIRD_PARTY_NOTICES.md'
)
foreach ($Asset in $RequiredAssets) {
    if (-not (Test-Path -LiteralPath $Asset -PathType Leaf)) {
        throw "Required asset not found: '$Asset'."
    }
}

$ZipName = "ultradesk-rust-v$CleanVersion-$Arch-windows.zip"
$BuildDir = "windows-dist-$Arch"
$StageDir = [IO.Path]::Combine($BuildDir, 'stage')
$TempZipPath = [IO.Path]::Combine($BuildDir, $ZipName)
$ZipPath = [IO.Path]::Combine((Get-Location).Path, $ZipName)

if (Test-Path -LiteralPath $BuildDir) {
    Remove-Item -LiteralPath $BuildDir -Recurse -Force
}
New-Item -ItemType Directory -Path $StageDir -Force | Out-Null

try {
    Copy-Item -LiteralPath $ExePath -Destination ([IO.Path]::Combine($StageDir, 'ultradesk-rust.exe')) -Force
    foreach ($Asset in $RequiredAssets) {
        Copy-Item -LiteralPath $Asset -Destination ([IO.Path]::Combine($StageDir, $Asset)) -Force
    }

    $StagedFiles = @(Get-ChildItem -LiteralPath $StageDir -File | ForEach-Object { $_.FullName })
    Compress-Archive -LiteralPath $StagedFiles -DestinationPath $TempZipPath -CompressionLevel Optimal -Force
    Move-Item -LiteralPath $TempZipPath -Destination $ZipPath -Force
} finally {
    if (Test-Path -LiteralPath $BuildDir) {
        Remove-Item -LiteralPath $BuildDir -Recurse -Force
    }
}

$ArchiveItem = Get-Item -LiteralPath $ZipPath
if (-not $ArchiveItem -or $ArchiveItem.Length -le 0) {
    throw "Created archive is missing or empty: '$ZipPath'."
}

$SizeMB = [Math]::Round($ArchiveItem.Length / 1MB, 2)
Write-Host "Created Windows package: $($ArchiveItem.FullName) ($($ArchiveItem.Length) bytes, $SizeMB MB)"
