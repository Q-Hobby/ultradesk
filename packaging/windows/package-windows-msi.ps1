[CmdletBinding()]
param(
    [string]$Target = 'x86_64-pc-windows-msvc',
    [string]$Arch = 'x86_64',
    [string]$Version = 'v1.2.0'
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

$NumericMatch = [regex]::Match($CleanVersion, '^(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?')
if (-not $NumericMatch.Success) {
    throw "Version '$Version' must start with numeric major.minor.patch for MSI packaging."
}
$MsiVersion = "$($NumericMatch.Groups[1].Value).$($NumericMatch.Groups[2].Value).$($NumericMatch.Groups[3].Value)"
if ($NumericMatch.Groups[4].Success) {
    $MsiVersion = "$MsiVersion.$($NumericMatch.Groups[4].Value)"
} else {
    $MsiVersion = "$MsiVersion.0"
}

$WixArch = switch ($Arch.ToLowerInvariant()) {
    'x86_64' { 'x64' }
    'x64' { 'x64' }
    'amd64' { 'x64' }
    'arm64' { 'arm64' }
    'aarch64' { 'arm64' }
    default { throw "Unsupported Windows MSI architecture '$Arch'. Expected x86_64 or arm64." }
}

$WixCmd = Get-Command wix -ErrorAction SilentlyContinue
if ($WixCmd) {
    $WixPath = $WixCmd.Source
} else {
    $DotnetToolsDir = [IO.Path]::Combine($env:USERPROFILE, '.dotnet', 'tools')
    $WixExeCandidate = [IO.Path]::Combine($DotnetToolsDir, 'wix.exe')
    $ProgramFilesWix = Get-ChildItem -Path 'C:\Program Files\WiX Toolset*' -Filter 'wix.exe' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
    if (Test-Path -LiteralPath $WixExeCandidate -PathType Leaf) {
        $WixPath = $WixExeCandidate
    } elseif ($ProgramFilesWix) {
        $WixPath = $ProgramFilesWix.FullName
    } else {
        throw "WiX CLI ('wix') not found. Install it with: dotnet tool install --global wix --version 5.0.2"
    }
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

$WxsPath = [IO.Path]::Combine('packaging', 'windows', 'ultradesk-rust.wxs')
$IconPath = [IO.Path]::Combine((Get-Location).Path, 'packaging', 'windows', 'ultradesk-rust.ico')
if (-not (Test-Path -LiteralPath $WxsPath -PathType Leaf)) {
    throw "WiX source not found: '$WxsPath'."
}
if (-not (Test-Path -LiteralPath $IconPath -PathType Leaf)) {
    throw "Windows icon not found: '$IconPath'."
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

$MsiName = "ultradesk-rust-v$CleanVersion-$Arch-windows.msi"
$BuildDir = "windows-msi-dist-$Arch"
$StageDir = [IO.Path]::Combine((Get-Location).Path, $BuildDir, 'stage')
$TempMsiPath = [IO.Path]::Combine((Get-Location).Path, $BuildDir, $MsiName)
$MsiPath = [IO.Path]::Combine((Get-Location).Path, $MsiName)

if (Test-Path -LiteralPath $BuildDir) {
    Remove-Item -LiteralPath $BuildDir -Recurse -Force
}
New-Item -ItemType Directory -Path $StageDir -Force | Out-Null

try {
    Copy-Item -LiteralPath $ExePath -Destination ([IO.Path]::Combine($StageDir, 'ultradesk-rust.exe')) -Force
    foreach ($Asset in $RequiredAssets) {
        Copy-Item -LiteralPath $Asset -Destination ([IO.Path]::Combine($StageDir, $Asset)) -Force
    }

    & $WixPath build $WxsPath `
        -arch $WixArch `
        -d "ProductVersion=$MsiVersion" `
        -d "StageDir=$StageDir" `
        -d "IconPath=$IconPath" `
        -o $TempMsiPath

    if ($LASTEXITCODE -ne 0) {
        throw "wix build failed with exit code $LASTEXITCODE."
    }

    Move-Item -LiteralPath $TempMsiPath -Destination $MsiPath -Force
} finally {
    if (Test-Path -LiteralPath $BuildDir) {
        Remove-Item -LiteralPath $BuildDir -Recurse -Force
    }
}

$MsiItem = Get-Item -LiteralPath $MsiPath
if (-not $MsiItem -or $MsiItem.Length -le 0) {
    throw "Created MSI installer is missing or empty: '$MsiPath'."
}

$SizeMB = [Math]::Round($MsiItem.Length / 1MB, 2)
Write-Host "Created Windows MSI installer: $($MsiItem.FullName) ($($MsiItem.Length) bytes, $SizeMB MB)"
