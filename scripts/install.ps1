# TRICS installer for Windows.
#
# Default: build this checkout with cargo.
# Release: -FromRelease downloads a prebuilt archive from GitHub Releases.
# Dependencies: -InstallDependencies bootstraps Rust/MSVC guidance, Git/Docker opt-in.
[CmdletBinding()]
param(
    [string]$InstallDir = "$env:LOCALAPPDATA\TRICS\bin",
    [switch]$AddToPath,
    [switch]$SkipBuild,
    [switch]$FromRelease,
    [string]$Version = "",
    [switch]$InstallDependencies,
    [switch]$WithDocker,
    [switch]$InstallBuildTools,
    [switch]$DryRun
)
$ErrorActionPreference = "Stop"
$RepoSlug = if ($env:TRICS_REPO) { $env:TRICS_REPO } else { "ademrejeb/trics" }
$Root = Split-Path -Parent $PSScriptRoot
$Asset = "trics-windows-x64.zip"

function Have([string]$command) { return $null -ne (Get-Command $command -ErrorAction SilentlyContinue) }
function Run([string]$program, [string[]]$arguments) {
    if ($DryRun) { Write-Host "DRY-RUN: $program $($arguments -join ' ')" -ForegroundColor DarkGray; return }
    & $program @arguments
    if ($LASTEXITCODE -ne 0) { throw "$program exited with $LASTEXITCODE" }
}

function Get-LatestVersion {
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$RepoSlug/releases/latest" -Headers @{ "User-Agent" = "trics-installer" }
    if (-not $release.tag_name) { throw "Could not resolve the latest TRICS release for $RepoSlug." }
    return $release.tag_name
}

function Install-FromRelease {
    $tag = if ($Version) { $Version } else { Get-LatestVersion }
    $version = $tag.TrimStart("v")
    $base = if ($env:TRICS_RELEASE_BASE) { $env:TRICS_RELEASE_BASE } else { "https://github.com/$RepoSlug/releases/download/v$version" }
    $tmp = Join-Path $env:TEMP ("trics-install-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    try {
        $archive = Join-Path $tmp $Asset
        Write-Host "Downloading $base/$Asset"
        if (-not $DryRun) {
            Invoke-WebRequest -Uri "$base/$Asset" -OutFile $archive -UseBasicParsing
            $sums = Join-Path $tmp "SHA256SUMS"
            try {
                Invoke-WebRequest -Uri "$base/SHA256SUMS" -OutFile $sums -UseBasicParsing
                $line = Get-Content $sums | Where-Object { $_ -match [regex]::Escape($Asset) } | Select-Object -First 1
                if ($line) {
                    $expected = ($line -split '\s+')[0].ToLower()
                    $actual = (Get-FileHash $archive -Algorithm SHA256).Hash.ToLower()
                    if ($expected -ne $actual) { throw "Checksum mismatch for $Asset" }
                }
            } catch {
                if ($_.Exception.Message -like "Checksum*") { throw }
            }
            Expand-Archive -Path $archive -DestinationPath $tmp -Force
        }
        $binary = Get-ChildItem -Path $tmp -Recurse -Filter trics.exe -File | Select-Object -First 1
        if (-not $binary) { throw "trics.exe was not found in the release archive." }
        # The extraction directory is removed by finally, so stage the binary
        # outside it before returning to the installer.
        $staged = Join-Path $env:TEMP ("trics-release-" + [guid]::NewGuid().ToString("N") + ".exe")
        Copy-Item $binary.FullName $staged -Force
        return $staged
    } finally {
        if (-not $DryRun) { Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue }
    }
}

if ($InstallDependencies) {
    $depArgs = @()
    if ($WithDocker) { $depArgs += "-WithDocker" }
    if ($InstallBuildTools) { $depArgs += "-InstallBuildTools" }
    if ($DryRun) { $depArgs += "-DryRun" }
    & (Join-Path $PSScriptRoot "install-deps.ps1") @depArgs
}
$cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
if (Test-Path $cargoBin) { $env:Path = "$cargoBin;$env:Path" }
$stagedBinary = $null
if ($FromRelease) {
    $binary = Install-FromRelease
    $stagedBinary = $binary
} else {
    if (-not $SkipBuild) {
        if (-not (Have cargo)) {
            throw "cargo is not installed. Rerun with -InstallDependencies, or install Rust from https://rustup.rs"
        }
        Write-Host "Building TRICS (release)..."
        Run cargo @("build", "--release", "--locked", "-p", "trics-cli", "--manifest-path", (Join-Path $Root "Cargo.toml"))
    }
    $binary = Join-Path $Root "target\release\trics.exe"
}
if (-not $DryRun -and -not (Test-Path $binary)) { throw "Binary not found at $binary. Build failed?" }
if ($DryRun) {
    Write-Host "DRY-RUN: install $binary -> $(Join-Path $InstallDir 'trics.exe')"
    return
}
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item $binary (Join-Path $InstallDir "trics.exe") -Force
if ($stagedBinary) { Remove-Item $stagedBinary -Force -ErrorAction SilentlyContinue }
& (Join-Path $InstallDir "trics.exe") --version
Write-Host "Installed: $(Join-Path $InstallDir 'trics.exe')" -ForegroundColor Green
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
$parts = @()
if ($userPath) { $parts = $userPath.Split(';') | Where-Object { $_ } }
if ($parts -notcontains $InstallDir) {
    if ($AddToPath) {
        [Environment]::SetEnvironmentVariable("Path", ((@($parts) + $InstallDir) -join ';'), "User")
        Write-Host "Added $InstallDir to the user PATH. Open a new terminal."
    } else {
        Write-Host "Add this directory to PATH: $InstallDir"
        Write-Host "Or rerun with -AddToPath to update the user PATH."
    }
}
Write-Host ""
Write-Host "Next: cd into a project, then run: trics init"
Write-Host "Shell completions: trics completions powershell | Out-String | Invoke-Expression"
