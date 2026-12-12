# Install TRICS build/runtime dependencies on Windows.
# Rust + the MSVC linker are required to build from source. Docker and Git are
# optional (Lens and hooks respectively). Nothing is installed twice.
[CmdletBinding()]
param(
    [switch]$WithDocker,
    [switch]$WithGit,
    [switch]$InstallBuildTools,
    [switch]$DryRun
)
$ErrorActionPreference = "Stop"

function Say([string]$message) { Write-Host $message -ForegroundColor Cyan }
function Have([string]$command) { return $null -ne (Get-Command $command -ErrorAction SilentlyContinue) }
function Run([string]$program, [string[]]$arguments) {
    if ($DryRun) { Write-Host "DRY-RUN: $program $($arguments -join ' ')" -ForegroundColor DarkGray; return }
    & $program @arguments
    if ($LASTEXITCODE -ne 0) { throw "$program exited with $LASTEXITCODE" }
}

function Install-Rust {
    Say "Rust/cargo is missing."
    if (Have winget) {
        Say "Installing rustup with winget..."
        Run winget @("install", "-e", "--id", "Rustlang.Rustup", "--accept-package-agreements", "--accept-source-agreements", "--silent")
    } else {
        Say "winget is unavailable; downloading rustup-init.exe..."
        $target = Join-Path $env:TEMP "rustup-init.exe"
        if (-not $DryRun) {
            Invoke-WebRequest -Uri "https://static.rust-lang.org/rustup/dist/x86_64-pc-windows-msvc/rustup-init.exe" -OutFile $target
        }
        Run $target @("-y", "--profile", "minimal", "--default-toolchain", "stable")
    }
    $cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
    $env:Path = "$cargoBin;$env:Path"
}

function Test-MsvcLinker {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vswhere) {
        $path = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
        if ($LASTEXITCODE -eq 0 -and $path) { return $true }
    }
    return $false
}

function Install-BuildTools {
    if (-not (Have winget)) {
        Write-Warning "Install Visual Studio Build Tools with the Desktop development with C++ workload: https://visualstudio.microsoft.com/visual-cpp-build-tools/"
        return
    }
    Say "Installing Visual Studio 2022 Build Tools with the C++ workload (large download)..."
    Run winget @(
        "install", "-e", "--id", "Microsoft.VisualStudio.2022.BuildTools",
        "--accept-package-agreements", "--accept-source-agreements",
        "--override", "--wait --quiet --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
    )
}

Say "TRICS Windows dependency check"
if (-not (Have cargo)) { Install-Rust } else { $rustVersion = (cargo --version 2>&1); Say "Rust: $rustVersion" }
if (-not (Test-MsvcLinker)) {
    if ($InstallBuildTools) { Install-BuildTools }
    else {
        Write-Warning "The MSVC C++ linker was not detected. Rust builds need Visual Studio Build Tools with the C++ workload."
        Write-Warning "Rerun with -InstallBuildTools or install: https://visualstudio.microsoft.com/visual-cpp-build-tools/"
    }
} else { Say "MSVC C++ linker: detected" }
if ($WithGit -and -not (Have git)) {
    if (Have winget) { Run winget @("install", "-e", "--id", "Git.Git", "--accept-package-agreements", "--accept-source-agreements", "--silent") }
    else { Write-Warning "Install Git: https://git-scm.com/download/win" }
}
if ($WithDocker -and -not (Have docker)) {
    if (Have winget) {
        Say "Installing Docker Desktop..."
        Run winget @("install", "-e", "--id", "Docker.DockerDesktop", "--accept-package-agreements", "--accept-source-agreements", "--silent")
        Write-Host "Start Docker Desktop once after installation."
    } else { Write-Warning "Install Docker Desktop: https://docs.docker.com/desktop/install/windows-install/" }
}
$cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
if ($env:Path -notlike "*$cargoBin*") { Write-Host "Add $cargoBin to PATH for new terminals if cargo is still not found." }
Say "Dependency check complete. Reopen the terminal if PATH changed."
