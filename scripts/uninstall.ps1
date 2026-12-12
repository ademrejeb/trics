# Remove the TRICS binary. Data/config are preserved.
param([string]$InstallDir = "$env:LOCALAPPDATA\TRICS\bin")
$binary = Join-Path $InstallDir "trics.exe"
if (Test-Path $binary) { Remove-Item $binary -Force; Write-Host "Removed $binary" }
else { Write-Host "No binary at $binary" }
Write-Host "Project databases and configuration were left untouched."
Write-Host "To erase personal data, remove the TRICS data/config/cache directories (or TRICS_HOME)."
