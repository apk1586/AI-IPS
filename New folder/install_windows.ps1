$ErrorActionPreference = "Stop"

if (-not [Environment]::Is64BitOperatingSystem) {
    throw "AI-IPS endpoint bundle requires 64-bit Windows."
}

$pythonLauncher = Get-Command py.exe -ErrorAction SilentlyContinue
if ($null -eq $pythonLauncher) {
    throw "Install 64-bit Python 3.12 and its py.exe launcher, then retry."
}

$pythonArchitecture = & $pythonLauncher.Source -3.12 -c "import struct,sys; print(str(sys.version_info.major)+'.'+str(sys.version_info.minor)+':'+str(struct.calcsize('P')*8))"
if ($LASTEXITCODE -ne 0 -or $pythonArchitecture -ne "3.12:64") {
    throw "The py.exe launcher must provide 64-bit Python 3.12."
}

$venvPath = Join-Path $PSScriptRoot ".venv"
$venvPython = Join-Path $venvPath "Scripts\python.exe"
if (-not (Test-Path $venvPython)) {
    & $pythonLauncher.Source -3.12 -m venv $venvPath
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to create the AI-IPS virtual environment."
    }
}

$venvArchitecture = & $venvPython -c "import struct,sys; print(str(sys.version_info.major)+'.'+str(sys.version_info.minor)+':'+str(struct.calcsize('P')*8))"
if ($LASTEXITCODE -ne 0 -or $venvArchitecture -ne "3.12:64") {
    throw "The existing .venv is not 64-bit Python 3.12."
}

& $venvPython -m pip install --disable-pip-version-check -r (
    Join-Path $PSScriptRoot "requirements-monitoring.txt"
)
if ($LASTEXITCODE -ne 0) {
    throw "Failed to install the AI-IPS monitoring dependency."
}

$npcapService = Get-Service -Name "npcap" -ErrorAction SilentlyContinue
if ($null -eq $npcapService) {
    Write-Warning "Npcap was not detected. Offline PCAP replay works, but live capture requires Npcap."
}

Write-Host "AI-IPS rules-only endpoint dependencies installed."
Write-Host "For live capture, run the launcher from an elevated terminal."
