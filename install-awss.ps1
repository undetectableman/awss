# AWSS Windows bootstrap installer
# Installs supported toolchains when missing, then restores locked runtime dependencies.
[CmdletBinding()]
param(
    [switch]$SkipToolInstall,
    [switch]$SkipDependencies
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Web = Join-Path $Root "web"
$PnpmVersion = "12.21.0"

function Write-Step([string]$Message) { Write-Host "`n==> $Message" -ForegroundColor Cyan }
function Refresh-Path {
    $machine = [Environment]::GetEnvironmentVariable("Path", "Machine")
    $user = [Environment]::GetEnvironmentVariable("Path", "User")
    $env:Path = "$machine;$user"
}
function Require-Winget {
    if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
        throw "Windows Package Manager (winget) is required to install missing prerequisites. Install/update 'App Installer' from Microsoft Store, then rerun this script."
    }
}
function Install-WingetPackage([string]$Id) {
    Require-Winget
    Write-Step "Installing $Id"
    & winget install --id $Id --exact --silent --accept-package-agreements --accept-source-agreements
    if ($LASTEXITCODE -ne 0) { throw "winget could not install $Id (exit $LASTEXITCODE)." }
    Refresh-Path
}

Set-Location $Root
Write-Host "AWSS setup - $Root"

$PythonExe = $null
$pythonOk = $false
if (Get-Command py -ErrorAction SilentlyContinue) {
    try {
        & py -3.12 -c "import sys; raise SystemExit(0 if sys.version_info >= (3,12) else 1)" 2>$null
        $pythonOk = ($LASTEXITCODE -eq 0)
        if ($pythonOk) { $PythonExe = (& py -3.12 -c "import sys; print(sys.executable)").Trim() }
    } catch {}
}
if (-not $pythonOk -and (Get-Command python -ErrorAction SilentlyContinue)) {
    try {
        & python -c "import sys; raise SystemExit(0 if sys.version_info >= (3,12) else 1)" 2>$null
        $pythonOk = ($LASTEXITCODE -eq 0)
        if ($pythonOk) { $PythonExe = (& python -c "import sys; print(sys.executable)").Trim() }
    } catch {}
}
if (-not $pythonOk) {
    if ($SkipToolInstall) { throw "Python 3.12+ is required." }
    Install-WingetPackage "Python.Python.3.12"
    if (Get-Command py -ErrorAction SilentlyContinue) {
        & py -3.12 -c "import sys; raise SystemExit(0 if sys.version_info >= (3,12) else 1)" 2>$null
        $pythonOk = ($LASTEXITCODE -eq 0)
        if ($pythonOk) { $PythonExe = (& py -3.12 -c "import sys; print(sys.executable)").Trim() }
    }
}
if (-not $pythonOk -or -not $PythonExe) {
    throw "Python 3.12+ was not found after prerequisite setup."
}

$nodeOk = $false
if (Get-Command node -ErrorAction SilentlyContinue) {
    try {
        $nodeMajor = [int]((& node -p "process.versions.node.split('.')[0]").Trim())
        $nodeOk = ($nodeMajor -ge 26)
    } catch {}
}
if (-not $nodeOk) {
    if ($SkipToolInstall) { throw "Node.js 26+ is required for the dashboard." }
    Install-WingetPackage "OpenJS.NodeJS"
}

if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    if ($SkipToolInstall) { throw "uv is required." }
    Install-WingetPackage "astral-sh.uv"
}

if (-not (Get-Command pnpm.cmd -ErrorAction SilentlyContinue) -or ((& pnpm.cmd --version) -ne $PnpmVersion)) {
    if ($SkipToolInstall) { throw "pnpm $PnpmVersion is required." }
    if (-not (Get-Command npm -ErrorAction SilentlyContinue)) { throw "npm was not found after Node.js installation." }
    Write-Step "Installing pinned pnpm $PnpmVersion"
    & npm.cmd install --global "pnpm@$PnpmVersion"
    if ($LASTEXITCODE -ne 0) { throw "pnpm installation failed (exit $LASTEXITCODE)." }
    Refresh-Path
}

if (-not $SkipDependencies) {
    # Keep an existing developer environment intact when start-awss.bat invokes this installer.
    # A fresh end-user environment still receives runtime dependencies only.
    $DevVenvPython = Join-Path $Root ".venv\Scripts\python.exe"
    $HasDevTools = $false
    if (Test-Path $DevVenvPython) {
        try {
            & $DevVenvPython -c "import importlib.util; raise SystemExit(0 if importlib.util.find_spec('pytest') else 1)" 2>$null
            $HasDevTools = ($LASTEXITCODE -eq 0)
        } catch {}
    }
    # uv otherwise prefers its newest managed Python; keep sync on the interpreter checked above.
    if ($HasDevTools) {
        Write-Step "Updating existing development environment and preserving dev tools"
        & uv sync --locked --extra web --python "$PythonExe"
    } else {
        Write-Step "Installing locked Python runtime dependencies"
        & uv sync --locked --extra web --no-dev --python "$PythonExe"
    }
    if ($LASTEXITCODE -ne 0) { throw "Python dependency installation failed (exit $LASTEXITCODE)." }

    Write-Step "Installing locked dashboard dependencies"
    Push-Location $Web
    try {
        & pnpm.cmd install --frozen-lockfile
        if ($LASTEXITCODE -ne 0) { throw "Dashboard dependency installation failed (exit $LASTEXITCODE)." }
    } finally {
        Pop-Location
    }
}

Write-Step "AWSS prerequisites and dependencies are ready"
$pythonVersion = & $PythonExe --version 2>&1
Write-Host "Python: $pythonVersion"
Write-Host "uv: $(& uv --version)"
Write-Host "Node: $(& node --version)"
Write-Host "pnpm: $(& pnpm.cmd --version)"
