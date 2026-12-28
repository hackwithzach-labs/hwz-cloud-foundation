###############################################################################
# start-lab.ps1  -- Project 5: find the security holes in AI written code.
# Windows launcher. Mac and Linux use start-lab.sh.
#
#   .\start-lab.ps1           set up on first run, start all four, prove each answers
#   .\start-lab.ps1 -Status   what is up right now
#   .\start-lab.ps1 -Stop     stop only what this script started
#
# Works from any folder, including a brand new PowerShell window at your home
# folder: it finds its own files from where the script lives.
# If Windows says "running scripts is disabled on this system", start it with
# the policy set for this one run. Nothing on your machine is changed:
#   powershell -ExecutionPolicy RemoteSigned -File .\start-lab.ps1
#
# Everything listens on 127.0.0.1. Nothing is reachable from your network.
# (c) 2026 Vigilantia Technologies INC. TM HackWithZach.
###############################################################################
[CmdletBinding()]
param(
    [switch]$Status,
    [switch]$Stop
)

$ErrorActionPreference = 'Stop'
$Here = $PSScriptRoot
$Run  = Join-Path $Here '.lab-run'
$Venv = Join-Path $Here '.venv'
$Py   = Join-Path $Venv 'Scripts\python.exe'

$Labs = @(
    [pscustomobject]@{ Name = 'weak';     Url = 'http://127.0.0.1:5200/'; Label = 'Vibe-coded store (break it)' }
    [pscustomobject]@{ Name = 'hardened'; Url = 'http://127.0.0.1:5201/'; Label = 'Hardened store' }
    [pscustomobject]@{ Name = 'admin';    Url = 'http://127.0.0.1:5202/'; Label = 'Hardened admin service' }
    [pscustomobject]@{ Name = 'console';  Url = 'http://127.0.0.1:5117/'; Label = 'Lab console' }
)

function Test-Answers([string]$Url) {
    # Follows redirects (the stores send / to their login page) and counts a
    # final 2xx as up. Redirects are followed on purpose: with
    # -MaximumRedirection 0, Windows PowerShell 5.1 raises an error on a 302
    # that carries no response, so a healthy store would read as down.
    try {
        $r = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 3 -ErrorAction Stop
        return ($r.StatusCode -ge 200 -and $r.StatusCode -lt 400)
    } catch {
        $resp = $_.Exception.Response
        if ($null -ne $resp) {
            $code = [int]$resp.StatusCode
            return ($code -ge 200 -and $code -lt 400)
        }
        return $false
    }
}

function Show-Status {
    # Prints the table and returns one value: $true only when every process answers.
    $up = 0
    Write-Host ''
    Write-Host ('  {0,-30} {1,-28} {2}' -f 'PROCESS', 'URL', 'STATE')
    foreach ($lab in $Labs) {
        if (Test-Answers $lab.Url) { $state = 'UP'; $up++ } else { $state = 'down' }
        Write-Host ('  {0,-30} {1,-28} {2}' -f $lab.Label, $lab.Url, $state)
    }
    Write-Host ''
    return ($up -eq $Labs.Count)
}

function Get-LabProcess([string]$Name) {
    # The process this script started under that name, or nothing. Windows hands
    # a process id out again after a restart, so the number alone is not proof:
    # it also has to be this lab's own Python.
    $pidFile = Join-Path $Run ($Name + '.pid')
    if (-not (Test-Path $pidFile)) { return $null }
    $text = "$(Get-Content $pidFile -Raw)".Trim()
    if ($text -notmatch '^\d+$') { return $null }
    $p = Get-Process -Id ([int]$text) -ErrorAction SilentlyContinue
    if ($null -ne $p -and $p.Path -like '*\.venv\Scripts\python*.exe') { return $p }
    return $null
}

function Stop-Lab {
    foreach ($lab in $Labs) {
        $pidFile = Join-Path $Run ($lab.Name + '.pid')
        if (Test-Path $pidFile) {
            $p = Get-LabProcess $lab.Name
            if ($null -ne $p) {
                Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
                Write-Host "  stopped $($lab.Name) (pid $($p.Id))"
            }
            Remove-Item $pidFile -Force -ErrorAction SilentlyContinue
        }
    }
}

if ($Status) { if (Show-Status) { exit 0 } else { exit 1 } }
if ($Stop)   { Stop-Lab; exit 0 }

# Find Python 3. The py launcher first, because on many Windows machines the
# bare word "python" opens the Microsoft Store instead of running anything.
$base = $null
if (Get-Command py -ErrorAction SilentlyContinue) {
    $base = @('py', '-3')
} elseif (Get-Command python -ErrorAction SilentlyContinue) {
    $base = @('python')
}
if ($null -eq $base) {
    Write-Host 'Python 3.9 or newer is required. Install it from python.org, tick "Add python.exe to PATH", then run this again.'
    exit 2
}

New-Item -ItemType Directory -Force -Path $Run | Out-Null

if (-not (Test-Path $Py)) {
    Write-Host 'First run: building the lab''s own Python environment in .venv'
    $exe = $base[0]
    $rest = @()
    if ($base.Count -gt 1) { $rest = $base[1..($base.Count - 1)] }
    & $exe @rest -m venv $Venv
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $Py)) { Write-Host 'Could not build .venv'; exit 2 }
}

& $Py -m pip install -q --disable-pip-version-check -r (Join-Path $Here 'requirements.txt')
if ($LASTEXITCODE -ne 0) { Write-Host 'pip install failed'; exit 2 }

Push-Location $Here
try {
    Write-Host 'Seeding both store databases'
    & $Py seed.py | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Host 'seed.py failed'; exit 2 }
    Write-Host 'Proving the scanner before you trust it'
    $proof = & $Py appscan\appscan.py --selftest
    $proofCode = $LASTEXITCODE
    $proof | Select-Object -Last 1
    if ($proofCode -ne 0) {
        Write-Host 'The scanner failed its own self-test, so its verdicts mean nothing yet. Nothing was started.'
        exit 2
    }
} finally {
    Pop-Location
}

Stop-Lab
$env:WIDGET_LAB_DEV = '1'
$env:WIDGET_LLM_API_KEY = 'sk-demo'
foreach ($lab in $Labs) {
    $log = Join-Path $Run ($lab.Name + '.log')
    $err = Join-Path $Run ($lab.Name + '.err.log')
    $p = Start-Process -FilePath $Py -ArgumentList @('run_local.py', $lab.Name) `
        -WorkingDirectory $Here -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput $log -RedirectStandardError $err
    Set-Content -Path (Join-Path $Run ($lab.Name + '.pid')) -Value $p.Id
}

for ($i = 0; $i -lt 30; $i++) {
    $all = $true
    foreach ($lab in $Labs) { if (-not (Test-Answers $lab.Url)) { $all = $false } }
    if ($all) { break }
    Start-Sleep -Seconds 1
}

# A port can answer because something else owns it. UP counts only when the
# process this run started is the one still alive.
$gone = @($Labs | Where-Object { $null -eq (Get-LabProcess $_.Name) })
$answering = Show-Status
if ($gone.Count -gt 0) {
    foreach ($lab in $gone) {
        Write-Host "  $($lab.Name) stopped by itself. If its row says UP, another program is using that port. Close it and run this again."
        Get-Content (Join-Path $Run ($lab.Name + '.err.log')) -Tail 8 -ErrorAction SilentlyContinue
    }
    Stop-Lab
    exit 1
}
if ($answering) {
    Write-Host '  Open http://127.0.0.1:5117 to read the code and the scan.'
    Write-Host '  Open http://127.0.0.1:5117/attack to break the store.'
    Write-Host '  When you are done: .\start-lab.ps1 -Stop'
    exit 0
}
foreach ($lab in $Labs) {
    if (-not (Test-Answers $lab.Url)) {
        Write-Host "  $($lab.Name) did not answer. Last lines of its log:"
        Get-Content (Join-Path $Run ($lab.Name + '.err.log')) -Tail 8 -ErrorAction SilentlyContinue
    }
}
exit 1
