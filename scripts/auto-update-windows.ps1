# Hacko auto update for the Windows PC (Node server).
#
# Checks origin main. If there is a new commit it pulls fast
# forward only, restarts the Node server, and checks it answers
# on localhost. If it does not answer it goes back to the
# previous commit and restarts again.
#
# It never touches .env, databases, keys or uploads. Those are
# untracked files. If tracked files have local changes it stops
# and says so instead of overwriting. No admin needed.
#
# Run once:
#   powershell -ExecutionPolicy Bypass -File scripts\auto-update-windows.ps1
# Keep checking every 5 minutes in this window:
#   powershell -ExecutionPolicy Bypass -File scripts\auto-update-windows.ps1 -Watch

param(
    [switch]$Watch,
    [int]$Port = 3000
)

$ErrorActionPreference = "Continue"
$HackoDir = Split-Path -Parent $PSScriptRoot
$HealthUrl = "http://127.0.0.1:$Port/api/health"
$PidFile = Join-Path $HackoDir ".hacko-node.pid"

function Log($msg) { Write-Host "Hacko update: $msg" }

function Git-H {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$GitArgs)
    & git -c "safe.directory=$HackoDir" -C $HackoDir @GitArgs
}

function Test-Health {
    for ($i = 0; $i -lt 15; $i++) {
        try {
            $r = Invoke-WebRequest -Uri $HealthUrl -UseBasicParsing -TimeoutSec 5
            if ($r.StatusCode -eq 200) { return $true }
        } catch { }
        Start-Sleep -Seconds 2
    }
    return $false
}

function Stop-HackoNode {
    # Only stop a Node process that is running this Hacko.
    # First choice: the pid this script saved when it started it.
    if (Test-Path $PidFile) {
        $savedPid = (Get-Content $PidFile -ErrorAction SilentlyContinue | Select-Object -First 1)
        if ($savedPid) {
            $proc = Get-Process -Id $savedPid -ErrorAction SilentlyContinue
            if ($proc -and $proc.ProcessName -eq "node") {
                Log "stopping Hacko Node process $savedPid."
                Stop-Process -Id $savedPid -Force -ErrorAction SilentlyContinue
                Start-Sleep -Seconds 1
                return $true
            }
        }
    }
    # Second choice: whoever listens on the Hacko port, checked
    # to be Node running server.js from this folder.
    try {
        $conn = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction Stop |
            Select-Object -First 1
    } catch { $conn = $null }
    if (-not $conn) { return $true }
    $owner = Get-CimInstance Win32_Process -Filter "ProcessId=$($conn.OwningProcess)" -ErrorAction SilentlyContinue
    if ($owner -and $owner.Name -eq "node.exe" -and $owner.CommandLine -like "*server.js*") {
        Log "stopping Hacko Node process $($conn.OwningProcess) on port $Port."
        Stop-Process -Id $conn.OwningProcess -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 1
        return $true
    }
    Log "something else is using port $Port, not stopping it. Close it yourself, then run this again."
    return $false
}

function Start-HackoNode {
    $node = Get-Command node -ErrorAction SilentlyContinue
    if (-not $node) {
        Log "Node not found on PATH, cannot start Hacko."
        return $false
    }
    $proc = Start-Process -FilePath $node.Source -ArgumentList "server.js" `
        -WorkingDirectory $HackoDir -WindowStyle Hidden -PassThru
    Set-Content -Path $PidFile -Value $proc.Id
    Log "Hacko Node started, process $($proc.Id). Open http://localhost:$Port"
    return $true
}

function Restart-Hacko {
    if (-not (Stop-HackoNode)) { return $false }
    return (Start-HackoNode)
}

function Invoke-Update {
    Set-Location $HackoDir

    $branch = (Git-H rev-parse --abbrev-ref HEAD)
    if ($branch -ne "main") {
        Log "checkout is on branch $branch, not main, stopping."
        return
    }

    $dirty = Git-H status --porcelain --untracked-files=no
    if ($dirty) {
        Log "tracked files have local changes, stopping so nothing is overwritten."
        Log "Check with: git -C `"$HackoDir`" status"
        return
    }

    Git-H fetch --quiet origin main
    if ($LASTEXITCODE -ne 0) {
        Log "could not fetch origin main, will try again next run."
        return
    }

    $local = (Git-H rev-parse HEAD).Trim()
    $remote = (Git-H rev-parse FETCH_HEAD).Trim()

    if ($local -eq $remote) {
        Log "already up to date."
        return
    }

    Git-H merge-base --is-ancestor $local $remote
    if ($LASTEXITCODE -ne 0) {
        Log "this checkout and origin main have split apart, stopping. No force reset, sort it out by hand."
        return
    }

    Log "new version found, updating. .env, database and uploads stay as they are."
    Git-H pull --ff-only --quiet origin main
    if ($LASTEXITCODE -ne 0) {
        Log "pull failed, old version still running, stopping."
        return
    }

    if (-not (Restart-Hacko)) {
        Log "could not restart Hacko, going back to the old version."
        Git-H reset --keep --quiet $local
        Restart-Hacko | Out-Null
        return
    }

    if (Test-Health) {
        Log "updated and answering at http://localhost:$Port. Done."
        return
    }

    Log "new version did not answer, going back to the old version."
    Git-H reset --keep --quiet $local
    if (Restart-Hacko) {
        if (Test-Health) {
            Log "back on the old version and answering."
        } else {
            Log "old version restarted but health check still fails. Check .env and MySQL."
        }
    }
}

if ($Watch) {
    Log "watching for updates every 5 minutes. Close this window to stop."
    while ($true) {
        Invoke-Update
        Start-Sleep -Seconds 300
    }
} else {
    Invoke-Update
}
