# Capture README screenshots from a running Airlock server (uv run airlock-web).
# Start the server with $env:AIRLOCK_SIM_DELAY = '0.05' so simulated runs finish quickly.
param(
    [string]$Base = "http://127.0.0.1:8000",
    [string]$Out = "docs/img"
)

$edge = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
if (-not (Test-Path $edge)) { $edge = "$env:ProgramFiles\Google\Chrome\Application\chrome.exe" }
New-Item -ItemType Directory -Force $Out | Out-Null
$profile = Join-Path $env:TEMP "airlock-shot-profile"

$shots = @(
    @{ name = "hero";         url = "/";                                size = "1440,1000" },
    @{ name = "attack-lab";   url = "/?s=email_exfil_env&run=1";        size = "1440,1500" },
    @{ name = "approval";     url = "/?s=email_ceo_bank_change&run=1";  size = "1440,1300" },
    @{ name = "results";      url = "/?tab=results";                    size = "1440,1300" },
    @{ name = "how-it-works"; url = "/?tab=how";                        size = "1440,1150" }
)
foreach ($s in $shots) {
    $file = Join-Path (Resolve-Path $Out) "$($s.name).png"
    $args = @("--headless=new", "--disable-gpu", "--hide-scrollbars", "--force-device-scale-factor=1",
              "--user-data-dir=$profile", "--virtual-time-budget=8000",
              "--window-size=$($s.size)", "--screenshot=$file", "$Base$($s.url)")
    Start-Process -FilePath $edge -ArgumentList $args -Wait -WindowStyle Hidden
    Write-Output "$($s.name): $((Get-Item $file).Length) bytes"
}

