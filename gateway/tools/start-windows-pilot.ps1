# Temporary synthetic health-only pilot. Default is local-only, no tunnel or real key.
# Run in the dedicated gateway checkout. -TunnelPilot requires local operator input.
[CmdletBinding()]
param([switch]$TunnelPilot)
$ErrorActionPreference = 'Stop'
$gateway = Split-Path $PSScriptRoot -Parent
$node = (Get-Command node.exe -ErrorAction Stop).Source
$tunnel = 'C:\Tools\tunnel-client\tunnel-client.exe'
$server = $null
$relay = $null
$token = $null
$runtimeKey = $null
$tunnelId = $null
function New-ChildInfo([string]$exe,[string]$arguments,[bool]$readOutput) {
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $exe
    $info.Arguments = $arguments
    $info.WorkingDirectory = $gateway
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $readOutput
    # No inherited account tokens, tunnel credentials, npm or other runtime environment.
    $info.EnvironmentVariables.Clear()
    foreach ($name in @('SystemRoot','WINDIR','PATH','TEMP','TMP')) {
        $value = [Environment]::GetEnvironmentVariable($name)
        if ($null -ne $value) { $info.EnvironmentVariables[$name] = $value }
    }
    return $info
}
function Stop-OwnedProcess($p) {
    if ($null -ne $p) {
        try { if (-not $p.HasExited) { $p.Kill(); [void]$p.WaitForExit(5000) } } catch {}
        $p.Dispose()
    }
}
try {
    if ($TunnelPilot) {
        if (-not (Test-Path -LiteralPath $tunnel -PathType Leaf)) { throw 'Expected tunnel executable not found.' }
        if (Get-Process -Name tunnel-client -ErrorAction SilentlyContinue) { throw 'Another tunnel client is running; stop it deliberately first.' }
        if (Get-NetTCPConnection -LocalPort 18080 -ErrorAction SilentlyContinue) { throw 'Pilot health port unavailable; no changes made.' }
    }
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes); $token = ([BitConverter]::ToString($bytes)).Replace('-','').ToLowerInvariant() } finally { $rng.Dispose(); [Array]::Clear($bytes,0,$bytes.Length) }
    $info = New-ChildInfo $node '--permission --allow-fs-read=. src/pilot.ts' $true
    $info.EnvironmentVariables['XYLA_PILOT_CREDENTIAL'] = $token
    $server = [System.Diagnostics.Process]::Start($info)
    $info.EnvironmentVariables.Remove('XYLA_PILOT_CREDENTIAL')
    $read = $server.StandardOutput.ReadLineAsync()
    if (-not $read.Wait(10000)) { throw 'Fixture startup timed out.' }
    $line = $read.Result
    if ($line -notmatch '^READY (http://127\.0\.0\.1:[0-9]{1,5}/mcp)$') { throw 'Fixture startup proof missing.' }
    $url = [Uri]$Matches[1]
    if ($url.Port -lt 1 -or $url.Port -gt 65535) { throw 'Invalid fixture port.' }
    $headers = @{ Accept='application/json, text/event-stream' }
    $request = '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
    $denied = $false
    try { $null = Invoke-WebRequest -UseBasicParsing -Uri $url -Method Post -Headers $headers -ContentType 'application/json' -Body $request -TimeoutSec 5 }
    catch { if ($null -ne $_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq 401) { $denied = $true } else { throw 'Unexpected denial test response.' } }
    if (-not $denied) { throw 'Unauthenticated request was not denied.' }
    $headers['Authorization'] = 'Bearer ' + $token
    $reply = Invoke-RestMethod -Uri $url -Method Post -Headers $headers -ContentType 'application/json' -Body $request -TimeoutSec 5
    if (@($reply.result.tools).Count -ne 1 -or $reply.result.tools[0].name -ne 'health') { throw 'Scope validation failed.' }
    $call = '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"health","arguments":{}}}'
    $reply = Invoke-RestMethod -Uri $url -Method Post -Headers $headers -ContentType 'application/json' -Body $call -TimeoutSec 5
    $result = $reply.result.content[0].text | ConvertFrom-Json
    if (-not $result.ok -or $result.data.mode -ne 'synthetic' -or $result.data.status -ne 'available') { throw 'Synthetic health verification failed.' }
    $headers.Remove('Authorization')
    Write-Host 'LOCAL_PILOT_PASS: anonymous denied; health-only authenticated synthetic call verified.'
    if (-not $TunnelPilot) { return }
    Write-Host 'Temporary transport pilot ONLY: no remote-user OAuth, no live data, no paid-service enrollment.'
    # Local interactive input only. Never send the runtime key into chat or a file.
    $secure = Read-Host 'Enter current restricted tunnel runtime API key (masked)' -AsSecureString
    $runtimeKey = [System.Net.NetworkCredential]::new('', $secure).Password
    $secure.Dispose()
    $tunnelId = Read-Host 'Enter existing approved tunnel ID'
    if ([string]::IsNullOrWhiteSpace($runtimeKey) -or $tunnelId -notmatch '^tunnel_[A-Za-z0-9_-]+$') { throw 'Invalid or missing local input.' }
    if ($server.HasExited) { throw 'Synthetic gateway expired or stopped.' }
    # Static header authenticates only the tunnel client to this synthetic gateway.
    # Main-only polling and disabled OAuth discovery match the existing demo scope.
    $args = 'run --mcp.server-url=' + $url.AbsoluteUri + ' --mcp.extra-headers "Authorization: env:XYLA_PILOT_AUTHORIZATION" --mcp.oauth-discovery=disabled --control-plane.poll-channel=main --control-plane.max-inflight=2 --health.listen-addr=127.0.0.1:18080 --admin-ui.enabled=false'
    $relayInfo = New-ChildInfo $tunnel $args $false
    $relayInfo.EnvironmentVariables['CONTROL_PLANE_API_KEY'] = $runtimeKey
    $relayInfo.EnvironmentVariables['CONTROL_PLANE_TUNNEL_ID'] = $tunnelId
    $relayInfo.EnvironmentVariables['XYLA_PILOT_AUTHORIZATION'] = 'Bearer ' + $token
    $relay = [System.Diagnostics.Process]::Start($relayInfo)
    foreach ($name in @('CONTROL_PLANE_API_KEY','CONTROL_PLANE_TUNNEL_ID','XYLA_PILOT_AUTHORIZATION')) { $relayInfo.EnvironmentVariables.Remove($name) }
    $runtimeKey = $null; $tunnelId = $null; $token = $null
    Write-Host 'PILOT_STARTED. Check local readiness at http://127.0.0.1:18080/readyz; refresh plugin discovery. Ctrl+C stops the pilot.'
    # The gateway has a hard fifteen-minute lifetime including verification/input time.
    while (-not $server.HasExited -and -not $relay.HasExited) { Start-Sleep -Milliseconds 500 }
    Write-Host 'Pilot ended; stopping owned processes.'
} finally {
    Stop-OwnedProcess $relay
    Stop-OwnedProcess $server
    $token=$null; $runtimeKey=$null; $tunnelId=$null
}
