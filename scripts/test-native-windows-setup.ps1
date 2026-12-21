Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'native Windows Setup integration test requires an elevated runner'
}

$agentRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$env:CGO_ENABLED = '0'
$env:NO_PROXY = '127.0.0.1,localhost'
$env:no_proxy = $env:NO_PROXY
$payloadPath = Join-Path $agentRoot 'cmd\printerms-agent-setup\payload\printerms-agent.exe'
$agentResourcePath = Join-Path $agentRoot 'cmd\printerms-agent\resource_windows_amd64.syso'
$setupResourcePath = Join-Path $agentRoot 'cmd\printerms-agent-setup\resource_windows_amd64.syso'
$trayPayloadPath = Join-Path $agentRoot 'cmd\printerms-agent-setup\payload\printerms-agent-tray.exe'
$trayResourcePath = Join-Path $agentRoot 'cmd\printerms-agent-tray\resource_windows_amd64.syso'
$setupPath = Join-Path $env:RUNNER_TEMP 'PrinterMS-Agent-Setup-CI.exe'
$programFilesRoot = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
$programDataRoot = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
$installDir = Join-Path $programFilesRoot 'PrinterMS\Agent'
$dataDir = Join-Path $programDataRoot 'PrinterMS\Agent'
$installerRoot = Join-Path $programDataRoot 'PrinterMS\Installer'
$quarantineRoot = Join-Path $installerRoot 'Quarantine'
$maintenancePath = Join-Path $installerRoot 'Maintenance\PrinterMS-Agent-Maintenance.exe'
$legacyMaintenanceDir = Join-Path $installerRoot 'Uninstall'
$trayDir = Join-Path $programFilesRoot 'PrinterMS\Tray'
$trayPath = Join-Path $trayDir 'printerms-agent-tray.exe'
$statusDir = Join-Path $programDataRoot 'PrinterMS\AgentStatus'
$statusFile = Join-Path $statusDir 'status.json'
$runKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
$trayRunValue = 'PrinterMS Agent Tray'
$invitationPath = Join-Path $env:RUNNER_TEMP 'printerms-native-setup-invitation.json'
$createdMarker = Join-Path $env:RUNNER_TEMP 'printerms-native-authorization-created'
$heartbeatMarker = Join-Path $env:RUNNER_TEMP 'printerms-native-heartbeat'
$revokeMarker = Join-Path $env:RUNNER_TEMP 'printerms-native-revoked'
$portMarker = Join-Path $env:RUNNER_TEMP "printerms-native-api-port-$PID"
$temporaryPortMarker = "$portMarker.tmp"
$setupErrorPath = Join-Path $env:RUNNER_TEMP 'printerms-native-setup-error.txt'
$setupVersionOutputPath = Join-Path $env:RUNNER_TEMP 'printerms-native-setup-version.txt'
$setupVersionErrorPath = Join-Path $env:RUNNER_TEMP 'printerms-native-setup-version-error.txt'
$updatePrivateKeyPath = Join-Path $env:RUNNER_TEMP 'printerms-native-setup-update-private.pem'
$updatePublicKeyPath = Join-Path $env:RUNNER_TEMP 'printerms-native-setup-update-public.pem'
$updateSecondPrivateKeyPath = Join-Path $env:RUNNER_TEMP 'printerms-native-setup-update-private-b.pem'
$updateSecondPublicKeyPath = Join-Path $env:RUNNER_TEMP 'printerms-native-setup-update-public-b.pem'
$updateTrustRootPath = Join-Path $env:RUNNER_TEMP 'printerms-native-setup-update-root.txt'
$serverURL = $null
$serviceNames = @('printerms-agent', 'printerms-agent-decommission-helper', 'printerms-agent-update-helper')
$server = $null

function New-Capability([string] $prefix, [byte] $value) {
  $bytes = [byte[]]::new(32)
  for ($index = 0; $index -lt $bytes.Length; $index++) {
    $bytes[$index] = $value
  }
  $encoded = [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
  return $prefix + $encoded
}

function Read-DeviceTokenFile([string] $path) {
  # The device token file holds the plaintext token or, from a later agent release, the machine-scope
  # DPAPI form 'dpapi:v1:<base64>'. Identities are compared by the plaintext token in both cases.
  $content = [IO.File]::ReadAllText($path).Trim()
  if (-not $content.StartsWith('dpapi:v1:', [StringComparison]::Ordinal)) {
    return $content
  }
  Add-Type -AssemblyName System.Security
  $plain = [Security.Cryptography.ProtectedData]::Unprotect(
    [Convert]::FromBase64String($content.Substring('dpapi:v1:'.Length)), $null,
    [Security.Cryptography.DataProtectionScope]::LocalMachine)
  return [Text.Encoding]::UTF8.GetString($plain).Trim()
}

function Invoke-Checked([scriptblock] $command, [string] $description) {
  & $command
  if ($LASTEXITCODE -ne 0) {
    throw "$description failed with exit $LASTEXITCODE"
  }
}

function Assert-AdministratorOnlyPath([string] $path) {
  $acl = Get-Acl -LiteralPath $path
  if (-not $acl.AreAccessRulesProtected) {
    throw "protected path still inherits access rules: $path"
  }
  $ownerSid = ([Security.Principal.NTAccount]$acl.Owner).Translate(
    [Security.Principal.SecurityIdentifier]
  ).Value
  if ($ownerSid -ne 'S-1-5-32-544') {
    throw "protected path owner is not BUILTIN\Administrators: $path ($ownerSid)"
  }

  $expectedSids = @('S-1-5-18', 'S-1-5-32-544')
  $foundSids = @{}
  $rules = @($acl.GetAccessRules(
    $true,
    $true,
    [Security.Principal.SecurityIdentifier]
  ))
  foreach ($rule in $rules) {
    $sid = $rule.IdentityReference.Value
    if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or
        $expectedSids -notcontains $sid -or
        (($rule.FileSystemRights -band [Security.AccessControl.FileSystemRights]::FullControl) -ne
          [Security.AccessControl.FileSystemRights]::FullControl)) {
      throw "protected path has an unexpected access rule: $path ($rule)"
    }
    $foundSids[$sid] = $true
  }
  foreach ($sid in $expectedSids) {
    if (-not $foundSids.ContainsKey($sid)) {
      throw "protected path is missing full control for $sid`: $path"
    }
  }
}

function Remove-TestInstallation {
  foreach ($serviceName in $serviceNames) {
    Stop-Service $serviceName -Force -ErrorAction SilentlyContinue
  }
  foreach ($serviceName in $serviceNames) {
    & sc.exe delete $serviceName 2>$null | Out-Null
  }
  for ($attempt = 0; $attempt -lt 60; $attempt++) {
    $remaining = @($serviceNames | Where-Object { Get-Service $_ -ErrorAction SilentlyContinue })
    if ($remaining.Count -eq 0) { break }
    Start-Sleep -Milliseconds 250
  }
  foreach ($serviceName in $serviceNames) {
    if (Get-Service $serviceName -ErrorAction SilentlyContinue) {
      throw "test cleanup could not delete service $serviceName"
    }
  }
  Remove-Item -LiteralPath $installDir -Recurse -Force -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath (Join-Path $programFilesRoot 'PrinterMS') -Recurse -Force -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath (Join-Path $programDataRoot 'PrinterMS') -Recurse -Force -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PrinterMS Agent' -Recurse -Force -ErrorAction SilentlyContinue
  Remove-ItemProperty -LiteralPath $runKey -Name $trayRunValue -Force -ErrorAction SilentlyContinue
  $global:LASTEXITCODE = 0
}

$installTicket = New-Capability 'dca_install_' 41
$oldToken = New-Capability 'dca_live_' 42
$newToken = New-Capability 'dca_live_' 43

try {
  Remove-TestInstallation
  Remove-Item -LiteralPath $payloadPath,$trayPayloadPath,$trayResourcePath,$agentResourcePath,$setupResourcePath,$setupPath,$invitationPath,$createdMarker,$heartbeatMarker,$revokeMarker,$portMarker,$temporaryPortMarker,$setupErrorPath,$setupVersionOutputPath,$setupVersionErrorPath,$updatePrivateKeyPath,$updatePublicKeyPath,$updateSecondPrivateKeyPath,$updateSecondPublicKeyPath,$updateTrustRootPath -Force -ErrorAction SilentlyContinue

  $server = Start-Job -ArgumentList $portMarker,$installTicket,$newToken,$createdMarker,$heartbeatMarker,$revokeMarker -ScriptBlock {
    param($listenPortPath, $expectedTicket, $approvedToken, $createdPath, $heartbeatPath, $revokePath)
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    function New-DynamicLoopbackListener {
      for ($attempt = 0; $attempt -lt 20; $attempt++) {
        $reservation = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        try {
          $reservation.Start()
          $candidatePort = ([Net.IPEndPoint]$reservation.LocalEndpoint).Port
        } finally {
          $reservation.Stop()
        }

        $candidate = [Net.HttpListener]::new()
        $candidate.Prefixes.Add("http://127.0.0.1:$candidatePort/")
        try {
          $candidate.Start()
          return [PSCustomObject]@{ Listener = $candidate; Port = $candidatePort }
        } catch {
          $candidate.Close()
          if ($attempt -eq 19) { throw }
        }
      }
      throw 'could not allocate a dynamic loopback HTTP port'
    }

    $binding = New-DynamicLoopbackListener
    $listener = $binding.Listener
    $listenPort = [int]$binding.Port
    $temporaryListenPortPath = "$listenPortPath.tmp"
    [IO.File]::WriteAllText($temporaryListenPortPath, $listenPort.ToString([Globalization.CultureInfo]::InvariantCulture))
    [IO.File]::Move($temporaryListenPortPath, $listenPortPath)
    $telemetryAttempts = 0
    try {
      while ($true) {
        $context = $listener.GetContext()
        $requestPath = $context.Request.Url.AbsolutePath
        $requestRoute = ''
        if ([string]::IsNullOrEmpty($context.Request.Url.Query)) {
          $requestRoute = "$($context.Request.HttpMethod) $requestPath"
        }
        $statusCode = 404
        $json = '{"error":"unexpected test route"}'
        $body = ''
        if ($context.Request.HasEntityBody) {
          $reader = [IO.StreamReader]::new($context.Request.InputStream, $context.Request.ContentEncoding)
          try { $body = $reader.ReadToEnd() } finally { $reader.Dispose() }
        }
        if ($requestRoute -ceq 'POST /api/v1/dca/device-authorizations') {
          $statusCode = 200
          $request = $body | ConvertFrom-Json
          # A publicly downloaded Setup never sends an invitation ticket. StrictMode
          # forbids reading an absent property, so test for its presence instead.
          $ticketProperty = $request.PSObject.Properties['install_ticket']
          if ($null -ne $ticketProperty -and -not [string]::IsNullOrEmpty([string]$ticketProperty.Value)) {
            $statusCode = 403
            $json = '{"error":"public activation must not send an installation ticket"}'
          } else {
            [IO.File]::WriteAllText($createdPath, 'created')
            $json = [ordered]@{
              device_code = [string]$request.device_code
              user_code = [string]$request.user_code
              expires_at = [DateTime]::UtcNow.AddMinutes(5).ToString('o')
              interval_seconds = 1
            } | ConvertTo-Json -Compress
          }
        } elseif ($requestRoute -ceq 'POST /api/v1/dca/device-authorizations/token') {
          $statusCode = 200
          $json = [ordered]@{
            status = 'approved'
            agent_id = 'ci-native-agent'
            token = $approvedToken
            token_prefix = 'dca_live_ci'
            organization_name = 'CI Kft'
            network_name = 'CI halozat'
            node_name = 'CI gep'
          } | ConvertTo-Json -Compress
        } elseif ($requestRoute -ceq 'POST /api/v1/dca/telemetry') {
          if ($context.Request.Headers['Authorization'] -ne "Bearer $approvedToken") {
            $statusCode = 401
            $json = '{"error":"unexpected device token"}'
          } else {
            $telemetryAttempts++
            if ($telemetryAttempts -eq 1) {
              # A single proxy reset/503 during service start must not make an
              # otherwise healthy installation roll back. The agent has a
              # bounded startup-only retry window inside Setup's health gate.
              $statusCode = 503
              $json = '{"error":"transient startup outage"}'
            } else {
              $statusCode = 200
              [IO.File]::WriteAllText($heartbeatPath, $body)
              $json = '{"role":"standby"}'
            }
          }
        } elseif ($requestRoute -ceq 'POST /api/v1/dca/revoke') {
          if ($context.Request.Headers['Authorization'] -ne "Bearer $approvedToken") {
            $statusCode = 401
            $json = '{"error":"unexpected revoke token"}'
          } else {
            [IO.File]::WriteAllText($revokePath, 'revoked')
            $statusCode = 204
            $json = ''
          }
        }
        $bytes = [Text.Encoding]::UTF8.GetBytes($json)
        $context.Response.StatusCode = $statusCode
        if ($bytes.Length -gt 0) {
          $context.Response.ContentType = 'application/json'
          $context.Response.ContentLength64 = $bytes.Length
          $context.Response.OutputStream.Write($bytes, 0, $bytes.Length)
        } else {
          $context.Response.ContentLength64 = 0
        }
        $context.Response.Close()
      }
    } finally {
      $listener.Stop()
    }
  }

  for ($attempt = 0; $attempt -lt 50 -and -not (Test-Path -LiteralPath $portMarker); $attempt++) {
    if ($server.State -eq 'Failed' -or $server.State -eq 'Stopped') { break }
    Start-Sleep -Milliseconds 200
  }
  if (-not (Test-Path -LiteralPath $portMarker)) {
    Receive-Job $server -ErrorAction SilentlyContinue | Write-Host
    throw 'native Setup integration API did not bind a dynamic loopback port'
  }
  $port = 0
  $portText = (Get-Content -LiteralPath $portMarker -Raw).Trim()
  if (-not [int]::TryParse($portText, [ref]$port) -or $port -lt 1 -or $port -gt 65535) {
    throw "native Setup integration API returned an invalid loopback port: $portText"
  }
  $serverURL = "http://127.0.0.1:$port"

  $unexpectedRouteStatus = 0
  try {
    Invoke-WebRequest -UseBasicParsing -Uri "$serverURL/unexpected-route" | Out-Null
  } catch {
    if ($null -ne $_.Exception.Response) {
      $unexpectedRouteStatus = [int] $_.Exception.Response.StatusCode
    }
  }
  if ($unexpectedRouteStatus -ne 404) {
    throw "native Setup integration API did not fail closed for an unknown route (status $unexpectedRouteStatus)"
  }

  New-Item -ItemType Directory -Path (Split-Path $payloadPath) -Force | Out-Null
  Push-Location $agentRoot
  try {
    Invoke-Checked { openssl genpkey -algorithm ED25519 -out $updatePrivateKeyPath } 'generate Setup CI update key'
    Invoke-Checked { openssl pkey -in $updatePrivateKeyPath -pubout -out $updatePublicKeyPath } 'export Setup CI update key'
    Invoke-Checked { openssl genpkey -algorithm ED25519 -out $updateSecondPrivateKeyPath } 'generate second Setup CI update key'
    Invoke-Checked { openssl pkey -in $updateSecondPrivateKeyPath -pubout -out $updateSecondPublicKeyPath } 'export second Setup CI update key'
    Invoke-Checked {
      go run ./cmd/printerms-update-root -threshold 2 `
        -key "ci-native-setup=$updatePublicKeyPath" `
        -key "ci-native-setup-b=$updateSecondPublicKeyPath" `
        -origin 'https://github.com' -out $updateTrustRootPath
    } 'build Setup CI update trust root'
    $updateTrustRoot = (Get-Content -LiteralPath $updateTrustRootPath -Raw).Trim()
    Invoke-Checked {
      & go run github.com/josephspurrier/goversioninfo/cmd/goversioninfo@v1.4.1 `
        -64 `
        -o $agentResourcePath `
        -ver-major 0 -ver-minor 0 -ver-patch 0 `
        -product-ver-major 0 -product-ver-minor 0 -product-ver-patch 0 `
        -file-version 0.0.0-ci -product-version 0.0.0-ci `
        (Join-Path $agentRoot 'versioninfo.json')
    } 'generate embedded agent VERSIONINFO resource'
    $agentLinkerFlags = "-X main.version=0.0.0-ci -X main.agentUpdateTrustRoot=$updateTrustRoot -X main.windowsArtifactTrustMode=sha256"
    Invoke-Checked { go build -trimpath -ldflags $agentLinkerFlags -o $payloadPath ./cmd/printerms-agent } 'build embedded agent payload'
    $agentSHA256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $payloadPath).Hash.ToLowerInvariant()
    Invoke-Checked { & bash ./scripts/generate-windows-tray-resources.sh 0.0.0-ci } 'generate tray resources'
    Invoke-Checked { go build -trimpath -ldflags '-s -w -H=windowsgui' -o $trayPayloadPath ./cmd/printerms-agent-tray } 'build embedded tray payload'
    Remove-Item -LiteralPath $trayResourcePath -Force -ErrorAction SilentlyContinue
    Invoke-Checked { & bash ./scripts/generate-windows-setup-resources.sh 0.0.0-ci production } 'generate native Setup resources'
    $linkerFlags = @(
      '-s', '-w', '-H=windowsgui',
      '-X', 'main.version=0.0.0-ci',
      '-X', 'main.releaseChannel=development',
      '-X', "main.agentSHA256=$agentSHA256",
      '-X', "main.serverURL=$serverURL",
      '-X', 'main.windowsSignerIdentityEKU=1.3.6.1.4.1.311.97.1.2.3',
      '-X', 'main.developmentBuild=true'
    ) -join ' '
    Invoke-Checked { go build -trimpath -tags 'production,desktop,embeddedpayload,native_webview2loader' -ldflags $linkerFlags -o $setupPath ./cmd/printerms-agent-setup } 'build native Setup integration fixture'
  } finally {
    Pop-Location
  }

  $wailsMissingBuildTagsMessage = 'Wails applications will not build without the correct build tags.'
  $setupBinaryText = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($setupPath))
  if ($setupBinaryText.Contains($wailsMissingBuildTagsMessage)) {
    throw 'native Setup contains the Wails missing-build-tags fallback'
  }

  $versionProcess = Start-Process -FilePath $setupPath -ArgumentList '--version' -PassThru -Wait -WindowStyle Hidden `
    -RedirectStandardOutput $setupVersionOutputPath -RedirectStandardError $setupVersionErrorPath
  $versionError = [IO.File]::ReadAllText($setupVersionErrorPath).Trim()
  if ($versionProcess.ExitCode -ne 0) {
    throw "native Setup --version failed with exit $($versionProcess.ExitCode): $versionError"
  }
  if ($versionError -ne '') {
    throw "native Setup --version unexpectedly wrote stderr: $versionError"
  }
  $actualSetupVersion = [IO.File]::ReadAllText($setupVersionOutputPath).Trim()
  if ($actualSetupVersion -ne '0.0.0-ci') {
    throw "native Setup --version returned '$actualSetupVersion', expected '0.0.0-ci'"
  }

  # Reproduce the v1.3.1 failure exactly: a valid old device token remains in
  # ProgramData, while its install directory/configuration is gone.
  New-Item -ItemType Directory -Path $dataDir -Force | Out-Null
  [IO.File]::WriteAllText((Join-Path $dataDir 'device_token'), $oldToken)
  if (Test-Path -LiteralPath (Join-Path $installDir 'agent.json')) {
    throw 'orphan-state fixture unexpectedly has an agent configuration'
  }

  # Public download: no invitation. Setup requests an activation code and waits until the fake API
  # approves it, exactly as a PrinterMS user entering the code would.
  $installProcess = Start-Process -FilePath $setupPath -ArgumentList @('--quiet') -RedirectStandardError $setupErrorPath -PassThru
  # Without -Wait, .NET reports a null ExitCode unless the handle is opened
  # before the process exits, so cache it now.
  $null = $installProcess.Handle
  # Public activation waits (and renews its code) until approval, so a broken
  # fake API would otherwise hang the job. Fail fast with the evidence instead.
  if (-not $installProcess.WaitForExit(600000)) {
    Stop-Process -Id $installProcess.Id -Force -ErrorAction SilentlyContinue
    Write-Host "--- integration API job: $($server.State) ---"
    Receive-Job $server -ErrorAction SilentlyContinue | Write-Host
    Get-ChildItem (Join-Path $programDataRoot 'PrinterMS') -Filter '*.log' -File -Recurse -ErrorAction SilentlyContinue |
      Sort-Object LastWriteTimeUtc | ForEach-Object {
        Write-Host "--- $($_.FullName) ---"
        Get-Content -LiteralPath $_.FullName -ErrorAction SilentlyContinue
      }
    throw 'native Setup did not finish public activation within 10 minutes'
  }
  if ($installProcess.ExitCode -ne 0) {
    Get-Content -LiteralPath $setupErrorPath -ErrorAction SilentlyContinue
    Write-Host '--- native Setup diagnostic logs ---'
    Get-ChildItem (Join-Path $programDataRoot 'PrinterMS') -Filter '*.log' -File -Recurse -ErrorAction SilentlyContinue |
      Sort-Object LastWriteTimeUtc | ForEach-Object {
        Write-Host "--- $($_.FullName) ---"
        Get-Content -LiteralPath $_.FullName -ErrorAction SilentlyContinue
      }
    Write-Host "--- integration API job: $($server.State) ---"
    throw "native Setup failed with exit $($installProcess.ExitCode)"
  }

  if (-not (Test-Path $createdMarker)) { throw 'native Setup did not create a fresh device authorization' }
  if (-not (Test-Path $heartbeatMarker)) { throw 'native Setup did not observe an authenticated agent heartbeat' }
  $heartbeat = Get-Content -LiteralPath $heartbeatMarker -Raw | ConvertFrom-Json
  if ($heartbeat.health.self_update_supported -ne $true) {
    throw 'native Setup agent did not advertise Windows self-update support from the installed service context'
  }
  $collector = Get-CimInstance Win32_Service -Filter "Name='printerms-agent'"
  if (-not $collector -or $collector.State -ne 'Running' -or $collector.StartName -ne 'NT SERVICE\printerms-agent') {
    throw 'native Setup did not leave the least-privileged collector running'
  }
  if ((Read-DeviceTokenFile (Join-Path $dataDir 'device_token')) -ne $newToken) {
    throw 'native Setup did not activate the newly approved device identity'
  }
  $configuration = Get-Content (Join-Path $installDir 'agent.json') -Raw | ConvertFrom-Json
  if ($configuration.server_url -ne $serverURL -or $configuration.release_channel -ne 'development') {
    throw 'native Setup did not persist exact release provenance'
  }
  if ($configuration.updates.mode -ne 'automatic') {
    throw "native Setup without --update-mode wrote update mode '$($configuration.updates.mode)', expected automatic (follow PrinterMS)"
  }
  if (-not (Test-Path (Join-Path $dataDir 'last_authenticated_heartbeat'))) {
    throw 'native Setup reported success without the authenticated heartbeat proof'
  }

  # Tray icon, public status file and the renamed maintenance copy.
  if (-not (Test-Path -LiteralPath $trayPath -PathType Leaf)) { throw 'native Setup did not install the tray icon' }
  if ((Get-ItemProperty -LiteralPath $runKey -Name $trayRunValue -ErrorAction SilentlyContinue).$trayRunValue -ne "`"$trayPath`"") {
    throw 'native Setup did not register the tray icon to start at sign-in'
  }
  if ($configuration.status_file -ne $statusFile) {
    throw "native Setup wrote status_file '$($configuration.status_file)', expected $statusFile"
  }
  for ($attempt = 0; $attempt -lt 60 -and -not (Test-Path -LiteralPath $statusFile); $attempt++) { Start-Sleep -Milliseconds 500 }
  $publicStatus = Get-Content -LiteralPath $statusFile -Raw | ConvertFrom-Json
  if ($publicStatus.schema_version -lt 1 -or $publicStatus.role -notin @('active', 'standby') -or -not $publicStatus.last_heartbeat_at) {
    throw 'the collector did not publish a valid public status file'
  }
  $statusText = Get-Content -LiteralPath $statusFile -Raw
  if ($statusText.Contains($newToken) -or $statusText.Contains($serverURL)) {
    throw 'the public status file contains the device token or the server address'
  }
  $statusAccess = (Get-Acl -LiteralPath $statusFile).Access | Where-Object { $_.IdentityReference -match 'Users$' }
  if (-not $statusAccess -or ($statusAccess | Where-Object { $_.FileSystemRights.ToString() -match 'Write|Modify|FullControl' })) {
    throw 'the public status file must be readable, not writable, by Users'
  }
  if (-not (Test-Path -LiteralPath $maintenancePath -PathType Leaf)) { throw 'native Setup did not stage the maintenance copy' }
  if (Test-Path -LiteralPath (Join-Path $installDir 'PrinterMS-Agent-Setup.exe')) { throw 'native Setup still copies itself into Program Files' }
  if (Test-Path -LiteralPath $legacyMaintenanceDir) { throw 'native Setup left the earlier Uninstall folder behind' }
  $arp = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PrinterMS Agent'
  if ($arp.UninstallString -notlike "*$maintenancePath*") { throw "Apps & Features runs '$($arp.UninstallString)', not the maintenance copy" }

  # The tray's "Restart service" command.
  $restartProcess = Start-Process -FilePath $maintenancePath -ArgumentList @('--restart-service', '--quiet') -PassThru -Wait
  if ($restartProcess.ExitCode -ne 0) { throw "maintenance --restart-service failed with exit $($restartProcess.ExitCode)" }
  if ((Get-Service 'printerms-agent').Status -ne 'Running') { throw 'the collector is not running after --restart-service' }

  $quarantinedTokens = @(Get-ChildItem -LiteralPath $quarantineRoot -Filter 'device_token' -File -Recurse -ErrorAction SilentlyContinue)
  if ($quarantinedTokens.Count -ne 1) {
    throw "expected one quarantined orphan token, found $($quarantinedTokens.Count)"
  }
  if ((Read-DeviceTokenFile $quarantinedTokens[0].FullName) -ne $oldToken) {
    throw 'native Setup did not preserve the exact orphaned token in quarantine'
  }
  Assert-AdministratorOnlyPath $quarantinedTokens[0].DirectoryName
  Assert-AdministratorOnlyPath $quarantinedTokens[0].FullName

  # Re-run the exact same signed Setup without a ticket. This exercises the
  # version-independent maintenance path: the proven existing identity and
  # state must be retained while the binary transaction and heartbeat gate run
  # again. An explicit --update-mode (IT's local restriction) is the only way an update changes the mode.
  $updateProcess = Start-Process -FilePath $setupPath -ArgumentList @('--quiet', '--update-mode=approval', '--no-tray') -PassThru -Wait
  if ($updateProcess.ExitCode -ne 0) {
    Get-ChildItem (Join-Path $installerRoot 'Logs') -Filter 'install-*.log' -ErrorAction SilentlyContinue |
      Sort-Object LastWriteTimeUtc | Select-Object -Last 1 | Get-Content -ErrorAction SilentlyContinue
    throw "native identity-preserving update failed with exit $($updateProcess.ExitCode)"
  }
  if ((Read-DeviceTokenFile (Join-Path $dataDir 'device_token')) -ne $newToken) {
    throw 'native update replaced the approved device identity'
  }
  if (-not (Test-Path (Join-Path $dataDir 'last_authenticated_heartbeat'))) {
    throw 'native update reported success without a new authenticated heartbeat proof'
  }
  if (-not (Test-Path $quarantinedTokens[0].FullName)) {
    throw 'native update deleted the protected orphan-state quarantine'
  }
  $updatedConfiguration = Get-Content (Join-Path $installDir 'agent.json') -Raw | ConvertFrom-Json
  if ($updatedConfiguration.updates.mode -ne 'approval') {
    throw "native update with --update-mode=approval left update mode '$($updatedConfiguration.updates.mode)'"
  }
  # --no-tray removes the icon installed before and is remembered in agent.json.
  if ($updatedConfiguration.windows_tray -ne 'disabled') {
    throw "native update with --no-tray wrote windows_tray '$($updatedConfiguration.windows_tray)'"
  }
  if (Test-Path -LiteralPath $trayPath) { throw 'native update with --no-tray left the tray icon installed' }
  if ((Get-ItemProperty -LiteralPath $runKey -ErrorAction SilentlyContinue).PSObject.Properties.Name -contains $trayRunValue) {
    throw 'native update with --no-tray left the tray icon starting at sign-in'
  }

  $uninstallProcess = Start-Process -FilePath $setupPath -ArgumentList @('--uninstall', '--quiet') -PassThru -Wait
  if ($uninstallProcess.ExitCode -ne 0) {
    Get-ChildItem (Join-Path $installerRoot 'Logs') -Filter 'uninstall-*.log' -ErrorAction SilentlyContinue |
      Sort-Object LastWriteTimeUtc | Select-Object -Last 1 | Get-Content -ErrorAction SilentlyContinue
    throw "native uninstaller failed with exit $($uninstallProcess.ExitCode)"
  }
  if (-not (Test-Path $revokeMarker)) { throw 'native uninstaller did not receive server revocation confirmation' }
  foreach ($serviceName in $serviceNames) {
    if (Get-Service $serviceName -ErrorAction SilentlyContinue) { throw "service survived native uninstall: $serviceName" }
  }
  if ((Test-Path $installDir) -or (Test-Path $dataDir)) {
    throw 'native uninstaller left active program or state behind'
  }
  if ((Test-Path -LiteralPath $trayPath) -or (Test-Path -LiteralPath $statusDir) -or (Test-Path -LiteralPath $maintenancePath)) {
    throw 'native uninstaller left the tray icon, the status folder or the maintenance copy behind'
  }
  if ((Get-ItemProperty -LiteralPath $runKey -ErrorAction SilentlyContinue).PSObject.Properties.Name -contains $trayRunValue) {
    throw 'native uninstaller left the tray icon starting at sign-in'
  }
  if (-not (Test-Path $quarantinedTokens[0].FullName)) {
    throw 'uninstaller silently deleted an old identity whose API provenance is unknown'
  }
} finally {
  if ($server) {
    Stop-Job $server -ErrorAction SilentlyContinue
    Receive-Job $server -ErrorAction SilentlyContinue | Write-Host
    Remove-Job $server -Force -ErrorAction SilentlyContinue
  }
  Remove-TestInstallation
  Remove-Item -LiteralPath $payloadPath,$trayPayloadPath,$trayResourcePath,$agentResourcePath,$setupResourcePath,$setupPath,$invitationPath,$createdMarker,$heartbeatMarker,$revokeMarker,$portMarker,$temporaryPortMarker,$setupErrorPath,$setupVersionOutputPath,$setupVersionErrorPath,$updatePrivateKeyPath,$updatePublicKeyPath,$updateSecondPrivateKeyPath,$updateSecondPublicKeyPath,$updateTrustRootPath -Force -ErrorAction SilentlyContinue
  $global:LASTEXITCODE = 0
}
