$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$serviceName = 'printerms-agent'
$helperName = 'printerms-agent-update-helper'
$testRoot = Join-Path $env:RUNNER_TEMP 'printerms-native-windows-update'
$installDir = Join-Path $env:ProgramFiles 'PrinterMS Agent Update CI'
$binaryPath = Join-Path $installDir 'printerms-agent.exe'
$configPath = Join-Path $installDir 'agent.json'
$dataDir = Join-Path $env:ProgramData 'PrinterMS Agent Update CI\Data'
$protectedUpdateRoot = Join-Path $env:ProgramData 'PrinterMS\AgentUpdate'
$heartbeatMarker = Join-Path $testRoot 'authenticated-heartbeat'
$serverPort = 18766
$serverURL = "http://127.0.0.1:$serverPort"
$serverJob = $null

function Invoke-Checked([scriptblock]$Command, [string]$Failure) {
  & $Command
  if ($LASTEXITCODE -ne 0) { throw "$Failure (exit $LASTEXITCODE)" }
}

function Set-Owner([string]$Path, [string]$Sid) {
  icacls.exe $Path /setowner "*$Sid" | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "could not assign $Sid as owner of $Path" }
}

function Remove-TestState {
  Stop-Service $serviceName -Force -ErrorAction SilentlyContinue
  Stop-Service $helperName -Force -ErrorAction SilentlyContinue
  sc.exe delete $serviceName 2>$null | Out-Null
  sc.exe delete $helperName 2>$null | Out-Null
  Start-Sleep -Milliseconds 500
  Remove-Item -Recurse -Force $testRoot,$installDir,$dataDir,$protectedUpdateRoot -ErrorAction SilentlyContinue
  $global:LASTEXITCODE = 0
}

Remove-TestState
New-Item -ItemType Directory -Force $testRoot,$installDir,$dataDir | Out-Null

try {
  $primaryPrivate = Join-Path $testRoot 'primary-private.pem'
  $primaryPublic = Join-Path $testRoot 'primary-public.pem'
  $secondaryPrivate = Join-Path $testRoot 'secondary-private.pem'
  $secondaryPublic = Join-Path $testRoot 'secondary-public.pem'
  Invoke-Checked { openssl genpkey -algorithm ED25519 -out $primaryPrivate } 'could not generate primary CI update key'
  Invoke-Checked { openssl pkey -in $primaryPrivate -pubout -out $primaryPublic } 'could not export primary CI update key'
  Invoke-Checked { openssl genpkey -algorithm ED25519 -out $secondaryPrivate } 'could not generate secondary CI update key'
  Invoke-Checked { openssl pkey -in $secondaryPrivate -pubout -out $secondaryPublic } 'could not export secondary CI update key'

  $trustRootPath = Join-Path $testRoot 'update-root.txt'
  Invoke-Checked {
    go run ./cmd/printerms-update-root -threshold 2 `
      -key "ci-update-primary=$primaryPublic" `
      -key "ci-update-secondary=$secondaryPublic" `
      -origin 'https://github.com' -out $trustRootPath
  } 'could not build CI update trust root'
  $trustRoot = (Get-Content -LiteralPath $trustRootPath -Raw).Trim()

  $oldBinary = Join-Path $testRoot 'printerms-agent-old.exe'
  $candidate = Join-Path $testRoot 'printerms-agent-new.exe'
  $oldFlags = "-s -w -X main.version=1.0.1 -X main.agentUpdateTrustRoot=$trustRoot -X main.windowsArtifactTrustMode=sha256"
  $newFlags = "-s -w -X main.version=1.0.2 -X main.agentUpdateTrustRoot=$trustRoot -X main.windowsArtifactTrustMode=sha256"
  Invoke-Checked { go build -trimpath -ldflags $oldFlags -o $oldBinary ./cmd/printerms-agent } 'could not build old Windows agent'
  Invoke-Checked { go build -trimpath -ldflags $newFlags -o $candidate ./cmd/printerms-agent } 'could not build candidate Windows agent'
  if ((& $oldBinary --version) -ne '1.0.1' -or (& $candidate --version) -ne '1.0.2') {
    throw 'Windows integration binaries report an unexpected version'
  }

  $artifactDir = Join-Path $testRoot 'artifacts'
  New-Item -ItemType Directory $artifactDir | Out-Null
  foreach ($platform in @('darwin_amd64','darwin_arm64','linux_amd64','linux_arm64','windows_amd64')) {
    Copy-Item $candidate (Join-Path $artifactDir "printerms-agent-$platform")
  }
  $manifest = Join-Path $testRoot 'manifest.json'
  $envelope = Join-Path $testRoot 'envelope.json'
  $issuedAt = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
  $expiresAt = [DateTime]::UtcNow.AddDays(1).ToString('yyyy-MM-ddTHH:mm:ssZ')
  Invoke-Checked {
    go run ./cmd/printerms-update-manifest -sequence 2 -version 1.0.2 `
      -minimum-supported-version 1.0.0 -note 'Native Windows update integration test.' `
      -issued-at $issuedAt -expires-at $expiresAt `
      -base-url 'https://github.com/PrinterMS/printerms-agent/releases/download/ci' `
      -trust-root $trustRootPath `
      -artifact "darwin_amd64=$(Join-Path $artifactDir 'printerms-agent-darwin_amd64')" `
      -artifact "darwin_arm64=$(Join-Path $artifactDir 'printerms-agent-darwin_arm64')" `
      -artifact "linux_amd64=$(Join-Path $artifactDir 'printerms-agent-linux_amd64')" `
      -artifact "linux_arm64=$(Join-Path $artifactDir 'printerms-agent-linux_arm64')" `
      -artifact "windows_amd64=$(Join-Path $artifactDir 'printerms-agent-windows_amd64')" `
      -out $manifest
  } 'could not create Windows update manifest'
  Invoke-Checked {
    go run ./cmd/printerms-update-sign -manifest $manifest -trust-root $trustRootPath `
      -key "ci-update-primary=$primaryPrivate" -key "ci-update-secondary=$secondaryPrivate" `
      -out $envelope
  } 'could not sign Windows update manifest'
  Invoke-Checked {
    go run ./cmd/printerms-update-verify -envelope $envelope -trust-root $trustRootPath
  } 'could not verify Windows update envelope'

  Copy-Item $oldBinary $binaryPath
  $configuration = [ordered]@{
    server_url = $serverURL
    data_dir = $dataDir
    runtime_mode = 'native'
    updates = [ordered]@{ mode = 'automatic' }
    cidrs = @('127.0.0.1')
    ipp = [ordered]@{ disabled = $true }
    discovery = [ordered]@{ scanless = $true }
    intervals = [ordered]@{ heartbeat_minutes = 1 }
  } | ConvertTo-Json -Depth 5
  [IO.File]::WriteAllText($configPath, $configuration, [Text.UTF8Encoding]::new($false))
  [IO.File]::WriteAllText((Join-Path $dataDir 'device_token'), 'ci-device-token', [Text.UTF8Encoding]::new($false))

  Invoke-Checked { & $binaryPath --config $configPath --service install } 'could not install Windows collector service'
  Invoke-Checked { sc.exe config $serviceName obj= "NT SERVICE\$serviceName" } 'could not assign Windows collector service identity'
  Invoke-Checked { sc.exe sidtype $serviceName unrestricted } 'could not enable Windows collector service SID'
  $serviceSid = ([Security.Principal.NTAccount]::new("NT SERVICE\$serviceName")).Translate(
    [Security.Principal.SecurityIdentifier]
  ).Value

  $helperCommand = "`"$binaryPath`" --config `"$configPath`" --privileged-update-helper"
  $create = Invoke-CimMethod -ClassName Win32_Service -MethodName Create -Arguments @{
    Name = $helperName
    DisplayName = 'PrinterMS CI privileged signed-update helper'
    PathName = $helperCommand
    ServiceType = [byte]16
    ErrorControl = [byte]1
    StartMode = 'Manual'
    DesktopInteract = $false
    StartName = 'LocalSystem'
    StartPassword = ''
  }
  if ($create.ReturnValue -ne 0) { throw "could not install Windows update helper ($($create.ReturnValue))" }
  Invoke-Checked { sc.exe sdset $helperName "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;RP;;;$serviceSid)" } 'could not restrict Windows update helper DACL'

  icacls.exe $dataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "*$serviceSid`:(OI)(CI)F" | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'could not secure Windows agent data directory' }
  icacls.exe $configPath /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' "*$serviceSid`:R" | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'could not secure Windows agent configuration' }
  icacls.exe $binaryPath /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' "*$serviceSid`:RX" | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'could not secure Windows agent binary' }

  $candidateDir = Join-Path $dataDir 'agent-update-candidates'
  New-Item -ItemType Directory -Force $candidateDir | Out-Null
  Set-Owner $candidateDir $serviceSid
  $candidateDigest = (Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash.ToLowerInvariant()
  $stagedCandidate = Join-Path $candidateDir "candidate-$candidateDigest"
  $stagedManifest = Join-Path $dataDir 'agent-update-manifest.json'
  Copy-Item $candidate $stagedCandidate
  Copy-Item $envelope $stagedManifest
  Set-Owner $stagedCandidate $serviceSid
  Set-Owner $stagedManifest $serviceSid

  $serverJob = Start-Job -ArgumentList $serverPort,$heartbeatMarker -ScriptBlock {
    param($port, $marker)
    $listener = [Net.HttpListener]::new()
    $listener.Prefixes.Add("http://127.0.0.1:$port/")
    $listener.Start()
    try {
      while ($true) {
        $context = $listener.GetContext()
        $length = [int]$context.Request.ContentLength64
        if ($length -gt 0) {
          $buffer = [byte[]]::new($length)
          $offset = 0
          while ($offset -lt $length) { $offset += $context.Request.InputStream.Read($buffer, $offset, $length - $offset) }
        }
        if ($context.Request.Headers['Authorization'] -eq 'Bearer ci-device-token') {
          [IO.File]::WriteAllText($marker, [DateTime]::UtcNow.ToString('O'))
          $status = 200
        } else { $status = 401 }
        $body = [Text.Encoding]::UTF8.GetBytes('{}')
        $context.Response.StatusCode = $status
        $context.Response.ContentType = 'application/json'
        $context.Response.ContentLength64 = $body.Length
        $context.Response.OutputStream.Write($body, 0, $body.Length)
        $context.Response.Close()
      }
    } finally { $listener.Stop() }
  }
  for ($i = 0; $i -lt 50; $i++) {
    try {
      Invoke-WebRequest "$serverURL/ready" -Headers @{ Authorization = 'Bearer ci-device-token' } -UseBasicParsing | Out-Null
      break
    } catch { Start-Sleep -Milliseconds 100 }
  }

  Start-Service $serviceName
  (Get-Service $serviceName).WaitForStatus('Running', [TimeSpan]::FromSeconds(15))
  $pending = Join-Path $dataDir 'update.commit.pending'
  $request = Join-Path $dataDir 'update.request'
  [IO.File]::WriteAllText($pending, '')
  [IO.File]::WriteAllText($request, '')
  Set-Owner $pending $serviceSid
  Set-Owner $request $serviceSid
  Remove-Item $heartbeatMarker -ErrorAction SilentlyContinue

  # Match the collector's non-blocking StartService call. Start-Service waits for a
  # persistent Running state, but this SCM entry is intentionally a one-shot helper.
  Invoke-Checked { sc.exe start $helperName } 'could not start Windows update helper'
  $accepted = Join-Path $dataDir 'update.accepted'
  for ($i = 0; $i -lt 150 -and -not (Test-Path $accepted); $i++) { Start-Sleep -Milliseconds 100 }
  if (-not (Test-Path $accepted)) {
    $errorPath = Join-Path $dataDir 'agent-update-helper-error.json'
    $detail = if (Test-Path $errorPath) { Get-Content -LiteralPath $errorPath -Raw } else { 'no helper diagnostic' }
    throw "native Windows update helper did not accept the signed candidate: $detail"
  }
  Move-Item $pending (Join-Path $dataDir 'update.commit')

  # The helper clears both records when its transaction starts, so either one existing after the
  # commit means the update ended without applying: a rollback or a helper failure.
  $rollbackRecord = Join-Path $dataDir 'agent-update-rollback.json'
  $helperErrorRecord = Join-Path $dataDir 'agent-update-helper-error.json'
  $transactionErrorRecord = Join-Path $dataDir 'agent-update-transaction-error.json'
  $updated = $false
  $helperGaveUp = $false
  for ($i = 0; $i -lt 600; $i++) {
    $transactionPending = Test-Path (Join-Path $protectedUpdateRoot 'transaction.json')
    $helper = Get-Service $helperName -ErrorAction SilentlyContinue
    $helperStopped = $null -ne $helper -and $helper.Status -eq 'Stopped'
    # Executing the installed binary maps it, and Windows then refuses to replace it: probing the
    # version while the transaction may still swap the file made this test roll back its own update.
    # Probe only after the helper has exited and no transaction is in flight.
    $reported = ''
    if ($helperStopped -and -not $transactionPending) {
      try { $reported = (& $binaryPath --version 2>$null | Out-String).Trim() } catch { $reported = '' }
    }
    if ($reported -eq '1.0.2' -and (Get-Service $serviceName).Status -eq 'Running' -and
        (Test-Path $heartbeatMarker) -and -not $transactionPending) {
      $updated = $true
      break
    }
    # A stopped helper that left a rollback or error record will never finish the update, so
    # report its own reason now instead of waiting out the loop.
    if ($helperStopped -and -not $transactionPending -and
        ((Test-Path $rollbackRecord) -or (Test-Path $helperErrorRecord) -or (Test-Path $transactionErrorRecord))) {
      $helperGaveUp = $true
      break
    }
    Start-Sleep -Milliseconds 100
  }
  if (-not $updated) {
    # Say which of the four conditions never held, and show the agent's own evidence.
    Write-Host "--- reported version: '$reported' (expected '1.0.2')"
    Write-Host "--- collector service: $((Get-Service $serviceName).Status); helper: $((Get-Service $helperName -ErrorAction SilentlyContinue).Status)"
    Write-Host "--- authenticated heartbeat marker present: $(Test-Path $heartbeatMarker)"
    Write-Host "--- update transaction still pending: $transactionPending"
    Write-Host "--- helper ended the update early: $helperGaveUp"
    foreach ($record in @($rollbackRecord, $helperErrorRecord, $transactionErrorRecord)) {
      if (Test-Path $record) {
        Write-Host "--- $record"
        Get-Content -LiteralPath $record -Raw -ErrorAction SilentlyContinue | Write-Host
      }
    }
    foreach ($root in @($dataDir, $protectedUpdateRoot)) {
      Get-ChildItem -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object {
        # Directories have no Length property, which Set-StrictMode turns into a terminating error.
        if ($_.PSIsContainer) {
          Write-Host "--- $($_.FullName) (directory, $($_.LastWriteTimeUtc.ToString('o')))"
          return
        }
        Write-Host "--- $($_.FullName) ($($_.Length) bytes, $($_.LastWriteTimeUtc.ToString('o')))"
        if ($_.Name -ne 'device_token' -and $_.Length -lt 65536 -and
            $_.Extension -in @('.json', '.log', '.txt', '')) {
          Get-Content -LiteralPath $_.FullName -ErrorAction SilentlyContinue | Select-Object -Last 80
        }
      }
    }
    Write-Host '--- recent Service Control Manager events'
    Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; StartTime = (Get-Date).AddMinutes(-10) } -ErrorAction SilentlyContinue |
      Select-Object -First 30 | ForEach-Object { Write-Host "$($_.TimeCreated.ToString('o')) $($_.Message)" }
    Write-Host '--- recent agent Application events'
    Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = (Get-Date).AddMinutes(-10) } -ErrorAction SilentlyContinue |
      Where-Object { $_.ProviderName -like 'printerms*' } |
      Select-Object -First 40 | ForEach-Object { Write-Host "$($_.TimeCreated.ToString('o')) $($_.ProviderName) $($_.Message)" }
    Write-Host '--- integration API job'
    Receive-Job $serverJob -ErrorAction SilentlyContinue | Write-Host
    throw 'native Windows signed update did not complete with an authenticated heartbeat'
  }
  if (Test-Path (Join-Path $protectedUpdateRoot 'apply-update.ps1')) { throw 'Windows update created a forbidden PowerShell transaction' }
  if (Test-Path (Join-Path $dataDir 'agent-update-rollback.json')) { throw 'successful Windows update left a rollback suppression record' }
} finally {
  if ($serverJob) {
    Stop-Job $serverJob -ErrorAction SilentlyContinue
    Remove-Job $serverJob -Force -ErrorAction SilentlyContinue
  }
  Remove-TestState
}
