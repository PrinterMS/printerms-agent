[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string] $SetupPath,
  [Parameter(Mandatory = $true)][string] $SetupChecksumPath,
  [Parameter(Mandatory = $true)][string] $ExpectedSetupSHA256,
  [Parameter(Mandatory = $true)][string] $AgentPath,
  [Parameter(Mandatory = $true)][string] $ChecksumsPath,
  [Parameter(Mandatory = $true)][string] $ExpectedChecksumsSHA256,
  [Parameter(Mandatory = $true)][string] $ExpectedVersion,
  [Parameter(Mandatory = $true)][string] $ExpectedSignerIdentityEKU,
  [Parameter(Mandatory = $true)][string] $EvidencePath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$maximumSetupBytes = 32 * 1024 * 1024
$stagingSetupFilename = 'PrinterMS-Agent-Setup-Staging.exe'
$windowsAgentFilename = 'printerms-agent_update_windows_amd64.exe'
$codeSigningEKU = '1.3.6.1.5.5.7.3.3'
$timestampingEKU = '1.3.6.1.5.5.7.3.8'

function Resolve-RequiredFile([string] $Path, [string] $Description) {
  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
    throw "$Description is missing: $Path"
  }
  return (Resolve-Path -LiteralPath $Path).Path
}

function Get-NormalizedSHA256([string] $Value, [string] $Description) {
  $normalized = $Value.Trim().ToLowerInvariant()
  if ($normalized -notmatch '^[0-9a-f]{64}$') {
    throw "$Description is not a valid SHA-256 value"
  }
  return $normalized
}

function Assert-FileSHA256([string] $Path, [string] $ExpectedSHA256, [string] $Description) {
  $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
  if ($actual -ne $ExpectedSHA256) {
    throw "$Description SHA-256 mismatch: got $actual, expected $ExpectedSHA256"
  }
  return $actual
}

function Get-SidecarSHA256([string] $Path, [string] $ExpectedFilename) {
  $lines = @(Get-Content -LiteralPath $Path | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
  if ($lines.Count -ne 1) {
    throw "checksum sidecar must contain exactly one non-empty line"
  }
  $escapedFilename = [Regex]::Escape($ExpectedFilename)
  $match = [Regex]::Match($lines[0].Trim(), "^(?<hash>[0-9A-Fa-f]{64})\s+\*?$escapedFilename$")
  if (-not $match.Success) {
    throw "checksum sidecar is not bound to $ExpectedFilename"
  }
  return $match.Groups['hash'].Value.ToLowerInvariant()
}

function Get-ReleaseAgentSHA256([string] $Path, [string] $ExpectedFilename) {
  $escapedFilename = [Regex]::Escape($ExpectedFilename)
  $matches = @()
  foreach ($line in Get-Content -LiteralPath $Path) {
    $match = [Regex]::Match($line.Trim(), "^(?<hash>[0-9A-Fa-f]{64})\s+\*?$escapedFilename$")
    if ($match.Success) {
      $matches += $match.Groups['hash'].Value.ToLowerInvariant()
    }
  }
  if ($matches.Count -ne 1) {
    throw "release checksums must contain exactly one SHA-256 for $ExpectedFilename"
  }
  return $matches[0]
}

function Add-WinTrustInterop {
  if ('PrinterMS.ReleaseGate.NativeWinTrust' -as [Type]) {
    return
  }
  Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

namespace PrinterMS.ReleaseGate {
    public static class NativeWinTrust {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_FILE_INFO {
            public UInt32 cbStruct;
            public IntPtr pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_DATA {
            public UInt32 cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public UInt32 dwUIChoice;
            public UInt32 fdwRevocationChecks;
            public UInt32 dwUnionChoice;
            public IntPtr pFile;
            public UInt32 dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public UInt32 dwProvFlags;
            public UInt32 dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
        private static extern UInt32 WinVerifyTrust(IntPtr hwnd, IntPtr action, IntPtr data);

        public static UInt32 VerifyFile(string path) {
            Guid actionGuid = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
            IntPtr pathPointer = IntPtr.Zero;
            IntPtr filePointer = IntPtr.Zero;
            IntPtr dataPointer = IntPtr.Zero;
            IntPtr actionPointer = IntPtr.Zero;
            UInt32 verifyResult = 0x80004005;
            try {
                pathPointer = Marshal.StringToCoTaskMemUni(path);
                WINTRUST_FILE_INFO file = new WINTRUST_FILE_INFO {
                    cbStruct = (UInt32)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)),
                    pcwszFilePath = pathPointer,
                    hFile = IntPtr.Zero,
                    pgKnownSubject = IntPtr.Zero
                };
                filePointer = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
                Marshal.StructureToPtr(file, filePointer, false);

                WINTRUST_DATA data = new WINTRUST_DATA {
                    cbStruct = (UInt32)Marshal.SizeOf(typeof(WINTRUST_DATA)),
                    pPolicyCallbackData = IntPtr.Zero,
                    pSIPClientData = IntPtr.Zero,
                    dwUIChoice = 2,
                    fdwRevocationChecks = 1,
                    dwUnionChoice = 1,
                    pFile = filePointer,
                    dwStateAction = 1,
                    hWVTStateData = IntPtr.Zero,
                    pwszURLReference = IntPtr.Zero,
                    dwProvFlags = 0x00000080 | 0x00002000,
                    dwUIContext = 1,
                    pSignatureSettings = IntPtr.Zero
                };
                dataPointer = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_DATA)));
                Marshal.StructureToPtr(data, dataPointer, false);
                actionPointer = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Guid)));
                Marshal.StructureToPtr(actionGuid, actionPointer, false);

                verifyResult = WinVerifyTrust(new IntPtr(-1), actionPointer, dataPointer);
                data = (WINTRUST_DATA)Marshal.PtrToStructure(dataPointer, typeof(WINTRUST_DATA));
                data.dwStateAction = 2;
                Marshal.StructureToPtr(data, dataPointer, true);
                UInt32 closeResult = WinVerifyTrust(new IntPtr(-1), actionPointer, dataPointer);
                if (verifyResult == 0 && closeResult != 0) {
                    return closeResult;
                }
                return verifyResult;
            } finally {
                if (actionPointer != IntPtr.Zero) Marshal.FreeHGlobal(actionPointer);
                if (dataPointer != IntPtr.Zero) Marshal.FreeHGlobal(dataPointer);
                if (filePointer != IntPtr.Zero) Marshal.FreeHGlobal(filePointer);
                if (pathPointer != IntPtr.Zero) Marshal.FreeCoTaskMem(pathPointer);
            }
        }
    }
}
'@
}

function Get-CertificateEKUs([Security.Cryptography.X509Certificates.X509Certificate2] $Certificate) {
  $extension = $Certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' } | Select-Object -First 1
  if ($null -eq $extension) {
    return @()
  }
  $decoded = [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new()
  $decoded.CopyFrom($extension)
  return @($decoded.EnhancedKeyUsages | ForEach-Object { $_.Value })
}

function Assert-AuthenticodeTrust([string] $Path, [string] $ExpectedIdentityEKU, [string] $Description) {
  Add-WinTrustInterop
  $winTrustResult = [PrinterMS.ReleaseGate.NativeWinTrust]::VerifyFile($Path)
  if ($winTrustResult -ne 0) {
    throw ("Windows WinVerifyTrust rejected {0}: 0x{1:X8}" -f $Description, $winTrustResult)
  }

  $signature = Get-AuthenticodeSignature -LiteralPath $Path
  if ([string]$signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate) {
    throw "$Description does not have a valid Windows Authenticode signer"
  }
  $signerEKUs = @(Get-CertificateEKUs $signature.SignerCertificate)
  if ($signerEKUs -notcontains $codeSigningEKU -or $signerEKUs -notcontains $ExpectedIdentityEKU) {
    throw "$Description signer does not contain the code-signing and pinned PrinterMS identity EKUs"
  }
  if ($null -eq $signature.TimeStamperCertificate) {
    throw "$Description has no Windows-recognized timestamp certificate"
  }
  $timestampEKUs = @(Get-CertificateEKUs $signature.TimeStamperCertificate)
  if ($timestampEKUs -notcontains $timestampingEKU) {
    throw "$Description timestamp certificate is not restricted to timestamping"
  }
  return [ordered]@{
    signerSubject = $signature.SignerCertificate.Subject
    signerThumbprint = $signature.SignerCertificate.Thumbprint
    timestampSubject = $signature.TimeStamperCertificate.Subject
    timestampThumbprint = $signature.TimeStamperCertificate.Thumbprint
  }
}

function Get-ExpectedNumericVersion([string] $Version) {
  $normalized = $Version.Trim() -replace '^v', ''
  $match = [Regex]::Match($normalized, '^(?<major>0|[1-9][0-9]*)\.(?<minor>0|[1-9][0-9]*)\.(?<patch>0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?$')
  if (-not $match.Success) {
    throw "expected release version is not SemVer: $Version"
  }
  return [ordered]@{
    text = $normalized
    major = [int]$match.Groups['major'].Value
    minor = [int]$match.Groups['minor'].Value
    patch = [int]$match.Groups['patch'].Value
  }
}

function Assert-StagingVersionInfo([string] $Path, $Expected) {
  $versionInfo = [Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
  if ($versionInfo.CompanyName -ne 'PrinterMS' -or
      $versionInfo.FileDescription -ne 'PrinterMS Agent Setup (Staging)' -or
      $versionInfo.ProductName -ne 'PrinterMS Agent Staging' -or
      $versionInfo.InternalName -ne 'PrinterMS-Agent-Setup-Staging' -or
      $versionInfo.OriginalFilename -ne $stagingSetupFilename) {
    throw 'staging Setup VERSIONINFO identity is missing or channel-ambiguous'
  }
  if ($versionInfo.FileMajorPart -ne $Expected.major -or
      $versionInfo.FileMinorPart -ne $Expected.minor -or
      $versionInfo.FileBuildPart -ne $Expected.patch) {
    throw "staging Setup VERSIONINFO version does not match $($Expected.text)"
  }
  if ($versionInfo.FileVersion -ne $Expected.text -or $versionInfo.ProductVersion -ne $Expected.text) {
    throw "staging Setup VERSIONINFO string version does not match $($Expected.text)"
  }
  return [ordered]@{
    companyName = $versionInfo.CompanyName
    fileDescription = $versionInfo.FileDescription
    productName = $versionInfo.ProductName
    internalName = $versionInfo.InternalName
    originalFilename = $versionInfo.OriginalFilename
    fileVersion = $versionInfo.FileVersion
    productVersion = $versionInfo.ProductVersion
  }
}

function Assert-VersionSmoke([string] $Path, [string] $ExpectedVersion) {
  $stdoutPath = Join-Path $env:RUNNER_TEMP "printerms-setup-version-$PID.txt"
  $stderrPath = Join-Path $env:RUNNER_TEMP "printerms-setup-version-$PID.err.txt"
  Remove-Item -LiteralPath $stdoutPath,$stderrPath -Force -ErrorAction SilentlyContinue
  try {
    $process = Start-Process -FilePath $Path -ArgumentList '--version' -PassThru -Wait -WindowStyle Hidden `
      -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath
    $stderr = if (Test-Path -LiteralPath $stderrPath) { [IO.File]::ReadAllText($stderrPath).Trim() } else { '' }
    if ($process.ExitCode -ne 0) {
      throw "staging Setup --version exited $($process.ExitCode): $stderr"
    }
    $actualVersion = if (Test-Path -LiteralPath $stdoutPath) { [IO.File]::ReadAllText($stdoutPath).Trim() } else { '' }
    if ($actualVersion -ne $ExpectedVersion) {
      throw "staging Setup --version returned '$actualVersion', expected '$ExpectedVersion'"
    }
  } finally {
    Remove-Item -LiteralPath $stdoutPath,$stderrPath -Force -ErrorAction SilentlyContinue
  }
}

function Assert-WailsProductionBuild([string] $Path) {
  $missingBuildTagsMessage = 'Wails applications will not build without the correct build tags.'
  $binaryText = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($Path))
  if ($binaryText.Contains($missingBuildTagsMessage)) {
    throw 'staging Setup contains the Wails missing-build-tags fallback'
  }
}

function Write-UTF8File([string] $Path, [string] $Contents) {
  $directory = Split-Path -Parent $Path
  if (-not [string]::IsNullOrWhiteSpace($directory)) {
    New-Item -ItemType Directory -Path $directory -Force | Out-Null
  }
  [IO.File]::WriteAllText($Path, $Contents, [Text.UTF8Encoding]::new($false))
}

function Write-GitHubOutput([string] $Name, [string] $Value) {
  if ([string]::IsNullOrWhiteSpace($env:GITHUB_OUTPUT)) {
    return
  }
  [IO.File]::AppendAllText($env:GITHUB_OUTPUT, "$Name=$Value`n", [Text.UTF8Encoding]::new($false))
}

$SetupPath = Resolve-RequiredFile $SetupPath 'staging Setup'
$SetupChecksumPath = Resolve-RequiredFile $SetupChecksumPath 'staging Setup checksum sidecar'
$AgentPath = Resolve-RequiredFile $AgentPath 'signed Windows agent'
$ChecksumsPath = Resolve-RequiredFile $ChecksumsPath 'release checksums'
$expectedSetupHash = Get-NormalizedSHA256 $ExpectedSetupSHA256 'expected staging Setup hash'
$expectedChecksumsHash = Get-NormalizedSHA256 $ExpectedChecksumsSHA256 'expected checksums hash'
$expectedIdentityEKU = $ExpectedSignerIdentityEKU.Trim()
if ($expectedIdentityEKU -notmatch '^1\.3\.6\.1\.4\.1\.311\.97\.(?:[0-9]+\.)*[0-9]+$') {
  throw 'expected PrinterMS signer identity EKU is invalid'
}

$setupFile = Get-Item -LiteralPath $SetupPath
if ($setupFile.Length -lt 2 -or $setupFile.Length -gt $maximumSetupBytes) {
  throw "staging Setup size $($setupFile.Length) is outside the release boundary"
}
$stream = [IO.File]::OpenRead($SetupPath)
try {
  $firstBytes = @($stream.ReadByte(), $stream.ReadByte())
} finally {
  $stream.Dispose()
}
if ($firstBytes[0] -ne 0x4d -or $firstBytes[1] -ne 0x5a) {
  throw 'staging Setup is not a PE executable'
}

$setupHash = Assert-FileSHA256 $SetupPath $expectedSetupHash 'staging Setup'
$sidecarHash = Get-SidecarSHA256 $SetupChecksumPath $stagingSetupFilename
if ($sidecarHash -ne $expectedSetupHash) {
  throw 'staging Setup sidecar does not match the independently supplied release hash'
}
Assert-FileSHA256 $ChecksumsPath $expectedChecksumsHash 'release checksums' | Out-Null
$expectedAgentHash = Get-ReleaseAgentSHA256 $ChecksumsPath $windowsAgentFilename
$agentHash = Assert-FileSHA256 $AgentPath $expectedAgentHash 'signed Windows agent'

$setupTrust = Assert-AuthenticodeTrust $SetupPath $expectedIdentityEKU 'staging Setup'
$agentTrust = Assert-AuthenticodeTrust $AgentPath $expectedIdentityEKU 'signed Windows agent'
$expected = Get-ExpectedNumericVersion $ExpectedVersion
$versionInfo = Assert-StagingVersionInfo $SetupPath $expected
Assert-WailsProductionBuild $SetupPath
Assert-VersionSmoke $SetupPath $expected.text

$evidence = [ordered]@{
  schema = 1
  completedAt = [DateTime]::UtcNow.ToString('o')
  releaseVersion = $expected.text
  setupSHA256 = $setupHash
  setupBytes = $setupFile.Length
  agentSHA256 = $agentHash
  checksumsSHA256 = $expectedChecksumsHash
  signerIdentityEKU = $expectedIdentityEKU
  winVerifyTrust = $true
  wailsProductionBuild = $true
  versionSmoke = $true
  versionInfo = $versionInfo
  setupAuthenticode = $setupTrust
  agentAuthenticode = $agentTrust
}
Write-UTF8File $EvidencePath (($evidence | ConvertTo-Json -Depth 5) + "`n")
Write-GitHubOutput 'setup_sha256' $setupHash
Write-GitHubOutput 'agent_sha256' $agentHash
Write-GitHubOutput 'evidence_path' $EvidencePath
Write-Host "Verified exact signed staging Setup $setupHash with native WinVerifyTrust, pinned signer EKU, Wails production build, VERSIONINFO, and --version smoke."
