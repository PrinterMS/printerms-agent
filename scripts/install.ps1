<#
  PrinterMS Data Collection Agent - one-line installer for Windows (installs as a Windows service).

  Encoding invariant: keep this file as UTF-8 with BOM. Windows PowerShell 5.1 otherwise decodes
  non-ASCII installer messages using the active ANSI code page and can corrupt PowerShell syntax.

    Use the generated Windows command from PrinterMS Agents. It downloads this script to a temporary
    file, verifies the exact release SHA-256 before execution, and supplies the required release and
    publisher trust pins.

  Legacy compatibility path for a clean first installation only. It downloads the binary, verifies
  its SHA-256, installs the service, writes the config, and starts the agent. Existing installations,
  orphan recovery, and upgrades must use the signed native PrinterMS Setup.exe transaction.

  Uninstall and recovery: use the signed native PrinterMS Setup.exe. The legacy PowerShell path never
    executes an older installed binary as Administrator and never deletes a device token without
    server-confirmed revocation.

  Environment:
    DCA_ENROLLMENT_CODE      optional legacy one-time code from the Agents page
    DCA_INSTALL_TICKET       legacy: short-lived ticket from a private installation invitation
    (none)                   public download: the agent shows an activation code that a PrinterMS
                             user enters under Hálózatok > Új ügynök
    DCA_SERVER_URL           API base (default https://api.printerms.com)
    DCA_CIDRS                optional IP addresses / ranges the agent should watch, comma-separated
                             (e.g. 10.20.0.0/24,10.20.1.15; IPv4 only, ranges /16../32). Sent with
                             the activation request so the approver sees them pre-filled, and
                             written to agent.json as "cidrs".
    DCA_UPDATE_MODE          optional update mode written to agent.json. automatic (default) follows
                             the organization or network setting in PrinterMS: automatic there
                             installs a signed update after the 24 hour soak, managed there only
                             when a member requests it in PrinterMS. Local restrictions for IT:
                             approval (installs only when a member requests it in PrinterMS) or
                             managed (never updates itself; IT updates the package). Any other
                             value stops the installer before anything changes.
    PRINTERMS_LANGUAGE       hu (default) or en; local installer and activation messages only
    PRINTERMS_DOWNLOAD_BASE  the flat directory of release assets (default: GitHub Releases "latest")
    PRINTERMS_ACTION         "uninstall" reports the native Setup migration requirement without
                             stopping services or deleting local state
    PRINTERMS_WINDOWS_TRUST_MODE
                             "sha256" for exact hash-pinned unsigned builds, or "authenticode"
    PRINTERMS_WINDOWS_SIGNER_IDENTITY_EKU
                             Azure Artifact Signing customer identity EKU supplied by PrinterMS
                             (required only in authenticode mode)
    PRINTERMS_CHECKSUMS_SHA256
                             SHA-256 of this exact release's checksums.txt (required for installation)
#>
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
# Self-contained in the verified script: no external language content is loaded.
# BEGIN GENERATED INSTALLER MESSAGES
$script:InstallerMessages = @{
  'hu' = @{
    'RequestedRanges' = 'kért IP-címek és tartományok: {0}'
    'CleanInstallRequired' = 'A PowerShell-kompatibilitási telepítő csak teljesen tiszta első telepítésre használható. A meglévő ügynök frissítéséhez, javításához vagy árva állapotának helyreállításához töltse le és futtassa a digitálisan aláírt PrinterMS Setup.exe fájlt. A meglévő szolgáltatások és fájlok nem változtak.'
    'IdentityRetained' = 'A telepítés nem fejeződött be, de az esetleg létrejött eszközidentitás és tokenútvonal érintetlenül megmaradt.'
    'ApprovedTokenRetained' = 'A jóváhagyott eszköztoken a védett helyreállítási munkaterületen maradt: {0}'
    'RangeBounds' = 'DCA_CIDRS: a tartomány /16 és /32 között lehet: {0}. {1}'
    'CleanupIncomplete' = 'Az első telepítés nem hozott létre eszközidentitást; a hiányos helyi fájlok eltávolítása...'
    'RangeForbidden' = 'DCA_CIDRS: 0.x.x.x, loopback (127.x.x.x), multicast (224.0.0.0/4) vagy 255.255.255.255 cím nem pásztázható: {0}. {1}'
    'RangeExample' = 'Példa: DCA_CIDRS=10.20.0.0/24,10.20.1.15 (IPv4-címek vagy /16 és /32 közötti tartományok, vesszővel elválasztva).'
    'ActivationGuide' = 'the agent requests an activation code. Enter it in PrinterMS (Hálózatok > Új ügynök).'
    'KeepRecoveryDirectory' = 'Ne törölje ezt a könyvtárat. A helyreállításhoz vagy visszavonáshoz adja át az útvonalat a PrinterMS támogatásnak.'
    'NativeRecoveryRequired' = 'A helyreállításhoz futtassa a digitálisan aláírt PrinterMS Setup.exe fájlt; a PowerShell útvonal nem módosít meglévő állapotot.'
    'RangeInvalid' = 'DCA_CIDRS: érvénytelen IPv4-cím vagy tartomány: {0}. {1}'
    'RangeLimit' = 'DCA_CIDRS: legfeljebb 64 IP-cím vagy tartomány adható meg. {0}'
    'NativeUpdateRequired' = 'A meglévő ügynök frissítését kizárólag a digitálisan aláírt PrinterMS Setup.exe végezheti.'
    'UninstallDisabled' = 'A régi PowerShell-eltávolítás biztonsági okból le van tiltva. Sem szolgáltatás, sem fájl, sem eszköztoken nem változott. Töltse le és futtassa a digitálisan aláírt PrinterMS Setup.exe fájlt, majd válassza az Eltávolítás műveletet; az csak szerver által megerősített visszavonás után töröl aktív identitást.'
    'WARNINGAnIncompleteFirstInstallArtifactCouldNotBeRemoved' = 'WARNING: an incomplete first-install artifact could not be removed: {0}'
    'Logs0AgentLog' = 'Logs: {0}\agent.log'
    'DoneTheAgentIsEnrolledAndRunningAsThe0' = 'done. The agent is enrolled and running as the ''{0}'' service.'
    'The0ServiceCouldNotStart1Review2Agent' = 'the ''{0}'' service could not start: {1}. Review {2}\agent.log and Windows Security Protection History.'
    'StartingTheService' = 'starting the service ...'
    'ServiceInstallFailedExit0SeeOutputAboveCheck1' = 'service install failed (exit {0}); see output above. Check {1} and {2}\agent.log'
    'InstallingTheWindowsService' = 'installing the Windows service ...'
    'CouldNotRestrictACLsOn0' = 'could not restrict ACLs on {0}.'
    'Writing0' = 'writing {0} ...'
    'TheApprovedDeviceTokenCouldNotBeCommittedToThe' = 'the approved device token could not be committed to the protected state directory.'
    'WritingCleanConfigurationForTheApprovedActivationTo0' = 'writing clean configuration for the approved activation to {0} ...'
    'ActivationReportedSuccessWithoutProducingADeviceTokenTheInstalled' = 'activation reported success without producing a device token; the installed agent was left untouched.'
    'AgentActivationFailedExit0' = 'agent activation failed (exit {0})'
    'ExpiredCodesAreRenewedAutomaticallyThisWindowKeepsWaitingUntil' = 'Expired codes are renewed automatically; this window keeps waiting until the code is approved.'
    'WaitingForApprovalFromATrustedPrinterMSSession' = 'waiting for approval from a trusted PrinterMS session ...'
    'AFreshInstallationInvitationWasSuppliedForThisCleanHost' = 'a fresh installation invitation was supplied for this clean host.'
    'CouldNotProtectTheTemporaryActivationStateDirectory' = 'could not protect the temporary activation state directory.'
    'DCAENROLLMENTCODEIsInvalidCopyAFreshInstallCommand' = 'DCA_ENROLLMENT_CODE is invalid; copy a fresh install command from the Agents page.'
    'InstallationModeSelected0' = 'installation mode selected: {0}.'
    'BinaryNotFoundInArchive' = 'binary not found in archive'
    'ChecksumOK' = 'checksum OK.'
    'ChecksumMismatchExpected0Got1Aborting' = 'checksum mismatch! expected {0} got {1}. Aborting.'
    'ChecksumFor0NotFoundInChecksumsTxt' = 'checksum for {0} not found in checksums.txt'
    'ChecksumsTxtSHA256MismatchExpected0Got1Aborting' = 'checksums.txt SHA-256 mismatch! expected {0} got {1}. Aborting.'
    'VerifyingChecksum' = 'verifying checksum ...'
    'Downloading0' = 'downloading {0} ...'
    'TheServiceDidNotRemainHealthyAfterItsAuthenticatedHeartbeat' = 'the service did not remain healthy after its authenticated heartbeat. Review the diagnostics above and Windows Security Protection History.'
    'TheNewlyApprovedServiceDidNotCompleteAnAuthenticatedPrinterMS' = 'the newly approved service did not complete an authenticated PrinterMS heartbeat within 75 seconds. The approved state is preserved for a safe retry; review the diagnostics above and confirm outbound HTTPS (TCP 443).'
    'TheServiceIsInstalledButDidNotEnrollWithin75' = 'the service is installed but did not enroll within 75 seconds. It will keep retrying; review the diagnostics above and confirm outbound HTTPS (TCP 443) to the configured API.'
    'ServiceStartupAndPrinterMSEnrollmentConfirmed' = 'service startup and PrinterMS enrollment confirmed.'
    'The0ProcessChangedBeforeHealthWasProvenExpectedPID' = 'the ''{0}'' process changed before health was proven (expected PID {1}, observed PID {2}).'
    'The0ServiceStoppedBeforeItsAuthenticatedHeartbeat' = 'the ''{0}'' service stopped before its authenticated heartbeat.'
    'The0ServiceDisappearedDuringStartup' = 'the ''{0}'' service disappeared during startup.'
    'WaitingForServiceStartupAndPrinterMSEnrollment' = 'waiting for service startup and PrinterMS enrollment ...'
    'ServiceHealthCannotBeProvenWithoutTheStartedProcessID' = 'service health cannot be proven without the started process ID.'
    'The0ServiceDidNotExposeARunningProcessID' = 'the ''{0}'' service did not expose a running process ID within 20 seconds.'
    'The0ServiceStoppedBeforeItsStartupProcessCouldBe' = 'the ''{0}'' service stopped before its startup process could be identified.'
    'ThePreviousAuthenticatedHeartbeatMarkerStillExists0' = 'the previous authenticated heartbeat marker still exists: {0}'
    'TheAbsenceOfThePreviousAuthenticatedHeartbeatMarkerCouldNot' = 'the absence of the previous authenticated heartbeat marker could not be proven: {0}'
    'ThePreviousAuthenticatedHeartbeatMarkerCouldNotBeRemoved0' = 'the previous authenticated heartbeat marker could not be removed: {0}'
    'ThePreviousAuthenticatedHeartbeatMarkerIsNotARegularFile' = 'the previous authenticated heartbeat marker is not a regular file: {0}. Use the signed native PrinterMS Setup.exe for recovery.'
    'ThePreviousAuthenticatedHeartbeatMarkerCouldNotBeInspected0' = 'the previous authenticated heartbeat marker could not be inspected: {0}'
    'TheAgentLogCouldNotBeRead0' = 'the agent log could not be read: {0}'
    'LastAgentLogEntriesFrom0' = 'last agent log entries from {0}:'
    'NoAgentLogWasCreatedAt0CheckWindowsSecurity' = 'no agent log was created at {0}. Check Windows Security Protection History and Event Viewer.'
    'ServiceDiagnosticsCouldNotBeRead0' = 'service diagnostics could not be read: {0}'
    'CouldNotRestrictThePrivilegedSignedUpdateHelperDACL' = 'could not restrict the privileged signed-update helper DACL.'
    'CouldNotRestrictThePrivilegedHelperServiceDACL' = 'could not restrict the privileged helper service DACL.'
    'CouldNotConfigure0Win32ServiceReturnCode1' = 'could not configure {0} (Win32_Service return code {1}).'
    'CouldNotEnableTheCollectorServiceSID' = 'could not enable the collector service SID.'
    'CouldNotMoveTheCollectorServiceOffLocalSystem' = 'could not move the collector service off LocalSystem.'
    'CouldNotResolveTheWindowsServiceSIDFor0' = 'could not resolve the Windows service SID for {0}.'
    'ConfiguredDataDirIsInsideAProtectedSystemTree0' = 'configured data_dir is inside a protected system tree: {0}'
    'ConfiguredDataDirIsNotADedicatedStateDirectory0' = 'configured data_dir is not a dedicated state directory: {0}'
    'ConfiguredDataDirCannotBeADriveRoot0' = 'configured data_dir cannot be a drive root: {0}'
    'ConfiguredDataDirIsInvalid0' = 'configured data_dir is invalid: {0}'
    'ConfiguredDataDirMustBeASingleLineAbsolutePath' = 'configured data_dir must be a single-line absolute path: {0}'
    'ArtifactIdentityAndStartupVerifiedVersion0' = 'artifact identity and startup verified (version {0}).'
    'TheVerifiedAgentBinaryFailedItsVersionSmokeTest' = 'the verified agent binary failed its version smoke test.'
    'TheVerifiedBinaryHasUnexpectedProductMetadata' = 'the verified binary has unexpected product metadata.'
    'UsingExactSHA256PinnedWindowsArtifactModePublisherCertificate' = 'using exact SHA-256-pinned Windows artifact mode (publisher certificate unavailable).'
    'TheBinaryWasNotSignedByTheConfiguredPrinterMSIdentity' = 'the binary was not signed by the configured PrinterMS identity.'
    'TheSignerCertificateIsNotValidForCodeSigning' = 'the signer certificate is not valid for code signing.'
    'TheAuthenticodeSignatureHasNoTrustedTimestamp' = 'the Authenticode signature has no trusted timestamp.'
    'TheAuthenticodeSignerCertificateIsMissing' = 'the Authenticode signer certificate is missing.'
    'WindowsRejectedTheAuthenticodeSignature01' = 'Windows rejected the Authenticode signature ({0}): {1}'
    'VerifyingAuthenticodePublisherAndTimestamp' = 'verifying Authenticode publisher and timestamp ...'
    'DCASERVERURLMustUseHTTPSExceptThatHTTPIs' = 'DCA_SERVER_URL must use HTTPS, except that HTTP is allowed for loopback-only local development.'
    'PRINTERMSCHECKSUMSSHA256IsMissingOrInvalidCopyAFresh' = 'PRINTERMS_CHECKSUMS_SHA256 is missing or invalid. Copy a fresh verified install command from PrinterMS.'
    'PRINTERMSWINDOWSSIGNERIDENTITYEKUIsMissingOrInvalidCopy' = 'PRINTERMS_WINDOWS_SIGNER_IDENTITY_EKU is missing or invalid. Copy a fresh verified install command from PrinterMS.'
    'PRINTERMSWINDOWSTRUSTMODEMustBeAuthenticodeOrSha256Copy' = 'PRINTERMS_WINDOWS_TRUST_MODE must be authenticode or sha256. Copy a fresh verified install command from PrinterMS.'
    'PRINTERMSDOWNLOADBASEMustBeAnAbsoluteHTTPSURLWithout' = 'PRINTERMS_DOWNLOAD_BASE must be an absolute HTTPS URL without credentials, query, or fragment.'
    'ARM64WindowsDetectedTheX64AgentRunsViaWindowsX64' = 'ARM64 Windows detected: the x64 agent runs via Windows x64 emulation.'
    'ThisIsA32BitPowerShellOpenTheRegular64' = 'this is a 32-bit PowerShell; open the regular 64-bit PowerShell (Run as administrator) and retry.'
    '64BitWindowsIsRequiredOnlyX64BuildsAreShipped' = '64-bit Windows is required (only x64 builds are shipped).'
    'TheExistingPrinterMSPathStateCouldNotBeInspectedSafely' = 'the existing PrinterMS path state could not be inspected safely: {0}'
    'TheExistingWindowsServiceStateCouldNotBeInspectedSafely' = 'the existing Windows service state could not be inspected safely: {0}'
    'UnknownPRINTERMSACTION0' = 'unknown PRINTERMS_ACTION: {0}'
    '0RemainsAt1' = '{0} remains at {1}.'
    'WindowsService0IsStillPendingDeletionCloseServicesOr' = 'Windows service ''{0}'' is still pending deletion. Close Services or Computer Management and retry.'
    'WindowsRejectedRemovalOfService0ScExeExit1' = 'Windows rejected removal of service ''{0}'' (sc.exe exit {1}).'
    'TheWindowsService0CouldNotBeStopped' = 'the Windows service ''{0}'' could not be stopped.'
    'RunThisInAnElevatedPowerShellRunAsAdministrator' = 'run this in an elevated PowerShell (Run as administrator).'
    'CouldNotRestrictACLsOn' = 'could not restrict ACLs on {0}'
    'ServiceDiagnostics' = 'service diagnostics: state={0}; exit_code={1}; service_exit_code={2}; process_id={3}; account={4}'
    'IncompleteInstallationDirectory' = 'The incomplete PrinterMS installation directory'
    'IncompleteStateDirectory' = 'The incomplete PrinterMS state directory'
    'IncompleteUpdateDirectory' = 'The incomplete PrinterMS update directory'
    'WindowsVersion0IsNotSupported' = 'Ez a Windows ({0}) túl régi, a PrinterMS ügynök nem támogatja. Windows 10/11 vagy Windows Server 2016 vagy újabb rendszer kell. Telepítse az ügynököt egy másik gépre ugyanazon a hálózaton (Windows 10/11, Linux, Raspberry Pi vagy Docker). Semmi nem változott.'
    'UpdateModeInvalid' = 'DCA_UPDATE_MODE: érvénytelen frissítési mód: {0}. Telepítéskor automatic (alapértelmezett: az ügynök a PrinterMS-ben, a szervezet vagy a hálózat beállításainál megadott frissítési szabályt követi), approval (helyi korlátozás: frissítés csak akkor települ, ha a szervezet egyik tagja kéri a PrinterMS-ben) vagy managed (helyi korlátozás: az ügynök nem frissíti magát, az új verziót az IT telepíti) adható meg.'
    'UpdateModeAutomatic' = 'frissítési mód: automatic. Az ügynök a PrinterMS-ben, a szervezet vagy a hálózat beállításainál megadott frissítési szabályt követi.'
    'UpdateModeApproval' = 'frissítési mód: approval (helyi korlátozás). Ügynökfrissítés csak akkor települ, ha a szervezet egyik tagja kéri a PrinterMS-ben.'
    'UpdateModeManaged' = 'frissítési mód: managed (helyi korlátozás). Az ügynök nem frissíti magát; az új verziót az IT telepíti.'
  }
  'en' = @{
    'RequestedRanges' = 'requested IP addresses and ranges: {0}'
    'CleanInstallRequired' = 'The PowerShell compatibility installer supports only a clean first installation. To update, repair or recover an existing or incomplete agent installation, download and run the digitally signed PrinterMS Setup.exe. Existing services and files were not changed.'
    'IdentityRetained' = 'Installation did not complete. Any device identity and token path that may have been created were retained unchanged.'
    'ApprovedTokenRetained' = 'The approved device token was retained in the protected recovery workspace: {0}'
    'RangeBounds' = 'DCA_CIDRS: the range prefix must be between /16 and /32: {0}. {1}'
    'CleanupIncomplete' = 'The first installation did not create a device identity; removing incomplete local files...'
    'RangeForbidden' = 'DCA_CIDRS: 0.x.x.x, loopback (127.x.x.x), multicast (224.0.0.0/4) and 255.255.255.255 addresses cannot be scanned: {0}. {1}'
    'RangeExample' = 'Example: DCA_CIDRS=10.20.0.0/24,10.20.1.15 (comma-separated IPv4 addresses or /16 to /32 ranges).'
    'ActivationGuide' = 'The agent is requesting an activation code. Enter it in PrinterMS (Networks > New agent).'
    'KeepRecoveryDirectory' = 'Do not delete this directory. Provide its path to PrinterMS support for recovery or revocation.'
    'NativeRecoveryRequired' = 'Run the digitally signed PrinterMS Setup.exe to recover the installation. The PowerShell installer does not modify existing state.'
    'RangeInvalid' = 'DCA_CIDRS: invalid IPv4 address or range: {0}. {1}'
    'RangeLimit' = 'DCA_CIDRS: at most 64 IP addresses or ranges can be specified. {0}'
    'NativeUpdateRequired' = 'Only the digitally signed PrinterMS Setup.exe can update an existing agent installation.'
    'UninstallDisabled' = 'Legacy PowerShell removal is disabled for safety. No service, file or device token was changed. Download and run the digitally signed PrinterMS Setup.exe and choose Uninstall. It removes an active identity only after the server confirms revocation.'
    'WARNINGAnIncompleteFirstInstallArtifactCouldNotBeRemoved' = 'WARNING: an incomplete first-install artifact could not be removed: {0}'
    'Logs0AgentLog' = 'Logs: {0}\agent.log'
    'DoneTheAgentIsEnrolledAndRunningAsThe0' = 'done. The agent is enrolled and running as the ''{0}'' service.'
    'The0ServiceCouldNotStart1Review2Agent' = 'the ''{0}'' service could not start: {1}. Review {2}\agent.log and Windows Security Protection History.'
    'StartingTheService' = 'starting the service ...'
    'ServiceInstallFailedExit0SeeOutputAboveCheck1' = 'service install failed (exit {0}); see output above. Check {1} and {2}\agent.log'
    'InstallingTheWindowsService' = 'installing the Windows service ...'
    'CouldNotRestrictACLsOn0' = 'could not restrict ACLs on {0}.'
    'Writing0' = 'writing {0} ...'
    'TheApprovedDeviceTokenCouldNotBeCommittedToThe' = 'the approved device token could not be committed to the protected state directory.'
    'WritingCleanConfigurationForTheApprovedActivationTo0' = 'writing clean configuration for the approved activation to {0} ...'
    'ActivationReportedSuccessWithoutProducingADeviceTokenTheInstalled' = 'activation reported success without producing a device token; the installed agent was left untouched.'
    'AgentActivationFailedExit0' = 'agent activation failed (exit {0})'
    'ExpiredCodesAreRenewedAutomaticallyThisWindowKeepsWaitingUntil' = 'Expired codes are renewed automatically; this window keeps waiting until the code is approved.'
    'WaitingForApprovalFromATrustedPrinterMSSession' = 'waiting for approval from a trusted PrinterMS session ...'
    'AFreshInstallationInvitationWasSuppliedForThisCleanHost' = 'a fresh installation invitation was supplied for this clean host.'
    'CouldNotProtectTheTemporaryActivationStateDirectory' = 'could not protect the temporary activation state directory.'
    'DCAENROLLMENTCODEIsInvalidCopyAFreshInstallCommand' = 'DCA_ENROLLMENT_CODE is invalid; copy a fresh install command from the Agents page.'
    'InstallationModeSelected0' = 'installation mode selected: {0}.'
    'BinaryNotFoundInArchive' = 'binary not found in archive'
    'ChecksumOK' = 'checksum OK.'
    'ChecksumMismatchExpected0Got1Aborting' = 'checksum mismatch! expected {0} got {1}. Aborting.'
    'ChecksumFor0NotFoundInChecksumsTxt' = 'checksum for {0} not found in checksums.txt'
    'ChecksumsTxtSHA256MismatchExpected0Got1Aborting' = 'checksums.txt SHA-256 mismatch! expected {0} got {1}. Aborting.'
    'VerifyingChecksum' = 'verifying checksum ...'
    'Downloading0' = 'downloading {0} ...'
    'TheServiceDidNotRemainHealthyAfterItsAuthenticatedHeartbeat' = 'the service did not remain healthy after its authenticated heartbeat. Review the diagnostics above and Windows Security Protection History.'
    'TheNewlyApprovedServiceDidNotCompleteAnAuthenticatedPrinterMS' = 'the newly approved service did not complete an authenticated PrinterMS heartbeat within 75 seconds. The approved state is preserved for a safe retry; review the diagnostics above and confirm outbound HTTPS (TCP 443).'
    'TheServiceIsInstalledButDidNotEnrollWithin75' = 'the service is installed but did not enroll within 75 seconds. It will keep retrying; review the diagnostics above and confirm outbound HTTPS (TCP 443) to the configured API.'
    'ServiceStartupAndPrinterMSEnrollmentConfirmed' = 'service startup and PrinterMS enrollment confirmed.'
    'The0ProcessChangedBeforeHealthWasProvenExpectedPID' = 'the ''{0}'' process changed before health was proven (expected PID {1}, observed PID {2}).'
    'The0ServiceStoppedBeforeItsAuthenticatedHeartbeat' = 'the ''{0}'' service stopped before its authenticated heartbeat.'
    'The0ServiceDisappearedDuringStartup' = 'the ''{0}'' service disappeared during startup.'
    'WaitingForServiceStartupAndPrinterMSEnrollment' = 'waiting for service startup and PrinterMS enrollment ...'
    'ServiceHealthCannotBeProvenWithoutTheStartedProcessID' = 'service health cannot be proven without the started process ID.'
    'The0ServiceDidNotExposeARunningProcessID' = 'the ''{0}'' service did not expose a running process ID within 20 seconds.'
    'The0ServiceStoppedBeforeItsStartupProcessCouldBe' = 'the ''{0}'' service stopped before its startup process could be identified.'
    'ThePreviousAuthenticatedHeartbeatMarkerStillExists0' = 'the previous authenticated heartbeat marker still exists: {0}'
    'TheAbsenceOfThePreviousAuthenticatedHeartbeatMarkerCouldNot' = 'the absence of the previous authenticated heartbeat marker could not be proven: {0}'
    'ThePreviousAuthenticatedHeartbeatMarkerCouldNotBeRemoved0' = 'the previous authenticated heartbeat marker could not be removed: {0}'
    'ThePreviousAuthenticatedHeartbeatMarkerIsNotARegularFile' = 'the previous authenticated heartbeat marker is not a regular file: {0}. Use the signed native PrinterMS Setup.exe for recovery.'
    'ThePreviousAuthenticatedHeartbeatMarkerCouldNotBeInspected0' = 'the previous authenticated heartbeat marker could not be inspected: {0}'
    'TheAgentLogCouldNotBeRead0' = 'the agent log could not be read: {0}'
    'LastAgentLogEntriesFrom0' = 'last agent log entries from {0}:'
    'NoAgentLogWasCreatedAt0CheckWindowsSecurity' = 'no agent log was created at {0}. Check Windows Security Protection History and Event Viewer.'
    'ServiceDiagnosticsCouldNotBeRead0' = 'service diagnostics could not be read: {0}'
    'CouldNotRestrictThePrivilegedSignedUpdateHelperDACL' = 'could not restrict the privileged signed-update helper DACL.'
    'CouldNotRestrictThePrivilegedHelperServiceDACL' = 'could not restrict the privileged helper service DACL.'
    'CouldNotConfigure0Win32ServiceReturnCode1' = 'could not configure {0} (Win32_Service return code {1}).'
    'CouldNotEnableTheCollectorServiceSID' = 'could not enable the collector service SID.'
    'CouldNotMoveTheCollectorServiceOffLocalSystem' = 'could not move the collector service off LocalSystem.'
    'CouldNotResolveTheWindowsServiceSIDFor0' = 'could not resolve the Windows service SID for {0}.'
    'ConfiguredDataDirIsInsideAProtectedSystemTree0' = 'configured data_dir is inside a protected system tree: {0}'
    'ConfiguredDataDirIsNotADedicatedStateDirectory0' = 'configured data_dir is not a dedicated state directory: {0}'
    'ConfiguredDataDirCannotBeADriveRoot0' = 'configured data_dir cannot be a drive root: {0}'
    'ConfiguredDataDirIsInvalid0' = 'configured data_dir is invalid: {0}'
    'ConfiguredDataDirMustBeASingleLineAbsolutePath' = 'configured data_dir must be a single-line absolute path: {0}'
    'ArtifactIdentityAndStartupVerifiedVersion0' = 'artifact identity and startup verified (version {0}).'
    'TheVerifiedAgentBinaryFailedItsVersionSmokeTest' = 'the verified agent binary failed its version smoke test.'
    'TheVerifiedBinaryHasUnexpectedProductMetadata' = 'the verified binary has unexpected product metadata.'
    'UsingExactSHA256PinnedWindowsArtifactModePublisherCertificate' = 'using exact SHA-256-pinned Windows artifact mode (publisher certificate unavailable).'
    'TheBinaryWasNotSignedByTheConfiguredPrinterMSIdentity' = 'the binary was not signed by the configured PrinterMS identity.'
    'TheSignerCertificateIsNotValidForCodeSigning' = 'the signer certificate is not valid for code signing.'
    'TheAuthenticodeSignatureHasNoTrustedTimestamp' = 'the Authenticode signature has no trusted timestamp.'
    'TheAuthenticodeSignerCertificateIsMissing' = 'the Authenticode signer certificate is missing.'
    'WindowsRejectedTheAuthenticodeSignature01' = 'Windows rejected the Authenticode signature ({0}): {1}'
    'VerifyingAuthenticodePublisherAndTimestamp' = 'verifying Authenticode publisher and timestamp ...'
    'DCASERVERURLMustUseHTTPSExceptThatHTTPIs' = 'DCA_SERVER_URL must use HTTPS, except that HTTP is allowed for loopback-only local development.'
    'PRINTERMSCHECKSUMSSHA256IsMissingOrInvalidCopyAFresh' = 'PRINTERMS_CHECKSUMS_SHA256 is missing or invalid. Copy a fresh verified install command from PrinterMS.'
    'PRINTERMSWINDOWSSIGNERIDENTITYEKUIsMissingOrInvalidCopy' = 'PRINTERMS_WINDOWS_SIGNER_IDENTITY_EKU is missing or invalid. Copy a fresh verified install command from PrinterMS.'
    'PRINTERMSWINDOWSTRUSTMODEMustBeAuthenticodeOrSha256Copy' = 'PRINTERMS_WINDOWS_TRUST_MODE must be authenticode or sha256. Copy a fresh verified install command from PrinterMS.'
    'PRINTERMSDOWNLOADBASEMustBeAnAbsoluteHTTPSURLWithout' = 'PRINTERMS_DOWNLOAD_BASE must be an absolute HTTPS URL without credentials, query, or fragment.'
    'ARM64WindowsDetectedTheX64AgentRunsViaWindowsX64' = 'ARM64 Windows detected: the x64 agent runs via Windows x64 emulation.'
    'ThisIsA32BitPowerShellOpenTheRegular64' = 'this is a 32-bit PowerShell; open the regular 64-bit PowerShell (Run as administrator) and retry.'
    '64BitWindowsIsRequiredOnlyX64BuildsAreShipped' = '64-bit Windows is required (only x64 builds are shipped).'
    'TheExistingPrinterMSPathStateCouldNotBeInspectedSafely' = 'the existing PrinterMS path state could not be inspected safely: {0}'
    'TheExistingWindowsServiceStateCouldNotBeInspectedSafely' = 'the existing Windows service state could not be inspected safely: {0}'
    'UnknownPRINTERMSACTION0' = 'unknown PRINTERMS_ACTION: {0}'
    '0RemainsAt1' = '{0} remains at {1}.'
    'WindowsService0IsStillPendingDeletionCloseServicesOr' = 'Windows service ''{0}'' is still pending deletion. Close Services or Computer Management and retry.'
    'WindowsRejectedRemovalOfService0ScExeExit1' = 'Windows rejected removal of service ''{0}'' (sc.exe exit {1}).'
    'TheWindowsService0CouldNotBeStopped' = 'the Windows service ''{0}'' could not be stopped.'
    'RunThisInAnElevatedPowerShellRunAsAdministrator' = 'run this in an elevated PowerShell (Run as administrator).'
    'CouldNotRestrictACLsOn' = 'could not restrict ACLs on {0}'
    'ServiceDiagnostics' = 'service diagnostics: state={0}; exit_code={1}; service_exit_code={2}; process_id={3}; account={4}'
    'IncompleteInstallationDirectory' = 'The incomplete PrinterMS installation directory'
    'IncompleteStateDirectory' = 'The incomplete PrinterMS state directory'
    'IncompleteUpdateDirectory' = 'The incomplete PrinterMS update directory'
    'WindowsVersion0IsNotSupported' = 'This Windows ({0}) is too old and is not supported by the PrinterMS agent. Windows 10/11 or Windows Server 2016 or newer is required. Install the agent on another computer on the same network (Windows 10/11, Linux, Raspberry Pi or Docker). Nothing was changed.'
    'UpdateModeInvalid' = 'DCA_UPDATE_MODE: invalid update mode: {0}. At install time use automatic (the default: the agent follows the update setting of the organization or network in PrinterMS), approval (a local restriction: an update installs only when a member of the organization requests it in PrinterMS) or managed (a local restriction: the agent never updates itself; IT installs new versions).'
    'UpdateModeAutomatic' = 'update mode: automatic. The agent follows the update setting of the organization or network in PrinterMS.'
    'UpdateModeApproval' = 'update mode: approval (local restriction). An agent update installs only when a member of the organization requests it in PrinterMS.'
    'UpdateModeManaged' = 'update mode: managed (local restriction). The agent never updates itself; IT installs new versions.'
  }
}

function Get-InstallerMessage([string]$Key, [object[]]$Values = @()) {
  $catalog = $script:InstallerMessages[$script:InstallerLanguage]
  if (-not $catalog.ContainsKey($Key)) { throw 'Unknown installer message key.' }
  return [string]::Format([Globalization.CultureInfo]::InvariantCulture, [string]$catalog[$Key], $Values)
}

$script:InstallerLanguage = if ([string]::IsNullOrEmpty($env:PRINTERMS_LANGUAGE)) { 'hu' } else { $env:PRINTERMS_LANGUAGE }
if (-not (@('hu', 'en') -ccontains $script:InstallerLanguage)) {
  throw 'Unsupported PRINTERMS_LANGUAGE. Use hu or en.'
}
$env:PRINTERMS_LANGUAGE = $script:InstallerLanguage
# END GENERATED INSTALLER MESSAGES

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Get-EffectiveLegacyEnrollmentCode($InvitationTicket, $LegacyEnrollmentCode) {
  if (-not [string]::IsNullOrWhiteSpace($InvitationTicket)) { return '' }
  return $LegacyEnrollmentCode
}

$ServiceName  = 'printerms-agent'
$HelperServiceName = 'printerms-agent-decommission-helper'
$UpdateHelperServiceName = 'printerms-agent-update-helper'
$InstallDir   = Join-Path $env:ProgramFiles 'PrinterMS\Agent'
$DataDir      = Join-Path $env:ProgramData 'PrinterMS\Agent'
$UpdateRoot   = Join-Path $env:ProgramData 'PrinterMS\AgentUpdate'
$InstallerRoot = Join-Path $env:ProgramData 'PrinterMS\Installer'
$BinPath      = Join-Path $InstallDir 'printerms-agent.exe'
$ConfigPath   = Join-Path $InstallDir 'agent.json'
$KnownInstallDirs = @($InstallDir)
if (${env:ProgramFiles(x86)}) {
  $LegacyInstallDir = Join-Path ${env:ProgramFiles(x86)} 'PrinterMS\Agent'
  if (-not $LegacyInstallDir.Equals($InstallDir, [StringComparison]::OrdinalIgnoreCase)) {
    $KnownInstallDirs += $LegacyInstallDir
  }
}
$DownloadBase = if ($env:PRINTERMS_DOWNLOAD_BASE) { $env:PRINTERMS_DOWNLOAD_BASE.TrimEnd('/') } else { 'https://github.com/PrinterMS/printerms-agent/releases/latest/download' }
$ServerUrl    = if ($env:DCA_SERVER_URL) { $env:DCA_SERVER_URL } else { 'https://api.printerms.com' }
$InstallTicket = $env:DCA_INSTALL_TICKET
# A private invitation is the complete first-install credential. An enrollment code left in the
# administrator's PowerShell environment by an older PrinterMS command must never make a new
# invitation bypass the visible approval-code flow.
$EnrollCode   = Get-EffectiveLegacyEnrollmentCode $InstallTicket $env:DCA_ENROLLMENT_CODE
$Action       = if ($env:PRINTERMS_ACTION) { $env:PRINTERMS_ACTION } else { 'install' }
$WindowsTrustMode = if ($env:PRINTERMS_WINDOWS_TRUST_MODE) { $env:PRINTERMS_WINDOWS_TRUST_MODE.ToLowerInvariant() } else { '' }
$SignerIdentityEku = $env:PRINTERMS_WINDOWS_SIGNER_IDENTITY_EKU
$ChecksumsSha256 = $env:PRINTERMS_CHECKSUMS_SHA256
$RequestedCidrsText = $env:DCA_CIDRS
$RequestedUpdateModeText = $env:DCA_UPDATE_MODE

function Log($m) { Write-Host "[printerms] $m" }
function Die($m) { throw "[printerms] ERROR: $m" }

# ConvertTo-ScanRangeList validates DCA_CIDRS with the agent's rules: an IPv4 address or an IPv4 CIDR
# /16../32, never 0.x.x.x, 127.x.x.x, 224.0.0.0/4 or 255.255.255.255, at most 64 distinct items. It
# returns the canonical items (a CIDR aligned to its network address); the agent re-validates them.
function ConvertTo-ScanRangeList([string]$Text) {
  $ranges = New-Object 'System.Collections.Generic.List[string]'
  if ([string]::IsNullOrWhiteSpace($Text)) { return ,$ranges.ToArray() }
  $example = (Get-InstallerMessage 'RangeExample')
  if ($Text.Length -gt 2048) { Die (Get-InstallerMessage 'RangeLimit' @($example)) }
  $rangePattern = '^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})(?:/([1-9][0-9]?))?\z'
  foreach ($rawItem in $Text.Split(',')) {
    $item = $rawItem.Trim()
    if (-not $item) { continue }
    if ($item -notmatch $rangePattern) {
      Die (Get-InstallerMessage 'RangeInvalid' @($item, $example))
    }
    $octets = @([int]$Matches[1], [int]$Matches[2], [int]$Matches[3], [int]$Matches[4])
    $prefixText = $Matches[5]
    foreach ($octet in $octets) {
      if ($octet -gt 255) { Die (Get-InstallerMessage 'RangeInvalid' @($item, $example)) }
    }
    $suffix = ''
    if ($prefixText) {
      $bits = [int]$prefixText
      if ($bits -lt 16 -or $bits -gt 32) { Die (Get-InstallerMessage 'RangeBounds' @($item, $example)) }
      $masked = @(foreach ($index in 0..3) {
        $octetBits = [Math]::Max(0, [Math]::Min(8, $bits - 8 * $index))
        $octets[$index] -band (256 - [int][Math]::Pow(2, 8 - $octetBits))
      })
      $octets = $masked
      $suffix = "/$bits"
    }
    $address = $octets -join '.'
    if ($octets[0] -eq 0 -or $octets[0] -eq 127 -or ($octets[0] -ge 224 -and $octets[0] -le 239) -or
        $address -eq '255.255.255.255') {
      Die (Get-InstallerMessage 'RangeForbidden' @($item, $example))
    }
    $canonical = $address + $suffix
    if (-not $ranges.Contains($canonical)) {
      $ranges.Add($canonical)
      if ($ranges.Count -gt 64) { Die (Get-InstallerMessage 'RangeLimit' @($example)) }
    }
  }
  return ,$ranges.ToArray()
}

# ConvertTo-UpdateMode validates DCA_UPDATE_MODE and returns the mode agent.json names explicitly:
# automatic (the default when it is empty: the agent follows the organization or network setting in
# PrinterMS), or one of the local restrictions IT chooses on purpose, approval or managed. Letter
# case and surrounding spaces are ignored; any other value stops the installer.
function ConvertTo-UpdateMode([string]$Text) {
  if ([string]::IsNullOrWhiteSpace($Text)) { return 'automatic' }
  $mode = $Text.Trim().ToLowerInvariant()
  if (@('approval', 'automatic', 'managed') -cnotcontains $mode) { Die (Get-InstallerMessage 'UpdateModeInvalid' @($Text)) }
  return $mode
}

# Must be elevated to install a service.
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { Die (Get-InstallerMessage 'RunThisInAnElevatedPowerShellRunAsAdministrator') }

function Stop-AgentService([string]$Name = $ServiceName) {
  $service = Get-Service -Name $Name -ErrorAction SilentlyContinue
  if (-not $service) { return }
  try {
    if ($service.Status -ne 'Stopped') {
      Stop-Service -Name $Name -Force -ErrorAction Stop
      $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(20))
    }
  }
  catch {
    # A legacy service may not answer the modern stop protocol. Disable automatic recovery before
    # terminating the exact SCM-owned process so Windows cannot restart it during removal.
    sc.exe failure $Name reset= 0 actions= "" | Out-Null
    $serviceRecord = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'" -ErrorAction SilentlyContinue
    if ($serviceRecord -and [int]$serviceRecord.ProcessId -gt 0) {
      Stop-Process -Id ([int]$serviceRecord.ProcessId) -Force -ErrorAction Stop
    }
  }
  finally {
    $service.Dispose()
  }

  $deadline = [DateTime]::UtcNow.AddSeconds(20)
  do {
    $remaining = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $remaining -or $remaining.Status -eq 'Stopped') {
      if ($remaining) { $remaining.Dispose() }
      return
    }
    $remaining.Dispose()
    Start-Sleep -Milliseconds 250
  } while ([DateTime]::UtcNow -lt $deadline)
  Die (Get-InstallerMessage 'TheWindowsService0CouldNotBeStopped' @($Name))
}

function Remove-AgentService([string]$Name) {
  Stop-AgentService $Name
  $registeredService = Get-Service -Name $Name -ErrorAction SilentlyContinue
  if (-not $registeredService) { return }
  $registeredService.Dispose()

  sc.exe delete $Name | Out-Null
  if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1060) {
    Die (Get-InstallerMessage 'WindowsRejectedRemovalOfService0ScExeExit1' @($Name, $LASTEXITCODE))
  }

  $deadline = [DateTime]::UtcNow.AddSeconds(20)
  while ([DateTime]::UtcNow -lt $deadline) {
    $remaining = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $remaining) { return }
    $remaining.Dispose()
    Start-Sleep -Milliseconds 250
  }
  Die (Get-InstallerMessage 'WindowsService0IsStillPendingDeletionCloseServicesOr' @($Name))
}

function Remove-AgentServices {
  foreach ($name in @($ServiceName, $HelperServiceName, $UpdateHelperServiceName)) {
    Remove-AgentService $name
  }
}

function Write-AgentConfig($Path, $Value) {
  $directory = Split-Path -Parent $Path
  $temporaryPath = Join-Path $directory ('.agent-' + [Guid]::NewGuid().ToString('N') + '.json')
  try {
    # WriteAllText emits UTF-8 without the BOM that Windows PowerShell 5.1's Set-Content adds.
    [System.IO.File]::WriteAllText($temporaryPath, ($Value | ConvertTo-Json -Depth 20))
    # The config can contain an enrollment credential and SNMP secrets. Protect the temporary file
    # before its same-directory replacement so there is no permissive-ACL exposure window.
    icacls $temporaryPath /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw (Get-InstallerMessage 'CouldNotRestrictACLsOn' @($temporaryPath)) }
    Move-Item -LiteralPath $temporaryPath -Destination $Path -Force
  }
  finally {
    Remove-Item -LiteralPath $temporaryPath -Force -ErrorAction SilentlyContinue
  }
}

function Remove-AgentPath([string]$Path, [string]$Description) {
  if (-not (Test-Path -LiteralPath $Path)) { return }
  Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
  if (Test-Path -LiteralPath $Path) { Die (Get-InstallerMessage '0RemainsAt1' @($Description, $Path)) }
}

if ($Action -eq 'uninstall') {
  Die (Get-InstallerMessage 'UninstallDisabled')
}
if ($Action -ne 'install') { Die (Get-InstallerMessage 'UnknownPRINTERMSACTION0' @($Action)) }

# The agent targets Windows 10 / Server 2016+ and does not start on older releases (7, 8, 8.1,
# Server 2008 R2, 2012). Windows PowerShell reports 6.x there, so refuse before any download.
$osVersion = [Environment]::OSVersion.Version
if ($osVersion.Major -lt 10) { Die (Get-InstallerMessage 'WindowsVersion0IsNotSupported' @($osVersion.ToString())) }

# The native Setup owns update, recovery, and orphan-state transactions. This compatibility script
# may create a brand-new installation only; it must refuse every existing footprint before download,
# activation, service stop, or filesystem mutation.
function Assert-CleanLegacyInstallHost {
  $existingServiceNames = @()
  foreach ($name in @($ServiceName, $HelperServiceName, $UpdateHelperServiceName)) {
    try {
      $existingService = Get-CimInstance -ClassName Win32_Service -Filter "Name='$name'" -ErrorAction Stop
    }
    catch {
      Die (Get-InstallerMessage 'TheExistingWindowsServiceStateCouldNotBeInspectedSafely' @($($_.Exception.Message)))
    }
    if ($existingService) { $existingServiceNames += $name }
  }

  $existingPaths = @()
  foreach ($path in @($KnownInstallDirs + @($DataDir, $UpdateRoot, $InstallerRoot))) {
    try {
      if (Test-Path -LiteralPath $path -ErrorAction Stop) { $existingPaths += $path }
    }
    catch {
      Die (Get-InstallerMessage 'TheExistingPrinterMSPathStateCouldNotBeInspectedSafely' @($($_.Exception.Message)))
    }
  }
  if ($existingServiceNames.Count -gt 0 -or $existingPaths.Count -gt 0) {
    Die (Get-InstallerMessage 'CleanInstallRequired')
  }
}
Assert-CleanLegacyInstallHost

# Only x64 is shipped for Windows. ARM64 Windows runs it via the built-in x64 emulation. A 32-bit
# PowerShell on a 64-bit OS would resolve $env:ProgramFiles to "Program Files (x86)" — require the
# native shell instead of installing into the wrong place.
if (-not [Environment]::Is64BitOperatingSystem) { Die (Get-InstallerMessage '64BitWindowsIsRequiredOnlyX64BuildsAreShipped') }
if (-not [Environment]::Is64BitProcess) { Die (Get-InstallerMessage 'ThisIsA32BitPowerShellOpenTheRegular64') }
if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { Log (Get-InstallerMessage 'ARM64WindowsDetectedTheX64AgentRunsViaWindowsX64') }
$downloadUri = $null
if (-not [Uri]::TryCreate($DownloadBase, [UriKind]::Absolute, [ref]$downloadUri) -or
    $downloadUri.Scheme -ne 'https' -or $downloadUri.UserInfo -or $downloadUri.Query -or $downloadUri.Fragment) {
  Die (Get-InstallerMessage 'PRINTERMSDOWNLOADBASEMustBeAnAbsoluteHTTPSURLWithout')
}
if ($WindowsTrustMode -notin @('authenticode', 'sha256')) {
  Die (Get-InstallerMessage 'PRINTERMSWINDOWSTRUSTMODEMustBeAuthenticodeOrSha256Copy')
}
if ($WindowsTrustMode -eq 'authenticode' -and
    (-not $SignerIdentityEku -or $SignerIdentityEku -notmatch '^1\.3\.6\.1\.4\.1\.311\.97\.(?:[0-9]+\.)*[0-9]+$')) {
  Die (Get-InstallerMessage 'PRINTERMSWINDOWSSIGNERIDENTITYEKUIsMissingOrInvalidCopy')
}
if (-not $ChecksumsSha256 -or $ChecksumsSha256 -notmatch '^[a-fA-F0-9]{64}$') {
  Die (Get-InstallerMessage 'PRINTERMSCHECKSUMSSHA256IsMissingOrInvalidCopyAFresh')
}
# Requested scan ranges are validated before download or any change. They are written to both the
# activation config (sent to the approver with the code request) and the installed agent.json.
$RequestedCidrs = ConvertTo-ScanRangeList $RequestedCidrsText
if ($RequestedCidrs.Count -gt 0) { Log (Get-InstallerMessage 'RequestedRanges' @(($RequestedCidrs -join ', '))) }
# The update mode is validated before download too, and written to both configs explicitly.
$UpdateMode = ConvertTo-UpdateMode $RequestedUpdateModeText
switch -CaseSensitive ($UpdateMode) {
  'automatic' { Log (Get-InstallerMessage 'UpdateModeAutomatic') }
  'approval' { Log (Get-InstallerMessage 'UpdateModeApproval') }
  'managed' { Log (Get-InstallerMessage 'UpdateModeManaged') }
}
$serverUri = $null
if (-not [Uri]::TryCreate($ServerUrl, [UriKind]::Absolute, [ref]$serverUri) -or
    -not (($serverUri.Scheme -eq 'https') -or ($serverUri.Scheme -eq 'http' -and $serverUri.IsLoopback)) -or
    -not $serverUri.Host -or $serverUri.UserInfo -or
    $serverUri.Query -or $serverUri.Fragment) {
  Die (Get-InstallerMessage 'DCASERVERURLMustUseHTTPSExceptThatHTTPIs')
}

function Get-EnhancedKeyUsageOids($Certificate) {
  $extension = $Certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' } | Select-Object -First 1
  if (-not $extension) { return @() }
  $parsed = [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($extension, $extension.Critical)
  return @($parsed.EnhancedKeyUsages | ForEach-Object { $_.Value })
}

function Verify-AgentAuthenticode($Path) {
  Log (Get-InstallerMessage 'VerifyingAuthenticodePublisherAndTimestamp')
  $signature = Get-AuthenticodeSignature -FilePath $Path
  if ($signature.Status -ne [Management.Automation.SignatureStatus]::Valid) {
    Die (Get-InstallerMessage 'WindowsRejectedTheAuthenticodeSignature01' @($($signature.Status), $($signature.StatusMessage)))
  }
  if (-not $signature.SignerCertificate) { Die (Get-InstallerMessage 'TheAuthenticodeSignerCertificateIsMissing') }
  if (-not $signature.TimeStamperCertificate) { Die (Get-InstallerMessage 'TheAuthenticodeSignatureHasNoTrustedTimestamp') }

  $ekus = Get-EnhancedKeyUsageOids $signature.SignerCertificate
  if ($ekus -notcontains '1.3.6.1.5.5.7.3.3') { Die (Get-InstallerMessage 'TheSignerCertificateIsNotValidForCodeSigning') }
  if ($ekus -notcontains $SignerIdentityEku) { Die (Get-InstallerMessage 'TheBinaryWasNotSignedByTheConfiguredPrinterMSIdentity') }
}

function Verify-AgentBinary($Path) {
  if ($WindowsTrustMode -eq 'authenticode') {
    Verify-AgentAuthenticode $Path
  } else {
    Log (Get-InstallerMessage 'UsingExactSHA256PinnedWindowsArtifactModePublisherCertificate')
  }

  $versionInfo = [Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
  if ($versionInfo.ProductName -ne 'PrinterMS Data Collection Agent' -or
      $versionInfo.OriginalFilename -ne 'printerms-agent.exe') {
    Die (Get-InstallerMessage 'TheVerifiedBinaryHasUnexpectedProductMetadata')
  }

  if ($WindowsTrustMode -eq 'sha256') {
    # Remove only the downloaded file's Internet Zone marker, and only after the immutable release,
    # checksums manifest, archive hash, and PE identity have all been verified. This does not alter
    # Defender, Smart App Control, AppLocker, WDAC, or the machine's execution policy.
    Unblock-File -LiteralPath $Path
  }

  $versionOutput = (& $Path --version | Out-String).Trim()
  if ($LASTEXITCODE -ne 0 -or $versionOutput -notmatch '^v?[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$') {
    Die (Get-InstallerMessage 'TheVerifiedAgentBinaryFailedItsVersionSmokeTest')
  }
  Log (Get-InstallerMessage 'ArtifactIdentityAndStartupVerifiedVersion0' @($versionOutput))
}

function Resolve-ManagedDataDir($Path) {
  if (-not $Path -or $Path -match '[\r\n]' -or -not [IO.Path]::IsPathRooted($Path)) {
    Die (Get-InstallerMessage 'ConfiguredDataDirMustBeASingleLineAbsolutePath' @($Path))
  }
  try { $full = [IO.Path]::GetFullPath($Path).TrimEnd('\') } catch { Die (Get-InstallerMessage 'ConfiguredDataDirIsInvalid0' @($Path)) }
  $root = [IO.Path]::GetPathRoot($full).TrimEnd('\')
  if (-not $full -or $full.Equals($root, [StringComparison]::OrdinalIgnoreCase)) {
    Die (Get-InstallerMessage 'ConfiguredDataDirCannotBeADriveRoot0' @($Path))
  }

  $blockedExact = @($env:SystemRoot, $env:ProgramData, $env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ }
  foreach ($blocked in $blockedExact) {
    $canonicalBlocked = [IO.Path]::GetFullPath($blocked).TrimEnd('\')
    if ($full.Equals($canonicalBlocked, [StringComparison]::OrdinalIgnoreCase)) {
      Die (Get-InstallerMessage 'ConfiguredDataDirIsNotADedicatedStateDirectory0' @($full))
    }
  }
  # Never rewrite ACLs anywhere inside the OS or application-binary trees. A dedicated child under
  # ProgramData is supported; that is the default and the intended location for custom state too.
  $blockedTrees = @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ }
  foreach ($blocked in $blockedTrees) {
    $canonicalBlocked = [IO.Path]::GetFullPath($blocked).TrimEnd('\')
    if ($full.StartsWith($canonicalBlocked + '\', [StringComparison]::OrdinalIgnoreCase)) {
      Die (Get-InstallerMessage 'ConfiguredDataDirIsInsideAProtectedSystemTree0' @($full))
    }
  }
  return $full
}

function Get-AgentServiceSid {
  try {
    $account = [Security.Principal.NTAccount]::new("NT SERVICE\$ServiceName")
    return $account.Translate([Security.Principal.SecurityIdentifier]).Value
  } catch {
    Die (Get-InstallerMessage 'CouldNotResolveTheWindowsServiceSIDFor0' @($ServiceName))
  }
}

function Set-AgentAcl($StateDir, $ServiceSid) {
  $stateGrant = "*$ServiceSid`:(OI)(CI)F"
  $installGrant = "*$ServiceSid`:(OI)(CI)RX"
  $configGrant = "*$ServiceSid`:R"
  icacls $StateDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' $stateGrant | Out-Null
  if ($LASTEXITCODE -ne 0) { Die (Get-InstallerMessage 'CouldNotRestrictACLsOn0' @($StateDir)) }
  icacls $InstallDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' $installGrant | Out-Null
  if ($LASTEXITCODE -ne 0) { Die (Get-InstallerMessage 'CouldNotRestrictACLsOn0' @($InstallDir)) }
  icacls $ConfigPath /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' $configGrant | Out-Null
  if ($LASTEXITCODE -ne 0) { Die (Get-InstallerMessage 'CouldNotRestrictACLsOn0' @($ConfigPath)) }
}

function Set-AgentUpdateAcl {
  New-Item -ItemType Directory -Force -Path $UpdateRoot | Out-Null
  icacls $UpdateRoot /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
  if ($LASTEXITCODE -ne 0) { Die (Get-InstallerMessage 'CouldNotRestrictACLsOn0' @($UpdateRoot)) }
}

function Configure-AgentCollector {
  # The collector gets a virtual per-service identity, not LocalSystem.
  sc.exe config $ServiceName obj= "NT SERVICE\$ServiceName" | Out-Null
  if ($LASTEXITCODE -ne 0) { Die (Get-InstallerMessage 'CouldNotMoveTheCollectorServiceOffLocalSystem') }
  sc.exe sidtype $ServiceName unrestricted | Out-Null
  if ($LASTEXITCODE -ne 0) { Die (Get-InstallerMessage 'CouldNotEnableTheCollectorServiceSID') }
}

function Configure-PrivilegedAgentService($Name, $DisplayName, $ModeArgument) {
  $command = "`"$BinPath`" --config `"$ConfigPath`" $ModeArgument"
  $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'"

  # Structured CIM parameters preserve quoted Program Files paths under Windows PowerShell 5.1.
  # Native sc.exe argument serialization can strip those quotes and register an invalid command.
  if ($service) {
    $result = Invoke-CimMethod -InputObject $service -MethodName Change -Arguments @{
      DisplayName = $DisplayName
      PathName = $command
      StartMode = 'Manual'
      DesktopInteract = $false
      StartName = 'LocalSystem'
      StartPassword = ''
    }
  } else {
    $result = Invoke-CimMethod -ClassName Win32_Service -MethodName Create -Arguments @{
      Name = $Name
      DisplayName = $DisplayName
      PathName = $command
      ServiceType = [byte]16
      ErrorControl = [byte]1
      StartMode = 'Manual'
      DesktopInteract = $false
      StartName = 'LocalSystem'
      StartPassword = ''
    }
  }
  if ($result.ReturnValue -ne 0) {
    Die (Get-InstallerMessage 'CouldNotConfigure0Win32ServiceReturnCode1' @($DisplayName, $($result.ReturnValue)))
  }
}

function Configure-AgentHelper($ServiceSid) {
  # The collector can start exactly one protected manual helper; it cannot reconfigure/delete it.
  Configure-PrivilegedAgentService $HelperServiceName 'PrinterMS privileged decommission helper' '--privileged-decommission-helper'

  # Protected DACL: SYSTEM/Administrators retain full control; the collector SID receives only RP
  # (SERVICE_START). It cannot query configuration, stop, delete, or replace the helper command.
  $helperSddl = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;RP;;;$ServiceSid)"
  sc.exe sdset $HelperServiceName $helperSddl | Out-Null
  if ($LASTEXITCODE -ne 0) { Die (Get-InstallerMessage 'CouldNotRestrictThePrivilegedHelperServiceDACL') }
}

function Configure-AgentUpdateHelper($ServiceSid) {
  # Executable replacement is isolated in a separate demand-start LocalSystem service. The
  # collector receives SERVICE_START only and cannot alter its command, ACL, or SYSTEM-only staging.
  Configure-PrivilegedAgentService $UpdateHelperServiceName 'PrinterMS privileged signed-update helper' '--privileged-update-helper'

  $helperSddl = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;RP;;;$ServiceSid)"
  sc.exe sdset $UpdateHelperServiceName $helperSddl | Out-Null
  if ($LASTEXITCODE -ne 0) { Die (Get-InstallerMessage 'CouldNotRestrictThePrivilegedSignedUpdateHelperDACL') }
}

function Test-AgentTokenPresent($Path) {
  try {
    $tokenFile = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    return (-not $tokenFile.PSIsContainer) -and
      (($tokenFile.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) -and
      $tokenFile.Length -gt 0 -and $tokenFile.Length -le 4096
  }
  catch { return $false }
}

function Read-AgentDeviceToken($Path) {
  # The device token file holds the plaintext token or, once a later agent release protects it, the
  # machine-scope DPAPI form 'dpapi:v1:<base64>'. Return the plaintext token for either form, or $null
  # when the file is missing, unsafe, malformed, or protects something that is not a device token.
  # The protected blob itself is never returned or logged.
  try {
    $tokenFile = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($tokenFile.PSIsContainer -or
      (($tokenFile.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) -or
      $tokenFile.Length -le 0 -or $tokenFile.Length -gt 4096) { return $null }
    $tokenBytes = [IO.File]::ReadAllBytes($tokenFile.FullName)
    if ($tokenBytes.Length -le 0 -or $tokenBytes.Length -gt 4096) { return $null }
    $tokenText = [Text.Encoding]::UTF8.GetString($tokenBytes).Trim()
    if ($tokenText.StartsWith('dpapi:', [StringComparison]::Ordinal)) {
      if (-not $tokenText.StartsWith('dpapi:v1:', [StringComparison]::Ordinal)) { return $null }
      if (-not ('System.Security.Cryptography.ProtectedData' -as [type])) {
        try { Add-Type -AssemblyName System.Security -ErrorAction Stop }
        catch { Add-Type -AssemblyName System.Security.Cryptography.ProtectedData -ErrorAction Stop }
      }
      $protectedToken = [Convert]::FromBase64String($tokenText.Substring('dpapi:v1:'.Length))
      if ($protectedToken.Length -eq 0) { return $null }
      $plainToken = [Security.Cryptography.ProtectedData]::Unprotect(
        $protectedToken, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine)
      try { $tokenText = [Text.Encoding]::UTF8.GetString($plainToken).Trim() }
      finally { [Array]::Clear($plainToken, 0, $plainToken.Length) }
    }
    if ($tokenText -cnotmatch '^dca_live_[A-Za-z0-9_-]{43}$') { return $null }
    return $tokenText
  }
  catch { return $null }
}

function Test-AgentTokenReadable($Path) {
  # A usable device token in either stored form, not only a marker file: proves that activation or
  # enrollment really produced an identity. Get-AgentInstallMode keeps the presence test on purpose,
  # because a stale or malformed marker still belongs to an existing installation.
  return $null -ne (Read-AgentDeviceToken $Path)
}

function Test-AgentTokenPathProvenAbsent($Path) {
  try {
    [void](Get-Item -LiteralPath $Path -Force -ErrorAction Stop)
    return $false
  }
  catch [Management.Automation.ItemNotFoundException] { return $true }
  catch { return $false }
}

function Get-AgentInstallMode($InvitationTicket, $ExistingTokenPath, $LegacyEnrollmentCode) {
  # A private invitation always represents a new PrinterMS agent. It must take precedence over any
  # token left by a deleted or otherwise orphaned installation. A command without a fresh credential
  # is the manual update path and deliberately keeps an existing device identity. A clean host
  # without any credential is a public download that activates with a code.
  if (-not [string]::IsNullOrWhiteSpace($InvitationTicket)) { return 'fresh-invitation' }
  if (Test-AgentTokenPresent $ExistingTokenPath) { return 'upgrade' }
  if (-not [string]::IsNullOrWhiteSpace($LegacyEnrollmentCode)) { return 'enroll' }
  return 'fresh-public'
}

function New-AgentConfigValue($ConfiguredDataDir, $LegacyEnrollmentCode, $InvitationTicket) {
  $value = [ordered]@{
    server_url          = $ServerUrl
    enrollment_code     = $LegacyEnrollmentCode
    installation_ticket = $InvitationTicket
    data_dir            = $ConfiguredDataDir
  }
  if ($RequestedCidrs.Count -gt 0) { $value['cidrs'] = @($RequestedCidrs) }
  $value['updates'] = [ordered]@{ mode = $UpdateMode }
  $value['snmp'] = [ordered]@{ communities = @('public'); timeout_seconds = 2; retries = 1 }
  $value['discovery'] = [ordered]@{ concurrency = 64; max_hosts = 8192 }
  return $value
}

function Invoke-AgentUsingOnlyConfig($BinaryPath, $AgentConfigPath, [string[]]$AgentArguments) {
  # The copied command intentionally supplies DCA_* variables to this installer process. Do not let
  # unrelated variables left in an administrator's shell override the isolated activation config or
  # redirect the token back into an old data directory.
  $overrideNames = @('DCA_SERVER_URL', 'DCA_ENROLLMENT_CODE', 'DCA_INSTALL_TICKET', 'DCA_DATA_DIR', 'DCA_TIMEZONE', 'DCA_RUNTIME_MODE', 'DCA_UPDATE_MODE', 'DCA_CIDRS')
  $savedOverrides = @{}
  try {
    foreach ($name in $overrideNames) {
      $path = "Env:$name"
      if (Test-Path $path) { $savedOverrides[$name] = (Get-Item $path).Value }
      Remove-Item $path -ErrorAction SilentlyContinue
    }
    & $BinaryPath --config $AgentConfigPath @AgentArguments | Out-Host
    return $LASTEXITCODE
  }
  finally {
    foreach ($name in $overrideNames) {
      $path = "Env:$name"
      if ($savedOverrides.ContainsKey($name)) { Set-Item -Path $path -Value $savedOverrides[$name] }
      else { Remove-Item $path -ErrorAction SilentlyContinue }
    }
  }
}

function Write-AgentFailureContext($StateDir) {
  try {
    $record = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'" -ErrorAction Stop
    if ($record) {
      Log (Get-InstallerMessage 'ServiceDiagnostics' @($record.State, $record.ExitCode, $record.ServiceSpecificExitCode, $record.ProcessId, $record.StartName))
    }
  }
  catch {
    Log (Get-InstallerMessage 'ServiceDiagnosticsCouldNotBeRead0' @($($_.Exception.Message)))
  }

  $logPath = Join-Path $StateDir 'agent.log'
  if (-not (Test-Path -LiteralPath $logPath -PathType Leaf)) {
    Log (Get-InstallerMessage 'NoAgentLogWasCreatedAt0CheckWindowsSecurity' @($logPath))
    return
  }
  Log (Get-InstallerMessage 'LastAgentLogEntriesFrom0' @($logPath))
  try {
    Get-Content -LiteralPath $logPath -Tail 12 -ErrorAction Stop | ForEach-Object {
      Write-Host "[agent.log] $_"
    }
  }
  catch {
    Log (Get-InstallerMessage 'TheAgentLogCouldNotBeRead0' @($($_.Exception.Message)))
  }
}

function Remove-StaleAuthenticatedHeartbeatMarker($StateDir) {
  $heartbeatPath = Join-Path $StateDir 'last_authenticated_heartbeat'
  $existingMarker = $null
  try { $existingMarker = Get-Item -LiteralPath $heartbeatPath -Force -ErrorAction Stop }
  catch [Management.Automation.ItemNotFoundException] { }
  catch { Die (Get-InstallerMessage 'ThePreviousAuthenticatedHeartbeatMarkerCouldNotBeInspected0' @($($_.Exception.Message))) }
  if ($existingMarker) {
    if ($existingMarker.PSIsContainer -or
        (($existingMarker.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {
      Die (Get-InstallerMessage 'ThePreviousAuthenticatedHeartbeatMarkerIsNotARegularFile' @($heartbeatPath))
    }
    try { Remove-Item -LiteralPath $heartbeatPath -Force -ErrorAction Stop }
    catch { Die (Get-InstallerMessage 'ThePreviousAuthenticatedHeartbeatMarkerCouldNotBeRemoved0' @($($_.Exception.Message))) }
  }
  $remainingMarker = $null
  try { $remainingMarker = Get-Item -LiteralPath $heartbeatPath -Force -ErrorAction Stop }
  catch [Management.Automation.ItemNotFoundException] { }
  catch { Die (Get-InstallerMessage 'TheAbsenceOfThePreviousAuthenticatedHeartbeatMarkerCouldNot' @($($_.Exception.Message))) }
  if ($remainingMarker) { Die (Get-InstallerMessage 'ThePreviousAuthenticatedHeartbeatMarkerStillExists0' @($heartbeatPath)) }
  return [DateTimeOffset]::UtcNow
}

function Test-FreshAuthenticatedHeartbeatMarker($Path, [DateTimeOffset]$NotBefore) {
  try {
    $marker = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($marker.PSIsContainer -or
        (($marker.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) -or
        $marker.Length -le 0 -or $marker.Length -gt 128) {
      return $false
    }
    $proofText = [IO.File]::ReadAllText($marker.FullName).Trim()
    if ($proofText -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$') { return $false }
    $proofTime = [DateTimeOffset]::MinValue
    $styles = [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
    if (-not [DateTimeOffset]::TryParse($proofText, [Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$proofTime)) {
      return $false
    }
    $now = [DateTimeOffset]::UtcNow
    if ($proofTime -lt $NotBefore -or $proofTime -gt $now.AddMinutes(1)) { return $false }
    $markerLastWriteTime = [DateTimeOffset]$marker.LastWriteTimeUtc
    if ($markerLastWriteTime -lt $NotBefore) { return $false }

    # Re-read metadata after content parsing so a marker swapped to a reparse point is never accepted.
    $verifiedMarker = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    return (-not $verifiedMarker.PSIsContainer) -and
      (($verifiedMarker.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) -and
      $verifiedMarker.Length -eq $marker.Length -and
      $verifiedMarker.LastWriteTimeUtc -eq $marker.LastWriteTimeUtc
  }
  catch { return $false }
}

function Get-StartedAgentServiceProcessId($StateDir) {
  $deadline = [DateTime]::UtcNow.AddSeconds(20)
  while ([DateTime]::UtcNow -lt $deadline) {
    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
    if (-not $service) { Die (Get-InstallerMessage 'The0ServiceDisappearedDuringStartup' @($ServiceName)) }
    $observedProcessId = [int]$service.ProcessId
    if ($service.State -eq 'Stopped') {
      Write-AgentFailureContext $StateDir
      Die (Get-InstallerMessage 'The0ServiceStoppedBeforeItsStartupProcessCouldBe' @($ServiceName))
    }
    if ($service.State -eq 'Running' -and $observedProcessId -gt 0) {
      return $observedProcessId
    }
    Start-Sleep -Milliseconds 250
  }
  Write-AgentFailureContext $StateDir
  Die (Get-InstallerMessage 'The0ServiceDidNotExposeARunningProcessID' @($ServiceName))
}

function Wait-AgentReady($StateDir, [DateTimeOffset]$HeartbeatNotBefore, [int]$ExpectedProcessId) {
  if ($ExpectedProcessId -le 0) { Die (Get-InstallerMessage 'ServiceHealthCannotBeProvenWithoutTheStartedProcessID') }
  $tokenPath = Join-Path $StateDir 'device_token'
  $heartbeatPath = Join-Path $StateDir 'last_authenticated_heartbeat'
  $deadline = [DateTime]::UtcNow.AddSeconds(75)
  $healthySince = $null
  Log (Get-InstallerMessage 'WaitingForServiceStartupAndPrinterMSEnrollment')

  while ([DateTime]::UtcNow -lt $deadline) {
    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
    if (-not $service) { Die (Get-InstallerMessage 'The0ServiceDisappearedDuringStartup' @($ServiceName)) }
    $observedProcessId = [int]$service.ProcessId
    if ($service.State -eq 'Stopped') {
      Write-AgentFailureContext $StateDir
      Die (Get-InstallerMessage 'The0ServiceStoppedBeforeItsAuthenticatedHeartbeat' @($ServiceName))
    }
    if ($observedProcessId -ne 0 -and $observedProcessId -ne $ExpectedProcessId) {
      Write-AgentFailureContext $StateDir
      Die (Get-InstallerMessage 'The0ProcessChangedBeforeHealthWasProvenExpectedPID' @($ServiceName, $ExpectedProcessId, $observedProcessId))
    }

    $tokenReady = Test-AgentTokenReadable $tokenPath
    $heartbeatReady = Test-FreshAuthenticatedHeartbeatMarker $heartbeatPath $HeartbeatNotBefore
    $expectedProcessRunning = $service.State -eq 'Running' -and $observedProcessId -eq $ExpectedProcessId
    if ($expectedProcessRunning -and $tokenReady -and $heartbeatReady) {
      if ($null -eq $healthySince) { $healthySince = [DateTime]::UtcNow }
      if (([DateTime]::UtcNow - $healthySince).TotalSeconds -ge 3) {
        Log (Get-InstallerMessage 'ServiceStartupAndPrinterMSEnrollmentConfirmed')
        return
      }
    } else {
      $healthySince = $null
    }
    Start-Sleep -Milliseconds 500
  }

  Write-AgentFailureContext $StateDir
  if (-not (Test-AgentTokenReadable $tokenPath)) {
    Die (Get-InstallerMessage 'TheServiceIsInstalledButDidNotEnrollWithin75')
  }
  if (-not (Test-FreshAuthenticatedHeartbeatMarker $heartbeatPath $HeartbeatNotBefore)) {
    Die (Get-InstallerMessage 'TheNewlyApprovedServiceDidNotCompleteAnAuthenticatedPrinterMS')
  }
  Die (Get-InstallerMessage 'TheServiceDidNotRemainHealthyAfterItsAuthenticatedHeartbeat')
}

$Archive  = 'printerms-agent_windows_amd64.zip'
$Url      = "$DownloadBase/$Archive"
$SumsUrl  = "$DownloadBase/checksums.txt"
$Tmp      = Join-Path $env:TEMP ("printerms-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $Tmp | Out-Null
$InstallationMutationStarted = $false
$InstallationHealthy = $false
$PreserveWorkspace = $false
$RuntimeDataDir = $DataDir
$TokenPath = Join-Path $RuntimeDataDir 'device_token'
$InstallMode = 'enroll'
$FreshInvitationApproved = $false
$FreshActivation = $false
$StagedTokenPath = $null
$activationDataDir = $null
try {
  Log (Get-InstallerMessage 'Downloading0' @($Archive))
  Invoke-WebRequest -Uri $Url -OutFile (Join-Path $Tmp $Archive) -UseBasicParsing

  Log (Get-InstallerMessage 'VerifyingChecksum')
  $sumsFile = Join-Path $Tmp 'checksums.txt'
  Invoke-WebRequest -Uri $SumsUrl -OutFile $sumsFile -UseBasicParsing
  $actualSumsHash = (Get-FileHash -Algorithm SHA256 -Path $sumsFile).Hash.ToLowerInvariant()
  if ($ChecksumsSha256.ToLowerInvariant() -ne $actualSumsHash) {
    Die (Get-InstallerMessage 'ChecksumsTxtSHA256MismatchExpected0Got1Aborting' @($ChecksumsSha256, $actualSumsHash))
  }
  $sumLine = Select-String -Path $sumsFile -Pattern ([regex]::Escape($Archive)) | Select-Object -First 1
  if (-not $sumLine) { Die (Get-InstallerMessage 'ChecksumFor0NotFoundInChecksumsTxt' @($Archive)) }
  $expected = ($sumLine.Line -split '\s+')[0]
  $actual = (Get-FileHash -Algorithm SHA256 -Path (Join-Path $Tmp $Archive)).Hash.ToLower()
  if ($expected.ToLower() -ne $actual) { Die (Get-InstallerMessage 'ChecksumMismatchExpected0Got1Aborting' @($expected, $actual)) }
  Log (Get-InstallerMessage 'ChecksumOK')

  Expand-Archive -Path (Join-Path $Tmp $Archive) -DestinationPath $Tmp -Force
  $src = Get-ChildItem -Path $Tmp -Recurse -Filter 'printerms-agent.exe' | Select-Object -First 1
  if (-not $src) { Die (Get-InstallerMessage 'BinaryNotFoundInArchive') }
  Verify-AgentBinary $src.FullName

  $RuntimeDataDir = Resolve-ManagedDataDir $RuntimeDataDir
  $TokenPath = Join-Path $RuntimeDataDir 'device_token'
  $InstallMode = Get-AgentInstallMode $InstallTicket $TokenPath $EnrollCode
  if ($InstallMode -eq 'upgrade') {
    Die (Get-InstallerMessage 'NativeUpdateRequired')
  }
  Log (Get-InstallerMessage 'InstallationModeSelected0' @($InstallMode))
  if ($EnrollCode -and $EnrollCode -notmatch '^[A-Z2-7]{32}$') {
    Die (Get-InstallerMessage 'DCAENROLLMENTCODEIsInvalidCopyAFreshInstallCommand')
  }
  $FreshActivation = $InstallMode -eq 'fresh-invitation' -or $InstallMode -eq 'fresh-public'
  if ($FreshActivation) {
    # Activate entirely inside the verified download workspace. This guarantees that a stale token,
    # outbox, config, or service from an old/deleted network cannot hide the new approval code or be
    # sent under the new agent identity. Nothing installed on the machine is changed until approval.
    $activationRoot = Join-Path $Tmp 'fresh-activation'
    $activationDataDir = Join-Path $activationRoot 'state'
    $activationConfigPath = Join-Path $activationRoot 'agent.json'
    New-Item -ItemType Directory -Force -Path $activationDataDir | Out-Null
    icacls $activationDataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { Die (Get-InstallerMessage 'CouldNotProtectTheTemporaryActivationStateDirectory') }
    Write-AgentConfig $activationConfigPath (New-AgentConfigValue $activationDataDir '' $InstallTicket)
    if ($InstallMode -eq 'fresh-invitation') {
      Log (Get-InstallerMessage 'AFreshInstallationInvitationWasSuppliedForThisCleanHost')
      Log (Get-InstallerMessage 'WaitingForApprovalFromATrustedPrinterMSSession')
    } else {
      Log (Get-InstallerMessage 'ActivationGuide')
      Log (Get-InstallerMessage 'ExpiredCodesAreRenewedAutomaticallyThisWindowKeepsWaitingUntil')
    }
    $activationExitCode = Invoke-AgentUsingOnlyConfig $src.FullName $activationConfigPath @('--activate')
    if ($activationExitCode -ne 0) { Die (Get-InstallerMessage 'AgentActivationFailedExit0' @($activationExitCode)) }
    $StagedTokenPath = Join-Path $activationDataDir 'device_token'
    if (-not (Test-AgentTokenReadable $StagedTokenPath)) {
      Die (Get-InstallerMessage 'ActivationReportedSuccessWithoutProducingADeviceTokenTheInstalled')
    }
    $FreshInvitationApproved = $true
  }

  # Approval can remain open for several minutes. Refuse any concurrent installer footprint before
  # making the first local change; this script never attempts to merge or roll back existing state.
  Assert-CleanLegacyInstallHost
  $InstallationMutationStarted = $true
  New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
  New-Item -ItemType Directory -Force -Path $RuntimeDataDir | Out-Null
  # Lock down the state immediately; Go's Unix-style 0600 mode does not enforce Windows ACLs.
  icacls $RuntimeDataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
  if ($LASTEXITCODE -ne 0) { Die (Get-InstallerMessage 'CouldNotRestrictACLsOn0' @($RuntimeDataDir)) }
  Copy-Item -Path $src.FullName -Destination $BinPath -Force

  if ($FreshActivation) {
    Log (Get-InstallerMessage 'WritingCleanConfigurationForTheApprovedActivationTo0' @($ConfigPath))
    # The short-lived ticket has already been consumed. Do not retain it in the durable config.
    Write-AgentConfig $ConfigPath (New-AgentConfigValue $RuntimeDataDir '' '')
    Copy-Item -LiteralPath $StagedTokenPath -Destination $TokenPath -Force
    if (-not (Test-AgentTokenReadable $TokenPath)) {
      Die (Get-InstallerMessage 'TheApprovedDeviceTokenCouldNotBeCommittedToThe')
    }
    icacls $ConfigPath /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
    if ($LASTEXITCODE -ne 0) { Die (Get-InstallerMessage 'CouldNotRestrictACLsOn0' @($ConfigPath)) }
  } else {
    Log (Get-InstallerMessage 'Writing0' @($ConfigPath))
    Write-AgentConfig $ConfigPath (New-AgentConfigValue $DataDir $EnrollCode $InstallTicket)
    # The config can hold SNMP credentials; no ordinary local user may read it.
    icacls $ConfigPath /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
    if ($LASTEXITCODE -ne 0) { Die (Get-InstallerMessage 'CouldNotRestrictACLsOn0' @($ConfigPath)) }
  }

  Log (Get-InstallerMessage 'InstallingTheWindowsService')
  & $BinPath --config $ConfigPath --service install
  if ($LASTEXITCODE -ne 0) { Die (Get-InstallerMessage 'ServiceInstallFailedExit0SeeOutputAboveCheck1' @($LASTEXITCODE, $ConfigPath, $RuntimeDataDir)) }
  Configure-AgentCollector
  $ServiceSid = Get-AgentServiceSid
  Configure-AgentHelper $ServiceSid
  Configure-AgentUpdateHelper $ServiceSid
  Set-AgentUpdateAcl
  # Apply the least-privilege ACLs before the collector can run.
  Set-AgentAcl $RuntimeDataDir $ServiceSid
  Log (Get-InstallerMessage 'StartingTheService')
  $HeartbeatNotBefore = Remove-StaleAuthenticatedHeartbeatMarker $RuntimeDataDir
  try { Start-Service -Name $ServiceName -ErrorAction Stop }
  catch { Die (Get-InstallerMessage 'The0ServiceCouldNotStart1Review2Agent' @($ServiceName, $($_.Exception.Message), $RuntimeDataDir)) }
  $StartedServiceProcessId = Get-StartedAgentServiceProcessId $RuntimeDataDir
  Wait-AgentReady $RuntimeDataDir $HeartbeatNotBefore $StartedServiceProcessId
  $InstallationHealthy = $true
  Log (Get-InstallerMessage 'DoneTheAgentIsEnrolledAndRunningAsThe0' @($ServiceName))
  Log (Get-InstallerMessage 'Logs0AgentLog' @($RuntimeDataDir))
}
catch {
  $failure = $_
  if (-not $InstallationHealthy) {
    $tokenPathProvenAbsent = Test-AgentTokenPathProvenAbsent $TokenPath
    if (-not $tokenPathProvenAbsent) {
      # Never delete possible identity state unless absence is proven. An unreadable, malformed, or
      # reparse-point token path requires native recovery just as much as a usable token does.
      Log (Get-InstallerMessage 'IdentityRetained')
      Log (Get-InstallerMessage 'NativeRecoveryRequired')
    } elseif ($FreshInvitationApproved) {
      # Approval consumed the invitation and created a live identity. Its only token is still in the
      # protected activation workspace, so retain that workspace instead of creating an orphan.
      $PreserveWorkspace = $true
      Log (Get-InstallerMessage 'ApprovedTokenRetained' @($activationDataDir))
      Log (Get-InstallerMessage 'KeepRecoveryDirectory')
    } elseif ($InstallationMutationStarted) {
      # This host was proven clean immediately before mutation and no device token was created, so
      # only artifacts created by this failed first-install attempt can be removed.
      Log (Get-InstallerMessage 'CleanupIncomplete')
      try {
        Remove-AgentServices
        Remove-AgentPath $InstallDir (Get-InstallerMessage 'IncompleteInstallationDirectory')
        Remove-AgentPath $RuntimeDataDir (Get-InstallerMessage 'IncompleteStateDirectory')
        Remove-AgentPath $UpdateRoot (Get-InstallerMessage 'IncompleteUpdateDirectory')
      }
      catch { Log (Get-InstallerMessage 'WARNINGAnIncompleteFirstInstallArtifactCouldNotBeRemoved' @($($_.Exception.Message))) }
    }
  }
  throw $failure
}
finally {
  if (-not $PreserveWorkspace) {
    Remove-Item -Recurse -Force $Tmp -ErrorAction SilentlyContinue
  }
}
