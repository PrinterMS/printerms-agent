// ADR-0062
import { isSetupLanguage, setupMessages } from './messages'

type Listener = (state: InstallerState) => void

const previewLogPath = 'C:\\ProgramData\\PrinterMS\\Logs\\setup.log'
const previewTarget = 'Példa Nyomda Kft. / Iroda'
const inOneHour = () => new Date(Date.now() + 60 * 60 * 1000).toISOString()

export function installDevBridge() {
  if (window.go && window.runtime) return

  let listener: Listener | undefined
  const requestedLanguage = new URLSearchParams(window.location.search).get('lang')
  const language = isSetupLanguage(requestedLanguage) ? requestedLanguage : 'hu'
  let state: InstallerState = {
    language,
    languageLocked: false,
    uninstall: false,
    upgrade: false,
    releaseChannel: 'production',
    version: '1.5.0-preview',
    progress: {
      Stage: 'preflight',
      Percent: 0,
      Title: setupMessages(language)["setup.ready"],
      Detail: setupMessages(language)["setup.duringInstallationYouReceiveAnActivationCodeToEnter"],
    },
    running: false,
    completed: false,
    failed: false,
  }
  state = previewState(state, new URLSearchParams(window.location.search).get('state'))
  const emit = () => listener?.(structuredClone(state))
  const start = (uninstall: boolean) => {
    const text = setupMessages(state.language)
    state = {
      ...state,
      uninstall,
      upgrade: false,
      running: true,
      languageLocked: true,
      progress: {
        Stage: uninstall ? 'uninstall' : 'activation',
        Percent: 58,
        Title: uninstall ? text['setup.removeAgent'] : text['setup.waitingForActivation'],
        Detail: uninstall ? text['setup.removingTheConfigurationDeviceIdentityAndProgramFiles'] : text['setup.enterThisCodeInPrinterMSNetworksNewAgentOr'],
        UserCode: uninstall ? undefined : 'ABCD-EFGH',
        ExpiresAt: uninstall ? undefined : inOneHour(),
      },
    }
    emit()
  }

  window.runtime = {
    EventsOn: (_eventName, callback) => {
      listener = callback
      return () => { listener = undefined }
    },
  }
  window.go = {
    windowsinstaller: {
      InstallerUI: {
        InitialState: async () => structuredClone(state),
        SetLanguage: async (language) => {
          if (state.languageLocked) throw new Error(setupMessages(state.language)['ui.languageFailed'])
          state = { ...state, language, progress: { ...state.progress,
            Title: setupMessages(language)['setup.ready'],
            Detail: setupMessages(language)['setup.duringInstallationYouReceiveAnActivationCodeToEnter'],
          } }
          return structuredClone(state)
        },
        Start: async () => start(false),
        StartUninstall: async () => start(true),
        Cancel: async () => undefined,
        CopyActivationCode: async () => undefined,
        CopyLogPath: async () => undefined,
        Close: async () => undefined,
      },
    },
  }
}

function previewState(initial: InstallerState, preview: string | null): InstallerState {
  const text = setupMessages(initial.language)
  const operation = (progress: InstallerState['progress'], extra: Partial<InstallerState> = {}): InstallerState => ({
    ...initial, languageLocked: true, running: true, progress, ...extra,
  })
  const linkOperation = (progress: InstallerState['progress'], extra: Partial<InstallerState> = {}) => operation(progress, { installLinkSetup: true, ...extra })
  switch (preview) {
    case 'upgrade':
      return { ...initial, upgrade: true }
    case 'repair':
      return { ...initial, upgrade: true, repair: true }
    case 'uninstall':
      return { ...initial, uninstall: true }
    case 'link':
      return { ...initial, installLinkSetup: true, installLink: { serviceName: 'Példa Nyomda Kft.', clientName: 'Ügyfél Kft.', contactName: 'Kovács Anna', contactPhone: '+36 30 123 4567', networkName: 'Iroda', joinable: true } }
    case 'link-joining':
      return linkOperation({ Stage: 'activation', Percent: 35, Title: text['setup.connectingWithTheInstallLink'], Detail: text['setup.theAgentConnectsToYourServiceProviderAutomatically'] })
    case 'link-installing':
      return linkOperation({ Stage: 'commit', Percent: 55, Title: text['setup.installing'], Detail: text['setup.configuringProgramFilesAndTheWindowsService'] })
    case 'link-refused':
      return linkOperation({ Stage: 'activation', Percent: 35, Title: text['setup.waitingForActivation'], Detail: text['setup.theInstallLinkCanNoLongerBeUsed'], UserCode: 'ABCD-EFGH', ExpiresAt: inOneHour() })
    case 'link-done':
      return linkOperation({ Stage: 'complete', Percent: 100, Title: text['setup.printermsAgentInstalled'], Detail: text['setup.connectedDiscoveryInProgressWindowCanBeClosed'].replace('%s', previewTarget) }, { running: false, completed: true, logPath: previewLogPath })
    case 'link-failed':
      return linkOperation({ Stage: 'rollback', Percent: 90, Title: text['setup.theOperationDidNotComplete'], Detail: text['setup.agentActivationDidNotCompleteCheckYourInternetConnection'] + ' (PMS-I017)' }, { running: false, failed: true, logPath: previewLogPath })
    case 'unsupported':
      return { ...initial, payloadError: text['setup.thisComputerDoesNotMeetTheRequirements'] }
    case 'error':
      return { ...initial, payloadError: text['setup.theInstallationPackageIsIncompleteDownloadTheOfficialPrinterMS'] }
    case 'activation':
      return operation({ Stage: 'activation', Percent: 58, Title: text['setup.waitingForActivation'], Detail: text['setup.enterThisCodeInPrinterMSNetworksNewAgentOr'], UserCode: 'ABCD-EFGH', ExpiresAt: inOneHour() })
    case 'progress':
      return operation({ Stage: 'health', Percent: 84, Title: text['setup.checkingConnection'], Detail: text['setup.startingTheAgentAndCheckingItsFirstAuthenticatedConnection'] }, { logPath: previewLogPath })
    case 'done':
      return operation({ Stage: 'complete', Percent: 100, Title: text['setup.printermsAgentInstalled'], Detail: text['setup.connectedDiscoveryInProgressWindowCanBeClosed'].replace('%s', previewTarget) }, { running: false, completed: true, logPath: previewLogPath })
    case 'failed':
      return operation({ Stage: 'rollback', Percent: 90, Title: text['setup.theOperationDidNotComplete'], Detail: text['setup.agentActivationDidNotCompleteCheckYourInternetConnection'] + ' (PMS-I017)' }, { running: false, failed: true, logPath: previewLogPath })
    default:
      return initial
  }
}
