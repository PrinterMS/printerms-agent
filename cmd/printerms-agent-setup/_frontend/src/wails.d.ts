import type { SetupLanguage } from './messages'

declare global {
  type Stage = 'preflight' | 'verify' | 'activation' | 'commit' | 'service' | 'health' | 'complete' | 'rollback' | 'uninstall'

  interface InstallerProgress {
    Stage: Stage
    Percent: number
    Title: string
    Detail: string
    UserCode?: string
    ExpiresAt?: string
    LogPath?: string
  }

  interface InstallerState {
    language: SetupLanguage
    languageLocked: boolean
    uninstall: boolean
    upgrade: boolean
    repair?: boolean
    payloadError?: string
    releaseChannel: string
    version: string
    progress: InstallerProgress
    running: boolean
    completed: boolean
    failed: boolean
    logPath?: string
    installLinkSetup?: boolean
    installLink?: {
      serviceName: string
      contactName?: string
      contactPhone?: string
      clientName: string
      networkName: string
      joinable: boolean
    }
  }

  interface Window {
    go: {
      windowsinstaller: {
        InstallerUI: {
          InitialState(): Promise<InstallerState>
          SetLanguage(language: SetupLanguage): Promise<InstallerState>
          Start(): Promise<void>
          StartUninstall(): Promise<void>
          Cancel(): Promise<void>
          CopyActivationCode(): Promise<void>
          CopyLogPath(): Promise<void>
          Close(): Promise<void>
        }
      }
    }
    runtime: {
      EventsOn(eventName: string, callback: (state: InstallerState) => void): () => void
    }
  }
}
