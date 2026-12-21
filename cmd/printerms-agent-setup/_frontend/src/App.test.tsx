import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import App from './App'
import { setupMessages, type SetupLanguage } from './messages'

let container: HTMLDivElement
let root: Root
let notify: ((state: InstallerState) => void) | undefined
let state: InstallerState
let unsubscribe = vi.fn<() => void>()

function initialState(language: SetupLanguage = 'en', overrides: Partial<InstallerState> = {}): InstallerState {
  return { language, languageLocked: false, uninstall: false, upgrade: false, releaseChannel: 'production', version: '2.0.0',
    progress: { Stage: 'preflight', Percent: 0, Title: 'Ready', Detail: '' }, running: false, completed: false, failed: false, ...overrides }
}

beforeEach(() => {
  Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true })
  container = document.createElement('div')
  document.body.append(container)
  root = createRoot(container)
  state = initialState()
  unsubscribe = vi.fn<() => void>()
  window.runtime = { EventsOn: vi.fn((_event: string, callback: (state: InstallerState) => void) => { notify = callback; return unsubscribe }) }
  window.go = { windowsinstaller: { InstallerUI: {
    InitialState: vi.fn(async () => state),
    SetLanguage: vi.fn(async (language: SetupLanguage) => { state = { ...state, language }; return state }),
    Start: vi.fn(async () => {
      state = { ...state, running: true, languageLocked: true,
        progress: { Stage: 'activation', Percent: 35, Title: 'Waiting for activation', Detail: setupMessages(state.language)['setup.enterThisCodeInPrinterMSNetworksNewAgentOr'], UserCode: 'ABCD-EFGH', ExpiresAt: '2026-10-09T13:45:00Z' } }
      notify?.(state)
    }),
    StartUninstall: vi.fn(async () => undefined), Cancel: vi.fn(async () => undefined),
    CopyActivationCode: vi.fn(async () => undefined), CopyLogPath: vi.fn(async () => undefined), Close: vi.fn(async () => undefined),
  } } }
})

afterEach(async () => { await act(async () => root.unmount()); expect(unsubscribe).toHaveBeenCalledOnce(); container.remove(); notify = undefined })

async function render() { await act(async () => root.render(<App />)) }
async function click(text: string) {
  const button = [...container.querySelectorAll('button')].find(button => button.textContent === text)
  if (!button) throw new Error(`Missing button: ${text}`)
  await act(async () => button.click())
}
async function selectLanguage(language: SetupLanguage) {
  const select = container.querySelector('select')!
  await act(async () => { select.value = language; select.dispatchEvent(new Event('change', { bubbles: true })) })
}

it('shows the install link sender and needs no activation code', async () => {
  state = initialState('hu', { installLinkSetup: true, installLink: {
    serviceName: 'Példa Nyomda Kft.', contactName: 'Kovács Anna', contactPhone: '+36 30 123 4567', clientName: 'Ügyfél Kft.', networkName: 'Iroda', joinable: true,
  } })
  await render()
  const messages = setupMessages('hu')
  expect(container.textContent).toContain(messages['setup.thisInstallerConnectsTheAgentAutomatically'])
  expect(container.textContent).not.toContain(messages['setup.duringInstallationYouReceiveAnActivationCodeToEnter'])
  const card = container.querySelector('[data-testid="install-link"]')
  expect(card?.textContent).toContain('Példa Nyomda Kft.')
  expect(card?.textContent).toContain('Ügyfél Kft.')
  expect(card?.textContent).toContain('Kovács Anna, +36 30 123 4567')
})

it('keeps the code explanation for an untagged Setup', async () => {
  state = initialState('en')
  await render()
  expect(container.querySelector('[data-testid="install-link"]')).toBeNull()
  expect(container.textContent).toContain(setupMessages('en')['setup.duringInstallationYouReceiveAnActivationCodeToEnter'])
})

it.each([
  [false, false, 'Install the PrinterMS Agent', 'Start installation'],
  [false, true, 'Maintain the PrinterMS Agent', 'Update'],
  [true, false, 'Remove the PrinterMS Agent', 'Uninstall'],
] as const)('renders an entirely English initial screen for uninstall=%s upgrade=%s', async (uninstall, upgrade, title, action) => {
  state = initialState('en', { uninstall, upgrade })
  await render()
  expect(container.querySelector('h1')?.textContent).toBe(title)
  expect(document.documentElement.lang).toBe('en')
  expect(document.title).toBe(title)
  expect(container.textContent).toContain(action)
  expect(container.textContent).not.toMatch(/[áéíóöőúüű]/i)
})

it('switches HU/EN before installation and preserves a pending removal confirmation', async () => {
  state = initialState('hu', { upgrade: true })
  await render()
  await click('Ügynök eltávolítása')
  expect(container.querySelector('[role="dialog"]')?.textContent).toContain('Eltávolítja a PrinterMS Ügynököt?')
  await selectLanguage('en')
  expect(window.go.windowsinstaller.InstallerUI.SetLanguage).toHaveBeenCalledWith('en')
  expect(container.querySelector('[role="dialog"]')?.textContent).toContain('Remove the PrinterMS Agent?')
  expect(container.textContent).toContain('Protected quarantined remnants of unknown origin will be retained.')
  expect(window.go.windowsinstaller.InstallerUI.Start).not.toHaveBeenCalled()
  await selectLanguage('hu')
  expect(container.querySelector('h1')?.textContent).toBe('A PrinterMS Ügynök karbantartása')
  expect(container.querySelector('[role="dialog"]')).not.toBeNull()
})

it('shows English activation guidance and preserves the exact code while locking language', async () => {
  await render()
  await click('Start installation')
  expect(container.textContent).not.toContain('Networks > New agent')
  expect(container.textContent).toContain('ABCD-EFGH')
  expect(container.textContent).toContain('Valid until:')
  expect(container.querySelector('select')?.disabled).toBe(true)
  await click('Copy code')
  expect(window.go.windowsinstaller.InstallerUI.CopyActivationCode).toHaveBeenCalledOnce()
  expect(container.textContent).toContain('Copied')
  await click('Cancel')
  expect(window.go.windowsinstaller.InstallerUI.Cancel).toHaveBeenCalledOnce()
})

it.each([true, false])('renders English completed=%s state with literal target and support data', async completed => {
  state = initialState('en', { languageLocked: true, completed, failed: !completed, logPath: 'C:\\PrinterMS\\logs',
    progress: { Stage: completed ? 'complete' : 'rollback', Percent: completed ? 100 : 90, Title: completed ? 'PrinterMS Agent installed' : 'The operation did not complete', Detail: completed ? 'Connected to: Szervezet <script>' : 'Check your internet connection. (PMS-I017)' } })
  await render()
  expect(container.textContent).toContain(completed ? 'Completed successfully' : 'Action required')
  if (completed) {
    expect(container.textContent).not.toContain('Szervezet')
    expect(container.textContent).toContain('You can close this window now.')
  }
  else expect(container.textContent).toContain('PMS-I017')
  expect(container.querySelector('script')).toBeNull()
  await click('Copy log location')
  expect(window.go.windowsinstaller.InstallerUI.CopyLogPath).toHaveBeenCalledOnce()
  expect(container.textContent).toContain('Log location copied')
})

it('keeps the original language and displays a rejected language change without starting Setup', async () => {
  window.go.windowsinstaller.InstallerUI.SetLanguage = vi.fn(async () => { throw new Error('The installer language could not be set.') })
  await render()
  await selectLanguage('hu')
  expect(container.querySelector('select')?.value).toBe('en')
  expect(container.textContent).toContain('The installer language could not be set.')
  expect(window.go.windowsinstaller.InstallerUI.Start).not.toHaveBeenCalled()
})

it('tells an unsupported computer up front and offers no installation', async () => {
  state = initialState('hu', { payloadError: setupMessages('hu')['setup.thisComputerDoesNotMeetTheRequirements'] })
  await render()
  const blocked = container.querySelector('[data-testid="setup-blocked"]')
  expect(blocked?.textContent).toContain('A telepítés nem indítható')
  expect(blocked?.textContent).toContain('Windows 10 vagy újabb')
  expect(container.textContent).not.toContain('Telepítésre kész')
  expect([...container.querySelectorAll('button')].find(button => button.textContent === 'Telepítés indítása')?.disabled).toBe(true)
})

it('blocks installation when the English payload error is present', async () => {
  state = initialState('en', { payloadError: 'The installation package is incomplete. Download the official PrinterMS installer again. (PMS-I000)' })
  await render()
  expect(container.textContent).toContain('PMS-I000')
  expect([...container.querySelectorAll('button')].find(button => button.textContent === 'Start installation')?.disabled).toBe(true)
})

it('offers no update mode choice', async () => {
  await render()
  expect(container.querySelector('fieldset')).toBeNull()
  expect(container.querySelector('input[type="radio"]')).toBeNull()
  await click('Start installation')
  expect(window.go.windowsinstaller.InstallerUI.Start).toHaveBeenCalledOnce()
})

it('offers Repair instead of Update when Setup would reinstall the installed version', async () => {
  state = initialState('hu', { upgrade: true, repair: true })
  await render()
  expect([...container.querySelectorAll('button')].some(button => button.textContent?.includes('Javítás'))).toBe(true)
  expect([...container.querySelectorAll('button')].some(button => button.textContent?.trim() === 'Frissítés')).toBe(false)
})

it('keeps Update for a newer version', async () => {
  state = initialState('en', { upgrade: true, repair: false })
  await render()
  expect([...container.querySelectorAll('button')].some(button => button.textContent?.includes('Update'))).toBe(true)
})
