import { afterEach, beforeEach, expect, it } from 'vitest'
import { installDevBridge } from './devBridge'
import { SETUP_LANGUAGE_METADATA, isSetupLanguage, setupMessages } from './messages'

beforeEach(() => {
  Reflect.deleteProperty(window, 'go')
  Reflect.deleteProperty(window, 'runtime')
})

afterEach(() => {
  window.history.replaceState(null, '', '/')
  Reflect.deleteProperty(window, 'go')
  Reflect.deleteProperty(window, 'runtime')
})

it.each(Object.keys(SETUP_LANGUAGE_METADATA))('previews the registered %s language from the URL', async language => {
  if (!isSetupLanguage(language)) throw new Error('Fixture language is not registered')
  window.history.replaceState(null, '', `/?lang=${language}`)
  installDevBridge()
  const state = await window.go.windowsinstaller.InstallerUI.InitialState()
  expect(state.language).toBe(language)
  expect(state.progress.Title).toBe(setupMessages(language)['setup.ready'])
})

it.each(['', '?lang=zz', '?lang=EN'])('falls back to Hungarian for a missing or invalid language %s', async query => {
  window.history.replaceState(null, '', `/${query}`)
  installDevBridge()
  expect((await window.go.windowsinstaller.InstallerUI.InitialState()).language).toBe('hu')
})

it('preserves the language lock once installation starts', async () => {
  installDevBridge()
  const installer = window.go.windowsinstaller.InstallerUI
  await installer.SetLanguage('en')
  await installer.Start()
  await expect(installer.SetLanguage('hu')).rejects.toThrow(setupMessages('en')['ui.languageFailed'])
  expect((await installer.InitialState()).language).toBe('en')
})

it('retains a connected native bridge', () => {
  installDevBridge()
  const nativeBridge = window.go
  const nativeRuntime = window.runtime
  installDevBridge()
  expect(window.go).toBe(nativeBridge)
  expect(window.runtime).toBe(nativeRuntime)
})
