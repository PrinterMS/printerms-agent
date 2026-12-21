import { useEffect, useState } from 'react'
import { AlertTriangle, Check, CheckCircle2, ChevronDown, Copy, RotateCcw, Trash2 } from 'lucide-react'
import printerMSLogo from './assets/printerms-logo.svg'

import { SETUP_LANGUAGE_METADATA, isSetupLanguage, setupMessages, type SetupLanguage } from './messages'

const bridge = () => window.go.windowsinstaller.InstallerUI

const stageIndex: Record<Stage, number> = {
  preflight: 0,
  verify: 0,
  activation: 1,
  commit: 1,
  rollback: 1,
  uninstall: 1,
  service: 2,
  health: 2,
  complete: 3,
}

const emptyState: InstallerState = {
  language: 'hu',
  languageLocked: false,
  uninstall: false,
  upgrade: false,
  releaseChannel: 'production',
  version: '',
  progress: { Stage: 'preflight', Percent: 0, Title: '', Detail: '' },
  running: false,
  completed: false,
  failed: false,
}

type Messages = ReturnType<typeof setupMessages>

function App() {
  const [state, setState] = useState<InstallerState>(emptyState)
  const [actionError, setActionError] = useState('')
  const [copied, setCopied] = useState<'code' | 'log' | ''>('')
  const [ready, setReady] = useState(false)
  const [confirmRemoval, setConfirmRemoval] = useState(false)
  const [changingLanguage, setChangingLanguage] = useState(false)
  const messages = setupMessages(state.language)

  useEffect(() => {
    let active = true
    const unsubscribe = window.runtime.EventsOn('printerms:installer-progress', (next) => {
      if (active) setState(next)
    })
    bridge().InitialState()
      .then((next) => {
        if (active) {
          setState(next)
          setReady(true)
        }
      })
      .catch((error) => {
        if (active) setActionError(String(error))
      })
    return () => {
      active = false
      unsubscribe()
    }
  }, [])

  const currentStep = stageIndex[state.progress.Stage] ?? 0
  const title = state.uninstall
    ? messages["setup.removeThePrinterMSAgent"]
    : state.upgrade
      ? messages["ui.maintenanceTitle"]
      : messages["ui.installTitle"]
  useEffect(() => {
    if (!ready) return
    document.documentElement.lang = state.language
    document.title = title
  }, [ready, state.language, title])

  const primaryLabel = state.uninstall ? messages["setup.uninstall"] : state.upgrade ? (state.repair ? messages["setup.repair"] : messages["setup.update"]) : messages["setup.startInstallation"]
  const statusTone = state.failed ? 'danger' : state.completed ? 'success' : 'neutral'
  const operationVisible = state.running || state.completed || state.failed
  const showDetail = !state.completed && !(state.progress.UserCode && !state.installLinkSetup)
  const steps = state.uninstall
    ? [messages["setup.securityCheck"], messages["setup.uninstall"], messages["ui.localStateStep"]]
    : [messages["setup.securityCheck"], messages["ui.activationStep"], messages["setup.checkingConnection"]]

  async function start() {
    setActionError('')
    try {
      await bridge().Start()
    } catch (error) {
      setActionError(errorMessage(error))
    }
  }

  async function copy(kind: 'code' | 'log') {
    try {
      if (kind === 'code') await bridge().CopyActivationCode()
      else await bridge().CopyLogPath()
      setCopied(kind)
      window.setTimeout(() => setCopied(''), 1800)
    } catch (error) {
      setActionError(errorMessage(error))
    }
  }

  async function remove() {
    setActionError('')
    try {
      await bridge().StartUninstall()
      setConfirmRemoval(false)
    } catch (error) {
      setActionError(errorMessage(error))
    }
  }

  async function changeLanguage(language: SetupLanguage) {
    setChangingLanguage(true)
    setActionError('')
    try { setState(await bridge().SetLanguage(language)) }
    catch (error) { setActionError(errorMessage(error)) }
    finally { setChangingLanguage(false) }
  }

  if (!ready && !actionError) return <main className="window" aria-busy="true" />

  return (
    <main className="window">
      <nav className="pane">
        <div className="identity">
          <Logo />
          <div><strong>PrinterMS</strong><span>{messages["ui.brandCaption"]}</span></div>
        </div>
        <ol className="steps">
          {steps.map((step, index) => {
            const complete = state.completed || currentStep > index
            const active = !state.completed && currentStep === index
            return (
              <li className={active ? 'active' : complete ? 'complete' : ''} key={step} aria-current={active ? 'step' : undefined}>
                <span className="step-marker">{complete ? <Check size={12} strokeWidth={2.5} /> : index + 1}</span>
                <span>{step}</span>
              </li>
            )
          })}
        </ol>
        <div className="pane-footer">
          <label className="field">
            <span>{messages['ui.language']}</span>
            <span className="combo">
              <select value={state.language} disabled={changingLanguage || state.languageLocked} onChange={event => { if (isSetupLanguage(event.target.value)) void changeLanguage(event.target.value) }}>
                {Object.entries(SETUP_LANGUAGE_METADATA).map(([language, metadata]) => <option key={language} value={language}>{metadata.name}</option>)}
              </select>
              <ChevronDown size={14} aria-hidden="true" />
            </span>
          </label>
          <span className="version">v{state.version}</span>
        </div>
      </nav>

      <section className="layer">
        <div className="page">
          <div className="page-body">
            <h1>{title}</h1>
            {!operationVisible && (
              <>
                {state.payloadError ? (
                  <div className="card status-card" data-testid="setup-blocked">
                    <span className="glyph danger"><AlertTriangle size={20} strokeWidth={2} /></span>
                    <div><strong>{messages["ui.cannotInstall"]}</strong><span>{state.payloadError}</span></div>
                  </div>
                ) : (
                  <div className="card status-card">
                    <span className="glyph success"><CheckCircle2 size={20} strokeWidth={2} /></span>
                    <div>
                      <strong>{state.uninstall ? messages["setup.readyToUninstall"] : state.upgrade ? messages["ui.existingInstallation"] : messages["ui.readyToInstall"]}</strong>
                      <span>{state.uninstall ? messages["ui.adminRequired"] : state.upgrade ? messages["ui.settingsPreserved"] : state.installLinkSetup ? messages["setup.thisInstallerConnectsTheAgentAutomatically"] : messages["setup.duringInstallationYouReceiveAnActivationCodeToEnter"]}</span>
                      {!state.uninstall && !state.upgrade && state.installLink && <InstallLinkDetails link={state.installLink} messages={messages} />}
                    </div>
                  </div>
                )}
                {state.uninstall && <p className="body-secondary">{messages["ui.removalIntroduction"]}</p>}
                {actionError && <InfoBar tone="danger" text={actionError} />}
              </>
            )}

            {operationVisible && (
              <div className={`card operation ${statusTone}`}>
                <div className="operation-heading">
                  <span className={`glyph ${statusTone}`}>{state.running ? <ProgressRing /> : state.failed ? <AlertTriangle size={20} strokeWidth={2} /> : <CheckCircle2 size={20} strokeWidth={2} />}</span>
                  <div><strong>{state.progress.Title}</strong>{showDetail && <span>{state.progress.Detail}</span>}{state.completed && <span>{messages["ui.windowCanBeClosed"]}</span>}</div>
                </div>
                {state.progress.UserCode && !state.completed && (
                  <div className="activation-code">
                    <div>
                      <span>{messages["ui.activationCode"]}</span>
                      <strong>{state.progress.UserCode}</strong>
                      {state.progress.ExpiresAt && <small>{messages["ui.validUntil"].replace("{time}", formatTime(state.progress.ExpiresAt, state.language))}</small>}
                    </div>
                    <button className="button" onClick={() => copy('code')}><CopyIcon done={copied === 'code'} />{copied === 'code' ? messages["ui.copied"] : messages["setup.copyCode"]}</button>
                  </div>
                )}
                <div className="progress-bar" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={state.progress.Percent}><span style={{ width: `${Math.max(2, state.progress.Percent)}%` }} /></div>
                <div className="progress-meta"><span>{state.progress.Percent}%</span><span>{state.running ? messages["ui.inProgress"] : state.completed ? messages["ui.completed"] : messages["ui.attentionRequired"]}</span></div>
                {actionError && <InfoBar tone="danger" text={actionError} />}
              </div>
            )}
          </div>
        </div>

        <footer className="command-bar">
          {!operationVisible && state.upgrade && <button className="button danger" onClick={() => setConfirmRemoval(true)}><Trash2 size={16} strokeWidth={2} />{messages["setup.removeAgent"]}</button>}
          {operationVisible && state.logPath && <button className="hyperlink" onClick={() => copy('log')}><CopyIcon done={copied === 'log'} />{copied === 'log' ? messages["ui.logCopied"] : messages["setup.copyLogLocation"]}</button>}
          <div className="commands">
            {!operationVisible && <button className="button" onClick={() => bridge().Close()}>{messages["ui.cancel"]}</button>}
            {!operationVisible && (
              <button className="button accent" disabled={!ready || changingLanguage || Boolean(state.payloadError)} onClick={start}>{primaryLabel}</button>
            )}
            {state.running && <button className="button" onClick={() => bridge().Cancel()}>{messages["ui.cancelOperation"]}</button>}
            {!state.running && state.failed && <button className="button" onClick={start}><RotateCcw size={14} strokeWidth={1.75} />{messages["setup.retry"]}</button>}
            {!state.running && (state.completed || state.failed) && <button className="button accent" onClick={() => bridge().Close()}>{messages["setup.close"]}</button>}
          </div>
        </footer>
      </section>

      {confirmRemoval && (
        <div className="smoke" role="presentation" onMouseDown={() => setConfirmRemoval(false)}>
          <section className="dialog" role="dialog" aria-modal="true" aria-labelledby="remove-title" onMouseDown={(event) => event.stopPropagation()}>
            <div className="dialog-body">
              <h2 id="remove-title">{messages["ui.removeQuestion"]}</h2>
              <p>{messages["ui.removeWarning"]}</p>
            </div>
            <div className="dialog-commands">
              <button className="button accent" disabled={changingLanguage} onClick={remove}>{messages["setup.uninstall"]}</button>
              <button className="button" onClick={() => setConfirmRemoval(false)}>{messages["ui.cancel"]}</button>
            </div>
          </section>
        </div>
      )}
    </main>
  )
}

function errorMessage(error: unknown) {
  return String(error).replace(/^Error:\s*/, '')
}

function formatTime(value: string, language: SetupLanguage) {
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? '' : date.toLocaleTimeString(SETUP_LANGUAGE_METADATA[language].region, { hour: '2-digit', minute: '2-digit' })
}

function InstallLinkDetails({ link, messages }: { link: NonNullable<InstallerState['installLink']>, messages: Messages }) {
  const contact = [link.contactName, link.contactPhone].filter(Boolean).join(', ')
  return (
    <div className="install-link" data-testid="install-link">
      <strong>{messages['ui.installLinkRequestedBy'].replace('{service}', link.serviceName)}</strong>
      <span>{messages['ui.installLinkClient'].replace('{client}', link.clientName)}</span>
      {contact && <span>{messages['ui.installLinkContact'].replace('{contact}', contact)}</span>}
    </div>
  )
}

function CopyIcon({ done }: { done: boolean }) {
  return done ? <Check className="copied" size={16} strokeWidth={2.5} /> : <Copy size={14} strokeWidth={1.75} />
}

function InfoBar({ tone, text }: { tone: 'danger', text: string }) {
  return <div className={`info-bar ${tone}`} role="alert"><AlertTriangle size={16} strokeWidth={1.75} /><span>{text}</span></div>
}

function ProgressRing() {
  return <svg className="progress-ring" viewBox="0 0 20 20" aria-hidden="true"><circle cx="10" cy="10" r="8" /></svg>
}

function Logo() {
  return <img className="logo" src={printerMSLogo} alt="" aria-hidden="true" />
}

export default App
