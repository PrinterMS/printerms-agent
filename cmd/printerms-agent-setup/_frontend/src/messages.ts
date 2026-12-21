// ADR-0062
import hu from '../../../../internal/windowsinstaller/messages.hu.json'
import { SETUP_CATALOGS, SETUP_LANGUAGE_METADATA } from './messages.generated'
export { SETUP_LANGUAGE_METADATA }

export type SetupLanguage = keyof typeof SETUP_CATALOGS
type SetupMessages = Record<keyof typeof hu, string>
const catalogs = SETUP_CATALOGS satisfies Record<SetupLanguage, SetupMessages>

export function setupMessages(language: SetupLanguage): SetupMessages {
  return catalogs[language]
}

export function isSetupLanguage(value: unknown): value is SetupLanguage {
  return typeof value === 'string' && Object.hasOwn(catalogs, value)
}
