export function validateSetupCatalogs(hu, en, language = 'en') {
  const failures = []
  if (JSON.stringify(Object.keys(hu).sort()) !== JSON.stringify(Object.keys(en).sort())) failures.push('HU/EN Setup keys differ')
  const parameters = value => value.match(/%[dswv]|\{[a-zA-Z]+\}/g) ?? []
  for (const [key, value] of Object.entries(hu)) {
    if (typeof value !== 'string' || !value.trim() || typeof en[key] !== 'string' || !en[key].trim()) { failures.push(`missing/empty Setup translation: ${key}`); continue }
    if (JSON.stringify(parameters(value)) !== JSON.stringify(parameters(en[key]))) failures.push(`Setup parameters differ: ${key}`)
    if (language === 'en' && /[áéíóöőúüű]/i.test(en[key])) failures.push(`Hungarian text in English Setup catalog: ${key}`)
  }
  return failures
}

export function validateActivationCatalogs(source, target, language) {
  const commands = new Set(['NativeCommand', 'ContainerCommand', 'WindowsCommand'])
  const formats = catalog => Object.fromEntries(Object.entries(catalog).map(([key, value]) => [key, commands.has(key) && typeof value === 'string' ? value.replaceAll('{language}', '') : value]))
  return validateSetupCatalogs(formats(source), formats(target), language)
}

export function validateRangeCatalogs(source, target, language) {
  const parameters = text => (text.match(/\{[a-zA-Z]+\}/g) ?? []).map(value => value === '{quotedItem}' ? '{item}' : value).sort()
  const failures = []
  for (const [key, text] of Object.entries(source)) {
    if (typeof text === 'string' && typeof target[key] === 'string' && JSON.stringify(parameters(text)) !== JSON.stringify(parameters(target[key]))) failures.push(`Range parameters differ: ${key}`)
  }
  const formats = catalog => Object.fromEntries(Object.entries(catalog).map(([key, value]) => [key, typeof value === 'string' ? value.replace(/\{[a-zA-Z]+\}/g, '') : value]))
  return [...failures, ...validateSetupCatalogs(formats(source), formats(target), language)]
}
