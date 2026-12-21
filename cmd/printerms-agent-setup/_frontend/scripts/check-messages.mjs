// ADR-0062
import { readFile, readdir } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'
import { validateSetupCatalogs } from './setup-catalogs.mjs'

const machineValues = new Set(['', 'hu', 'code', 'log', 'root', 'production', 'preflight', 'complete', 'danger', 'success', 'neutral', 'active', '2-digit', 'printerms:installer-progress', 'true', 'string', '{time}', '{service}', '{client}', '{contact}', ', '])
const neutralLabels = new Set(['PrinterMS', 'Magyar', 'English', 'v', '%'])
const machineAttributes = new Set(['className', 'role', 'id', 'aria-labelledby', 'aria-hidden', 'value', 'data-testid', 'type', 'name', 'aria-current', 'viewBox', 'cx', 'cy', 'r'])

export function validateSetupSource(source, filename, catalog) {
  const failures = []
  const tree = ts.createSourceFile(filename, source, ts.ScriptTarget.Latest, true, filename.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS)
  function visit(node) {
    if (ts.isJsxText(node) && node.text.trim() && !neutralLabels.has(node.text.trim())) failures.push(`uncatalogued JSX text: ${node.text.trim()}`)
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node) || ts.isTemplateHead(node) || ts.isTemplateMiddle(node) || ts.isTemplateTail(node)) {
      const parent = node.parent
      let attribute = parent
      while (attribute && !ts.isJsxAttribute(attribute) && !ts.isSourceFile(attribute)) attribute = attribute.parent
      const machineAttribute = attribute && ts.isJsxAttribute(attribute) && machineAttributes.has(attribute.name.getText(tree))
      const structural = ts.isLiteralTypeNode(parent) || ts.isImportDeclaration(parent) || ts.isExportDeclaration(parent) || machineAttribute
      const catalogKey = Object.hasOwn(catalog, node.text)
      if (!structural && !catalogKey && !machineValues.has(node.text) && !neutralLabels.has(node.text.trim())) failures.push(`uncatalogued string: ${node.text}`)
    }
    ts.forEachChild(node, visit)
  }
  visit(tree)
  return failures
}

// ADR-0731
async function main() {
  const load = async language => JSON.parse(await readFile(new URL(`../../../../internal/windowsinstaller/messages.${language}.json`, import.meta.url), 'utf8'))
  const hu = await load('hu')
  const languages = JSON.parse(await readFile(new URL('../../../../internal/displaylanguage/languages.json', import.meta.url), 'utf8'))
  const failures = []
  for (const language of Object.keys(languages)) failures.push(...validateSetupCatalogs(hu, await load(language), language).map(failure => `${language}: ${failure}`))
  const sourceDirectory = new URL('../src/', import.meta.url)
  for (const filename of await readdir(sourceDirectory)) {
    if (!/\.tsx?$/.test(filename) || filename.endsWith('.d.ts') || filename.includes('.test.') || filename === 'devBridge.ts') continue
    const source = await readFile(new URL(filename, sourceDirectory), 'utf8')
    failures.push(...validateSetupSource(source, filename, hu).map(failure => `${filename}: ${failure}`))
  }
  if (failures.length) { console.error(failures.join('\n')); process.exitCode = 1 }
  else console.log('Native Setup released catalogs and UI source coverage passed.')
}
if (process.argv[1] === fileURLToPath(import.meta.url)) await main()
