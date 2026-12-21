import { test } from 'node:test'
import assert from 'node:assert/strict'
import { validateSetupSource } from './check-messages.mjs'
import { validateSetupCatalogs } from './setup-catalogs.mjs'

test('rejects untranslated JSX and string expressions in either language, including unaccented Hungarian', () => {
  for (const text of ['Telepítés', 'Sikeresen befejezve', 'Saving']) {
    assert.ok(validateSetupSource(`const label = '${text}'; <span>${text}</span>`, 'App.tsx', {}).length >= 2)
  }
})
test('allows fixed machine values, imports, catalog keys and language self-names', () => {
  assert.deepEqual(validateSetupSource("import App from './App'; const stage='preflight'; <div className='some class'>{messages['ui.ready']}<option>English</option></div>", 'App.tsx', { 'ui.ready': 'Ready' }), [])
})
test('requires accessible text to use the catalog', () => {
  assert.ok(validateSetupSource('<button aria-label="Close">', 'App.tsx', {}).length > 0)
})
test('rejects missing or empty catalogs and different format parameters', () => {
  assert.ok(validateSetupCatalogs({ title: 'Kész' }, {}).length > 0)
  assert.ok(validateSetupCatalogs({ title: 'Kész' }, { title: '' }).length > 0)
  assert.ok(validateSetupCatalogs({ title: '%s {time}' }, { title: '%d {date}' }).length > 0)
  assert.deepEqual(validateSetupCatalogs({ title: 'Kész %s {time}' }, { title: 'Ready %s {time}' }), [])
})

test('additional released catalogs retain their own language and require complete parameters', () => {
  assert.deepEqual(validateSetupCatalogs({ title: 'Kész %s' }, { title: 'Ausgeführt %s' }, 'de'), [])
  assert.ok(validateSetupCatalogs({ title: 'Kész %s' }, { title: 'Ausgeführt %d' }, 'de').length > 0)
  assert.ok(validateSetupCatalogs({ title: 'Kész' }, {}, 'de').length > 0)
})

test('rejects untranslated template strings and allows dynamic CSS classes', () => {
  assert.ok(validateSetupSource('const label = `Saving ${count}`', 'App.tsx', {}).length > 0)
  assert.ok(validateSetupSource('const label = `Saving`', 'App.tsx', {}).length > 0)
  assert.deepEqual(validateSetupSource('<div className={`progress-panel ${tone}`}/>', 'App.tsx', {}), [])
})
