import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { t } from '../src/i18n.ts'

test('WAN stats cards disclose external-only scope and counter start window', () => {
  assert.match(t.wanScopeNote, /WAN 口外网流量/)
  assert.match(t.wanScopeNote, /累计自本次开机或拨号起算/)
  assert.match(t.wanScopeNote, /今日按自然日保留/)
  const src = readFileSync(new URL('../src/traffic.tsx', import.meta.url), 'utf8')
  const uses = src.match(/\{t\.wanScopeNote\}/g) ?? []
  assert.equal(uses.length, 2, 'single-WAN and dual-WAN cards each render the scope note')
})
