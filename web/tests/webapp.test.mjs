import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

import { detectHomeScreenPlatform, homeScreenHint, isStandaloneDisplay } from '../src/webapp.ts'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')

test('detectHomeScreenPlatform distinguishes iOS, iPadOS, Android/HarmonyOS, and desktop', () => {
  assert.equal(detectHomeScreenPlatform('Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X)', 5), 'ios')
  assert.equal(detectHomeScreenPlatform('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)', 5), 'ios')
  assert.equal(detectHomeScreenPlatform('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)', 0), 'desktop')
  assert.equal(detectHomeScreenPlatform('Mozilla/5.0 (Linux; Android 14; Pixel 8)', 5), 'android')
  assert.equal(detectHomeScreenPlatform('Mozilla/5.0 (Phone; OpenHarmony 5.0)', 5), 'android')
  assert.equal(detectHomeScreenPlatform('Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 0), 'desktop')

  assert.match(homeScreenHint('ios'), /Safari.*添加到主屏幕/)
  assert.match(homeScreenHint('android'), /添加到主屏幕/)
  assert.match(homeScreenHint('desktop'), /独立窗口/)
})

test('isStandaloneDisplay recognizes both display-mode media query and iOS navigator.standalone', () => {
  assert.equal(isStandaloneDisplay({ matchMedia: () => ({ matches: true }) }, {}), true)
  assert.equal(isStandaloneDisplay({ matchMedia: () => ({ matches: false }) }, { standalone: true }), true)
  assert.equal(isStandaloneDisplay({ matchMedia: () => ({ matches: false }) }, { standalone: false }), false)
  assert.equal(isStandaloneDisplay(undefined, undefined), false)
})

test('web manifest, apple-touch-icon, and index.html standalone metadata are consistent', () => {
  const html = readFileSync(join(root, 'index.html'), 'utf8')
  assert.match(html, /<meta\s+name="apple-mobile-web-app-capable"\s+content="yes"/)
  assert.match(html, /<meta\s+name="mobile-web-app-capable"\s+content="yes"/)
  assert.match(html, /<link\s+rel="manifest"\s+href="\/manifest\.webmanifest"/)
  assert.match(html, /<link\s+rel="apple-touch-icon"\s+sizes="180x180"\s+href="\/apple-touch-icon\.png"/)

  const applePng = readFileSync(join(root, 'public/apple-touch-icon.png'))
  assert.deepEqual(applePng.subarray(0, 8), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))

  const manifest = JSON.parse(readFileSync(join(root, 'public/manifest.webmanifest'), 'utf8'))
  assert.equal(manifest.display, 'standalone')
  assert.equal(manifest.start_url, '/')
  assert.equal(manifest.short_name, 'ZTEPlus')
  assert.ok(Array.isArray(manifest.icons) && manifest.icons.length >= 2)
  for (const icon of manifest.icons) {
    assert.ok(icon.src.startsWith('/'))
    const raw = readFileSync(join(root, 'public', icon.src.slice(1)))
    if (icon.type === 'image/png') {
      assert.deepEqual(raw.subarray(0, 8), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))
    } else if (icon.type === 'image/svg+xml') {
      assert.match(raw.toString('utf8'), /^<svg\b/)
    }
  }
})
