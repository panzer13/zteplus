import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

test('device traffic card surfaces WAN split coverage and unattributed bytes', () => {
  const src = readFileSync(new URL('../src/traffic.tsx', import.meta.url), 'utf8')
  const model = readFileSync(new URL('../src/model.ts', import.meta.url), 'utf8')
  assert.match(model, /wan_total_rx_bytes\?: number/)
  assert.match(model, /wan_total_tx_bytes\?: number/)
  assert.match(model, /wan_total_complete\?: boolean/)
  assert.match(src, /wan_total_complete/)
  assert.match(src, /外网拆分覆盖/)
  assert.match(src, /硬件加速旁路与路由器本机流量/)
  assert.match(src, /大流量长连接可能被硬件加速少计/)
})
