import assert from 'node:assert/strict'
import test from 'node:test'
import { chartScale, MIN_SCALE_BPS, MIN_SCALE_MBS_BPS } from '../src/chart.ts'
import {
  chartAxisMeta,
  DEFAULT_SPEED_UNIT,
  formatSpeed,
  getSpeedUnit,
  setSpeedUnit,
  SPEED_UNITS,
  subscribeSpeedUnit,
} from '../src/speed-unit.ts'

test('default speed unit is fixed Mbps with 3 concise options', () => {
  assert.equal(DEFAULT_SPEED_UNIT, 'mbps')
  assert.equal(getSpeedUnit(), 'mbps')
  assert.deepEqual(
    SPEED_UNITS.map((u) => [u.value, u.label]),
    [
      ['mbps', 'Mbps'],
      ['mbs', 'MB/s'],
      ['auto', '自动'],
    ],
  )
})

test('formatSpeed formats fixed Mbps, fixed MB/s, and auto cleanly without unit jitter', () => {
  // Fixed Mbps: stays Mbps from 0 bps through multi-gigabit.
  assert.equal(formatSpeed(0, 'mbps'), '0.00 Mbps')
  assert.equal(formatSpeed(120_000, 'mbps'), '0.12 Mbps')
  assert.equal(formatSpeed(413_570_000, 'mbps'), '413.57 Mbps')
  assert.equal(formatSpeed(2_127_800_000, 'mbps'), '2127.8 Mbps')
  assert.equal(formatSpeed(Number.NaN, 'mbps'), '0.00 Mbps')
  assert.equal(formatSpeed(-100, 'mbps'), '0.00 Mbps')

  // Fixed MB/s: decimal 1 MB/s = 8 Mbps = 8,000,000 bps.
  assert.equal(formatSpeed(0, 'mbs'), '0.00 MB/s')
  assert.equal(formatSpeed(160_000, 'mbs'), '0.02 MB/s')
  assert.equal(formatSpeed(400_000_000, 'mbs'), '50.00 MB/s')
  assert.equal(formatSpeed(1_000_000_000, 'mbs'), '125.00 MB/s')
  assert.equal(formatSpeed(10_000_000_000, 'mbs'), '1250.0 MB/s')

  // Auto: dynamic SI bit-rate scaling matching legacy behavior.
  assert.equal(formatSpeed(0, 'auto'), '0 bps')
  assert.equal(formatSpeed(500, 'auto'), '500 bps')
  assert.equal(formatSpeed(120_000, 'auto'), '120.00 Kbps')
  assert.equal(formatSpeed(413_570_000, 'auto'), '413.57 Mbps')
  assert.equal(formatSpeed(1_250_000_000, 'auto'), '1.25 Gbps')
})

test('chartScale and chartAxisMeta keep crisp 4-step ticks in Mbps, MB/s, and auto modes', () => {
  assert.equal(chartScale(0, 'mbps'), MIN_SCALE_BPS)
  assert.equal(chartScale(0, 'mbs'), MIN_SCALE_MBS_BPS)
  assert.equal(chartScale(400_000_000, 'mbs'), 640_000_000) // 50 MB/s * 1.15 = 57.5 -> 80 MB/s

  for (const peak of [0, 1e5, 3e6, 20e6, 80e6, 400e6, 1.2e9, 2.5e9]) {
    const scale = chartScale(peak, 'mbs')
    assert.ok(scale >= Math.max(MIN_SCALE_MBS_BPS, peak * 1.15))
    const { divisor, unitLabel } = chartAxisMeta(scale, 'mbs')
    assert.equal(divisor, 8e6)
    assert.equal(unitLabel, 'MB/s')
    // Every quarter tick must be an exact 2-decimal number (no ugly .31/.63 fractions).
    const step = scale / divisor / 4
    assert.equal(Number(step.toFixed(2)), step, `non-crisp MB/s step ${step} for peak ${peak}`)
  }

  assert.deepEqual(chartAxisMeta(2_000_000_000, 'mbps'), { divisor: 1e6, unitLabel: 'Mbps' })
  assert.deepEqual(chartAxisMeta(2_000_000_000, 'auto'), { divisor: 1e9, unitLabel: 'Gbps' })
})

test('setSpeedUnit notifies subscribers and ignores invalid values', () => {
  let calls = 0
  const unsub = subscribeSpeedUnit(() => {
    calls++
  })
  try {
    setSpeedUnit('mbs')
    assert.equal(getSpeedUnit(), 'mbs')
    assert.equal(calls, 1)
    setSpeedUnit('mbs')
    assert.equal(calls, 1)
    setSpeedUnit('invalid')
    assert.equal(getSpeedUnit(), 'mbs')
    assert.equal(calls, 1)
    setSpeedUnit('mbps')
    assert.equal(getSpeedUnit(), 'mbps')
    assert.equal(calls, 2)
  } finally {
    unsub()
    setSpeedUnit('mbps')
  }
})
