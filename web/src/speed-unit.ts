// Display unit preference for live/historical/device throughput rates.
// Kept free of Preact imports so pure formatters and axis helpers can be
// unit-tested directly with `node --test`.

export type SpeedUnit = 'mbps' | 'mbs' | 'auto'

export const DEFAULT_SPEED_UNIT: SpeedUnit = 'mbps'

export const SPEED_UNITS: readonly { value: SpeedUnit; label: string }[] = [
  { value: 'mbps', label: 'Mbps' },
  { value: 'mbs', label: 'MB/s' },
  { value: 'auto', label: '自动' },
]

const STORAGE_KEY = 'zteplus-speed-unit'
const listeners = new Set<() => void>()

function isSpeedUnit(value: unknown): value is SpeedUnit {
  return value === 'mbps' || value === 'mbs' || value === 'auto'
}

function readStoredUnit(): SpeedUnit {
  if (typeof localStorage === 'undefined') return DEFAULT_SPEED_UNIT
  try {
    const raw = localStorage.getItem(STORAGE_KEY)
    if (isSpeedUnit(raw)) return raw
  } catch {
    /* storage can be unavailable in private browsing contexts */
  }
  return DEFAULT_SPEED_UNIT
}

let currentUnit: SpeedUnit = readStoredUnit()

export function getSpeedUnit(): SpeedUnit {
  return currentUnit
}

export function setSpeedUnit(next: SpeedUnit) {
  if (!isSpeedUnit(next) || next === currentUnit) return
  currentUnit = next
  if (typeof localStorage !== 'undefined') {
    try {
      localStorage.setItem(STORAGE_KEY, next)
    } catch {
      /* in-memory preference still applies when storage is disabled */
    }
  }
  listeners.forEach((listener) => listener())
}

export function subscribeSpeedUnit(listener: () => void): () => void {
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
  }
}

if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
  window.addEventListener('storage', (event) => {
    if (event.key === STORAGE_KEY || event.key === null) {
      const next = readStoredUnit()
      if (next !== currentUnit) {
        currentUnit = next
        listeners.forEach((listener) => listener())
      }
    }
  })
}

function formatFixed(value: number): string {
  return value >= 1000 ? value.toFixed(1) : value.toFixed(2)
}

/**
 * Format a bit-per-second rate according to the chosen display unit.
 *
 * - `mbps` (default): fixed decimal Mbps (`1 Mbps = 1,000,000 bps`), never jumps units.
 * - `mbs`: fixed decimal MB/s (`1 MB/s = 8 Mbps = 8,000,000 bps`), matching download tools.
 * - `auto`: dynamic SI bit-rate scaling (`bps` / `Kbps` / `Mbps` / `Gbps`).
 */
export function formatSpeed(bps: number, unit: SpeedUnit = currentUnit): string {
  const safe = Number.isFinite(bps) && bps > 0 ? bps : 0
  if (unit === 'mbps') return `${formatFixed(safe / 1e6)} Mbps`
  if (unit === 'mbs') return `${formatFixed(safe / 8e6)} MB/s`
  const power = safe >= 1 ? Math.min(3, Math.floor(Math.log10(safe) / 3)) : 0
  return `${(safe / 1000 ** power).toFixed(power ? 2 : 0)} ${['bps', 'Kbps', 'Mbps', 'Gbps'][power]}`
}

/**
 * Return the Y-axis divisor (bps per axis unit) and unit suffix for a chart scale.
 */
export function chartAxisMeta(scaleBps: number, unit: SpeedUnit = currentUnit): { divisor: number; unitLabel: string } {
  if (unit === 'mbps') return { divisor: 1e6, unitLabel: 'Mbps' }
  if (unit === 'mbs') return { divisor: 8e6, unitLabel: 'MB/s' }
  const divisor = scaleBps >= 1e9 ? 1e9 : scaleBps >= 1e6 ? 1e6 : scaleBps >= 1000 ? 1000 : 1
  return { divisor, unitLabel: formatSpeed(divisor, 'auto').split(' ')[1] }
}
