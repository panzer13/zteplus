import type { Device, MeshNode, MeshTopology } from './model'

const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/

export function formatMeshSpeed(mbps?: number): string {
  if (!mbps || !Number.isFinite(mbps) || mbps <= 0) return ''
  if (mbps >= 1000) {
    const g = mbps / 1000
    return `${Number.isInteger(g) ? g : Number(g.toFixed(1))}G`
  }
  return `${Math.round(mbps)}M`
}

export function formatMeshBackhaul(node: Pick<MeshNode, 'online' | 'stock_offline' | 'backhaul' | 'port_label' | 'interface' | 'band' | 'rssi_dbm' | 'link_mbps' | 'model' | 'name'>): string {
  if (!node.online) {
    return node.model && node.model !== node.name ? `已离线 · ${node.model}` : '已离线'
  }
  if (node.stock_offline) {
    return '原厂 Mesh 离线 · 仅网络连通'
  }
  const rate = formatMeshSpeed(node.link_mbps)
  if (node.backhaul === 'wireless') {
    const parts = [
      node.band ? `无线 ${node.band}` : '无线回程',
      node.rssi_dbm && node.rssi_dbm < 0 ? `${node.rssi_dbm} dBm` : '',
      rate,
    ].filter(Boolean)
    return parts.join(' · ')
  }
  if (node.backhaul === 'wired') {
    const port = node.port_label || node.interface || ''
    const parts = ['有线', port, rate].filter(Boolean)
    return parts.join(' · ')
  }
  return rate || node.model || '已连接'
}

export function formatMeshSummary(mesh?: MeshTopology): { text: string; tone: 'ok' | 'warn' | 'muted' } {
  if (!mesh || !mesh.total_count) return { text: '', tone: 'muted' }
  const stockOffline = (mesh.nodes ?? []).filter((n) => n.online && n.stock_offline).length
  if (mesh.online_count === mesh.total_count) {
    if (stockOffline > 0) {
      return { text: `${stockOffline} 台原厂离线`, tone: 'warn' }
    }
    return { text: `${mesh.online_count} 台在线`, tone: 'ok' }
  }
  return { text: `${mesh.online_count}/${mesh.total_count} 在线`, tone: 'warn' }
}

export function meshAdminURL(ip?: string): string {
  const s = (ip || '').trim()
  if (!IPV4_RE.test(s)) return ''
  const octets = s.split('.').map(Number)
  if (octets.some((n) => n < 0 || n > 255)) return ''
  if (octets[0] === 0 || octets[0] === 127) return ''
  return `http://${s}/`
}

export function computeMiniDeviceLimit(
  routerNaturalHeight: number,
  fixedChromeHeight: number,
  rowHeight: number,
  minRows = 5,
  maxRows = 10,
): number {
  if (!Number.isFinite(routerNaturalHeight) || !Number.isFinite(fixedChromeHeight) || !Number.isFinite(rowHeight) || rowHeight <= 0) {
    return minRows
  }
  const available = routerNaturalHeight - fixedChromeHeight
  if (available <= 0) return minRows
  const fitted = Math.floor((available + rowHeight * 0.25) / rowHeight)
  return Math.max(minRows, Math.min(maxRows, fitted))
}

export type DeviceLinkPick = Pick<
  Device,
  'connection_type' | 'port_label' | 'wifi_band' | 'mesh_parent' | 'is_mesh_node' | 'interface' | 'rate_source' | 'signal_dbm' | 'wifi_mode'
>

export function deviceConnectionType(device: DeviceLinkPick): 'wired' | 'wifi' | '' {
  if (device.connection_type === 'wired' || device.connection_type === 'wifi') return device.connection_type
  if (device.rate_source === 'wifi' || (device.signal_dbm ?? 0) < 0 || !!device.wifi_mode || !!device.wifi_band) return 'wifi'
  if (/^(wlan|ath|ra|rai)/.test(device.interface || '') || /^wl\d+$/.test(device.interface || '')) return 'wifi'
  if (/^eth[1-8]$/.test(device.interface || '')) return 'wired'
  return ''
}

export function formatDeviceLinkLabel(device: DeviceLinkPick): string {
  const conn = deviceConnectionType(device)
  const port = device.port_label || (/^eth[1-8]$/.test(device.interface || '') && !device.mesh_parent ? `LAN${device.interface!.slice(3)}` : '')
  if (device.is_mesh_node) {
    if (device.mesh_parent) {
      if (conn === 'wifi') {
        return device.wifi_band ? `${device.mesh_parent} · 无线 ${device.wifi_band}` : `${device.mesh_parent} · 无线`
      }
      if (conn === 'wired') {
        return device.port_label ? `${device.mesh_parent} · 有线 ${device.port_label}` : `${device.mesh_parent} · 有线`
      }
      return `${device.mesh_parent} · 回程方式未知`
    }
    if (conn === 'wifi') return device.wifi_band ? `无线回程 ${device.wifi_band}` : '无线回程'
    if (conn === 'wired') return port ? `有线 ${port}` : '有线回程'
    return '回程方式未知'
  }
  if (conn === 'wired') {
    if (device.mesh_parent) {
      return device.port_label ? `${device.mesh_parent} · 有线 ${device.port_label}` : `${device.mesh_parent} · 有线`
    }
    if (port) return `有线 ${port}`
    return device.interface ? `有线 ${device.interface}` : '有线'
  }
  if (conn === 'wifi') {
    return device.wifi_band ? `Wi-Fi ${device.wifi_band}` : 'Wi-Fi'
  }
  return device.rate_source === 'port' ? `${device.interface} 端口` : device.interface || ''
}
