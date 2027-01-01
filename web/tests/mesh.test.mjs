import assert from 'node:assert/strict'
import test from 'node:test'
import {
  computeMiniDeviceLimit,
  deviceConnectionType,
  formatDeviceLinkLabel,
  formatMeshBackhaul,
  formatMeshSpeed,
  formatMeshSummary,
  meshAdminURL,
} from '../src/mesh.ts'

test('formatMeshSpeed formats Mbps and Gbps cleanly', () => {
  assert.equal(formatMeshSpeed(0), '')
  assert.equal(formatMeshSpeed(1000), '1G')
  assert.equal(formatMeshSpeed(2500), '2.5G')
  assert.equal(formatMeshSpeed(1201), '1.2G')
  assert.equal(formatMeshSpeed(866), '866M')
})

test('formatMeshBackhaul describes wired, wireless, and offline sub-routers', () => {
  assert.equal(
    formatMeshBackhaul({ online: true, backhaul: 'wired', port_label: 'LAN4', link_mbps: 2500, name: 'BE6800' }),
    '有线 · LAN4 · 2.5G',
  )
  assert.equal(
    formatMeshBackhaul({ online: true, backhaul: 'wireless', band: '5G', rssi_dbm: -58, link_mbps: 1201, name: 'BE3600' }),
    '无线 5G · -58 dBm · 1.2G',
  )
  assert.equal(
    formatMeshBackhaul({ online: false, backhaul: 'wired', model: 'ZXSLC SR7100', name: '书房路由' }),
    '已离线 · ZXSLC SR7100',
  )
  assert.equal(
    formatMeshBackhaul({ online: true, stock_offline: true, backhaul: 'wired', port_label: 'LAN2', name: 'BE6800' }),
    '原厂 Mesh 离线 · 仅网络连通',
  )
})

test('formatMeshSummary reflects all-online and partial-offline states', () => {
  assert.deepEqual(formatMeshSummary({ enabled: true, online_count: 2, total_count: 2 }), { text: '2 台在线', tone: 'ok' })
  assert.deepEqual(
    formatMeshSummary({
      enabled: true,
      online_count: 3,
      total_count: 3,
      nodes: [
        { id: '1', name: 'AP1', online: true, stock_offline: true, client_count: 0 },
        { id: '2', name: 'AP2', online: true, stock_offline: true, client_count: 0 },
        { id: '3', name: 'AP3', online: true, client_count: 4 },
      ],
    }),
    { text: '2 台原厂离线', tone: 'warn' },
  )
  assert.deepEqual(formatMeshSummary({ enabled: true, online_count: 1, total_count: 2 }), { text: '1/2 在线', tone: 'warn' })
  assert.deepEqual(formatMeshSummary(undefined), { text: '', tone: 'muted' })
})

test('meshAdminURL only allows valid non-loopback IPv4 addresses', () => {
  assert.equal(meshAdminURL('192.0.2.12'), 'http://192.0.2.12/')
  assert.equal(meshAdminURL('127.0.0.1'), '')
  assert.equal(meshAdminURL('0.0.0.0'), '')
  assert.equal(meshAdminURL('javascript:alert(1)'), '')
  assert.equal(meshAdminURL('192.0.2.999'), '')
})

test('computeMiniDeviceLimit adapts row count to right-column natural height without exceeding bounds', () => {
  assert.equal(computeMiniDeviceLimit(410, 158, 65), 5)
  assert.equal(computeMiniDeviceLimit(565, 158, 65), 6)
  assert.equal(computeMiniDeviceLimit(630, 158, 65), 7)
  assert.equal(computeMiniDeviceLimit(1200, 158, 65), 10)
  assert.equal(computeMiniDeviceLimit(0, 158, 65), 5)
})

test('deviceConnectionType and formatDeviceLinkLabel distinguish wired ports, sub-router wired, and Wi-Fi cleanly', () => {
  // Main router wired client -> show LAN port
  assert.equal(
    deviceConnectionType({ connection_type: 'wired', port_label: 'LAN2', interface: 'eth2' }),
    'wired',
  )
  assert.equal(
    formatDeviceLinkLabel({ connection_type: 'wired', port_label: 'LAN2', interface: 'eth2' }),
    '有线 LAN2',
  )

  // Sub-router Wi-Fi client behind eth4 -> show Wi-Fi band ONLY, without repeating sub-router name in list
  assert.equal(
    deviceConnectionType({ connection_type: 'wifi', wifi_band: '5G', mesh_parent: '问天BE6800 Pro+', interface: 'eth4' }),
    'wifi',
  )
  assert.equal(
    formatDeviceLinkLabel({ connection_type: 'wifi', wifi_band: '5G', mesh_parent: '问天BE6800 Pro+', interface: 'eth4' }),
    'Wi-Fi 5G',
  )

  // Sub-router wired client -> explicitly label sub-router wired connection (with optional port)
  assert.equal(
    formatDeviceLinkLabel({ connection_type: 'wired', mesh_parent: '问天BE6800 Pro+', interface: 'eth4' }),
    '问天BE6800 Pro+ · 有线',
  )
  assert.equal(
    formatDeviceLinkLabel({ connection_type: 'wired', port_label: 'LAN1', mesh_parent: '巡天BE3600 Pro 青云版', interface: 'eth3' }),
    '巡天BE3600 Pro 青云版 · 有线 LAN1',
  )

  // Mesh sub-router itself (directly on main router LAN4 -> "有线 LAN4", no "子路由 · LAN4" ambiguity)
  assert.equal(
    formatDeviceLinkLabel({ is_mesh_node: true, connection_type: 'wired', port_label: 'LAN4', interface: 'eth4' }),
    '有线 LAN4',
  )
  assert.equal(
    formatDeviceLinkLabel({ is_mesh_node: true, connection_type: 'wifi', wifi_band: '5G' }),
    '无线回程 5G',
  )
})

test('only physical LAN interfaces supply a local port label', () => {
  for (const iface of ['eth0', 'eth1.100', 'eth9', 'eth10']) {
    assert.equal(deviceConnectionType({ interface: iface }), '')
    assert.doesNotMatch(formatDeviceLinkLabel({ interface: iface }), /LAN/)
  }
  for (const iface of ['ath0', 'ra0', 'rai0']) {
    assert.equal(deviceConnectionType({ interface: iface }), 'wifi')
  }
  assert.equal(formatDeviceLinkLabel({ interface: 'eth8' }), '有线 LAN8')
  assert.equal(
    formatDeviceLinkLabel({ is_mesh_node: true, mesh_parent: '客厅', interface: 'eth4' }),
    '客厅 · 有线',
  )
  assert.equal(formatDeviceLinkLabel({ is_mesh_node: true }), '回程方式未知')
  assert.equal(formatDeviceLinkLabel({ is_mesh_node: true, mesh_parent: '客厅' }), '客厅 · 回程方式未知')
})
