package stewards

import (
	"context"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"zteplus/internal/model"
)

func TestParseMeshTopologySR1010WiredAndOffline(t *testing.T) {
	now := time.Date(2026, 12, 26, 5, 15, 0, 0, time.UTC)
	cfgXML := `<Tbl name="MultiAPCfg" RowCount="1"><Row No="0"><DM name="Mode" val="2"/><DM name="Enable" val="1"/><DM name="P1905DevNum" val="3"/></Row></Tbl>`
	p1905XML := `<Tbl name="P1905DeviceInfo" RowCount="4">
		<Row No="0"><DM name="MacAddr" val="aa:bb:cc:00:00:01"/><DM name="ModelName" val="ZXSLC SR7010"/><DM name="Active" val="1"/><DM name="Friendlyname" val="巡天BE3600 Pro 青云版"/></Row>
		<Row No="1"><DM name="MacAddr" val="aa:bb:cc:00:00:02"/><DM name="ModelName" val="ZXSLC SR7310"/><DM name="Active" val="1"/><DM name="Friendlyname" val="问天BE6800 Pro+"/></Row>
		<Row No="2"><DM name="MacAddr" val="aa:bb:cc:00:00:03"/><DM name="ModelName" val="ZXSLC SR7100"/><DM name="Active" val="0"/><DM name="Friendlyname" val="书房BE5100"/></Row>
		<Row No="3"><DM name="MacAddr" val="aa:bb:cc:00:00:99"/><DM name="ModelName" val=""/><DM name="Active" val="0"/><DM name="Friendlyname" val=""/></Row>
	</Tbl>`
	lanXML := `<Tbl name="LaninfoDev" RowCount="6">
		<Row No="0"><DM name="MACAddress" val="aa:bb:cc:00:00:01"/><DM name="IPAddress" val="192.0.2.11"/><DM name="Active" val="1"/><DM name="DevMeshType" val="2"/><DM name="InterfaceType" val="1"/><DM name="Interface" val="eth3"/><DM name="IFAliasName" val="LAN3"/><DM name="DownNegorate" val="2500000"/><DM name="UpNegorate" val="2500000"/><DM name="OnlineTime" val="68"/><DM name="LinkTime" val="` + strconv.FormatInt(now.Add(-time.Hour).UnixMilli(), 10) + `"/><DM name="ParentDeviceMac" val="aa:bb:cc:ff:ff:ff"/><DM name="ParentDeviceName" val="中兴星云 全屋组网系列"/></Row>
		<Row No="1"><DM name="MACAddress" val="aa:bb:cc:00:00:02"/><DM name="IPAddress" val="192.0.2.12"/><DM name="Active" val="1"/><DM name="DevMeshType" val="2"/><DM name="InterfaceType" val="1"/><DM name="Interface" val="eth4"/><DM name="IFAliasName" val="LAN4"/><DM name="DownNegorate" val="2500000"/><DM name="UpNegorate" val="2500000"/><DM name="OnlineTime" val="72"/><DM name="LinkTime" val="` + strconv.FormatInt(now.Add(-2*time.Hour).UnixMilli(), 10) + `"/><DM name="ParentDeviceMac" val="aa:bb:cc:ff:ff:ff"/><DM name="ParentDeviceName" val="中兴星云 全屋组网系列"/></Row>
		<Row No="2"><DM name="MACAddress" val="aa:bb:cc:00:00:03"/><DM name="IPAddress" val="192.0.2.13"/><DM name="Active" val="0"/><DM name="DevMeshType" val="2"/><DM name="InterfaceType" val="1"/><DM name="Interface" val="eth2"/><DM name="IFAliasName" val="LAN2"/></Row>
		<Row No="3"><DM name="MACAddress" val="11:22:33:44:55:01"/><DM name="Active" val="1"/><DM name="DevMeshType" val="3"/><DM name="ParentDeviceMac" val="aa:bb:cc:00:00:02"/></Row>
		<Row No="4"><DM name="MACAddress" val="11:22:33:44:55:02"/><DM name="Active" val="1"/><DM name="DevMeshType" val="3"/><DM name="ParentDeviceMac" val="aa:bb:cc:00:00:02"/></Row>
		<Row No="5"><DM name="MACAddress" val="11:22:33:44:55:03"/><DM name="Active" val="1"/><DM name="DevMeshType" val="1"/><DM name="ParentRunningRole" val="1"/><DM name="ParentDeviceMac" val="aa:bb:cc:ff:ff:ff"/></Row>
	</Tbl>`

	topo := ParseMeshTopology(cfgXML, p1905XML, lanXML, now)
	if topo == nil || !topo.Enabled || topo.Role != "master" {
		t.Fatalf("unexpected topology header: %+v", topo)
	}
	if topo.OnlineCount != 2 || topo.TotalCount != 3 || topo.MainClients != 1 {
		t.Fatalf("counts = online:%d total:%d main:%d, want 2/3/1", topo.OnlineCount, topo.TotalCount, topo.MainClients)
	}
	// Sorted: online first by client count desc, then offline.
	if topo.Nodes[0].Model != "ZXSLC SR7310" || topo.Nodes[0].ClientCount != 2 || topo.Nodes[0].LinkMbps != 2500 || topo.Nodes[0].PortLabel != "LAN4" || topo.Nodes[0].Backhaul != "wired" || topo.Nodes[0].IP != "192.0.2.12" || topo.Nodes[0].Hops != 1 || topo.Nodes[0].ParentName != "" {
		t.Fatalf("node[0] = %+v", topo.Nodes[0])
	}
	if topo.Nodes[1].Model != "ZXSLC SR7010" || topo.Nodes[1].ClientCount != 0 || !topo.Nodes[1].Online || topo.Nodes[1].UptimeSeconds != 3600 {
		t.Fatalf("node[1] = %+v", topo.Nodes[1])
	}
	if topo.Nodes[2].Model != "ZXSLC SR7100" || topo.Nodes[2].Online || topo.Nodes[2].Name != "书房BE5100" {
		t.Fatalf("node[2] offline = %+v", topo.Nodes[2])
	}
}

func TestParseMeshTopologyWirelessAndDaisyChain(t *testing.T) {
	cfgXML := `<Tbl name="MultiAPCfg" RowCount="1"><Row No="0"><DM name="Mode" val="2"/><DM name="Enable" val="1"/></Row></Tbl>`
	p1905XML := `<Tbl name="P1905DeviceInfo" RowCount="2">
		<Row No="0"><DM name="MacAddr" val="aa:bb:cc:00:00:10"/><DM name="ModelName" val="ZXSLC SR7310"/><DM name="Active" val="1"/><DM name="Friendlyname" val="客厅主节点"/></Row>
		<Row No="1"><DM name="MacAddr" val="aa:bb:cc:00:00:20"/><DM name="ModelName" val="ZXSLC SR7010"/><DM name="Active" val="1"/><DM name="Friendlyname" val="阳台子节点"/></Row>
	</Tbl>`
	lanXML := `<Tbl name="LaninfoDev" RowCount="2">
		<Row No="0"><DM name="MACAddress" val="aa:bb:cc:00:00:10"/><DM name="Active" val="1"/><DM name="DevMeshType" val="2"/><DM name="InterfaceType" val="1"/><DM name="IFAliasName" val="LAN1"/><DM name="DownNegorate" val="2500000"/></Row>
		<Row No="1"><DM name="MACAddress" val="aa:bb:cc:00:00:20"/><DM name="Active" val="1"/><DM name="DevMeshType" val="2"/><DM name="InterfaceType" val="2"/><DM name="Band" val="5G"/><DM name="Rssi" val="-58"/><DM name="DownNegorate" val="1201000"/><DM name="ParentDeviceMac" val="aa:bb:cc:00:00:10"/></Row>
	</Tbl>`

	topo := ParseMeshTopology(cfgXML, p1905XML, lanXML, time.Now())
	if topo == nil || len(topo.Nodes) != 2 {
		t.Fatalf("unexpected daisy-chain topo: %+v", topo)
	}
	var child model.MeshNode
	for _, n := range topo.Nodes {
		if n.Model == "ZXSLC SR7010" {
			child = n
		}
	}
	if child.Backhaul != "wireless" || child.Band != "5G" || child.RSSI != -58 || child.LinkMbps != 1201 || child.Hops != 2 || child.ParentName != "客厅主节点" {
		t.Fatalf("wireless daisy-chain child = %+v", child)
	}
}

func TestMeshObserverCachingAndDisabledBackoff(t *testing.T) {
	now := time.Date(2026, 12, 26, 5, 20, 0, 0, time.UTC)
	calls := 0
	obs := NewMeshObserver(func(context.Context) *model.MeshTopology {
		calls++
		return nil
	}, func() time.Time { return now })

	if got := obs.Snapshot(); got != nil {
		t.Fatalf("expected nil, got %+v", got)
	}
	now = now.Add(30 * time.Second)
	if got := obs.Snapshot(); got != nil || calls != 1 {
		t.Fatalf("expected 60s backoff cache hit, calls=%d", calls)
	}
	now = now.Add(35 * time.Second)
	obs.Snapshot()
	if calls != 2 {
		t.Fatalf("expected refresh after 60s, calls=%d", calls)
	}
}

func TestParseLaninfoDeviceLinksAndApplyMeta(t *testing.T) {
	now := time.Date(2026, 12, 27, 6, 30, 0, 0, time.UTC)
	meshNodes := map[string]string{
		"aa:bb:cc:00:00:01": "巡天BE3600 Pro 青云版",
		"aa:bb:cc:00:00:02": "问天BE6800 Pro+",
	}
	lanXML := `<Tbl name="LaninfoDev" RowCount="7">
		<Row No="0"><DM name="MACAddress" val="11:22:33:44:55:01"/><DM name="Active" val="1"/><DM name="DevMeshType" val="1"/><DM name="InterfaceType" val="1"/><DM name="Interface" val="eth2"/><DM name="IFAliasName" val="LAN2"/><DM name="Port" val="2"/><DM name="DirectBand" val="0"/><DM name="DirectRssi" val="0"/><DM name="DownNegorate" val="2500000"/><DM name="LinkTime" val="` + strconv.FormatInt(now.Add(-2*time.Hour).UnixMilli(), 10) + `"/><DM name="IPV6Addr" val="fe80::1;2001:db8::16;fd00::16;::"/><DM name="ParentRunningRole" val="1"/><DM name="ParentDeviceName" val="中兴星云"/></Row>
		<Row No="1"><DM name="MACAddress" val="11:22:33:44:55:02"/><DM name="Active" val="1"/><DM name="DevMeshType" val="3"/><DM name="InterfaceType" val="1"/><DM name="Interface" val="eth4"/><DM name="IFAliasName" val="SSID5"/><DM name="Port" val="4"/><DM name="DirectBand" val="2"/><DM name="DirectRssi" val="-56"/><DM name="DownNegorate" val="2401000"/><DM name="OnlineTimes" val="3600"/><DM name="LinkTime" val="` + strconv.FormatInt(now.Add(-90*time.Minute).UnixMilli(), 10) + `"/><DM name="IPV6Addr" val="fe80::2;fd00::22;::"/><DM name="ParentRunningRole" val="0"/><DM name="ParentDeviceMac" val="aa:bb:cc:00:00:02"/><DM name="ParentDeviceName" val="问天BE6800 Pro+"/></Row>
		<Row No="2"><DM name="MACAddress" val="11:22:33:44:55:03"/><DM name="Active" val="0"/><DM name="DevMeshType" val="3"/><DM name="InterfaceType" val="1"/><DM name="Interface" val="eth4"/><DM name="IFAliasName" val="SSID1"/><DM name="Port" val="4"/><DM name="DirectBand" val="0"/><DM name="DirectRssi" val="0"/><DM name="ParentRunningRole" val="0"/><DM name="ParentDeviceMac" val="aa:bb:cc:00:00:02"/><DM name="ParentDeviceName" val="问天BE6800 Pro+"/></Row>
		<Row No="3"><DM name="MACAddress" val="11:22:33:44:55:04"/><DM name="Active" val="1"/><DM name="DevMeshType" val="3"/><DM name="InterfaceType" val="1"/><DM name="Interface" val="eth4"/><DM name="IFAliasName" val=""/><DM name="Port" val="4"/><DM name="DirectBand" val="0"/><DM name="DirectRssi" val="0"/><DM name="ParentRunningRole" val="0"/><DM name="ParentDeviceMac" val="aa:bb:cc:00:00:02"/><DM name="ParentDeviceName" val="问天BE6800 Pro+"/></Row>
		<Row No="4"><DM name="MACAddress" val="11:22:33:44:55:05"/><DM name="Active" val="1"/><DM name="DevMeshType" val="3"/><DM name="InterfaceType" val="1"/><DM name="Interface" val="eth3"/><DM name="IFAliasName" val="LAN1"/><DM name="Port" val="3"/><DM name="DirectBand" val="0"/><DM name="DirectRssi" val="0"/><DM name="ParentRunningRole" val="0"/><DM name="ParentDeviceMac" val="aa:bb:cc:00:00:01"/><DM name="ParentDeviceName" val="巡天BE3600 Pro 青云版"/></Row>
		<Row No="5"><DM name="MACAddress" val="aa:bb:cc:00:00:02"/><DM name="Active" val="1"/><DM name="DevMeshType" val="2"/><DM name="InterfaceType" val="1"/><DM name="Interface" val="eth4"/><DM name="IFAliasName" val="LAN4"/><DM name="Port" val="4"/><DM name="ParentRunningRole" val="1"/></Row>
		<Row No="6"><DM name="MACAddress" val="11:22:33:44:55:06"/><DM name="Active" val="1"/><DM name="DevMeshType" val="1"/><DM name="InterfaceType" val="2"/><DM name="Interface" val="wlan4"/><DM name="Band" val="5G"/><DM name="Rssi" val="-48"/><DM name="MLOEnable" val="1"/><DM name="WifiMode" val="Wi-Fi 7"/><DM name="ParentRunningRole" val="1"/></Row>
	</Tbl>`

	links := ParseLaninfoDeviceLinks(lanXML, meshNodes, now)
	devs := []model.Device{
		{MAC: "11:22:33:44:55:01", Interface: "eth2", Online: true},
		{MAC: "11:22:33:44:55:02", Interface: "eth4", Online: true},
		{MAC: "11:22:33:44:55:03", Interface: "eth4", Online: true},
		{MAC: "11:22:33:44:55:04", Interface: "eth4", Online: true},
		{MAC: "11:22:33:44:55:05", Interface: "eth3", Online: true},
		{MAC: "aa:bb:cc:00:00:02", Interface: "eth4", Online: true},
		{MAC: "11:22:33:44:55:06", Interface: "wlan4", Online: true},
		{MAC: "11:22:33:44:55:99", Interface: "eth1", Online: true},
	}
	ApplyDeviceLinkMeta(devs, links)

	// 0: main-router wired LAN2 (carries real negotiated Ethernet rate, IPv6, and uptime)
	if devs[0].ConnectionType != "wired" || devs[0].PortLabel != "LAN2" || devs[0].MeshParent != "" || devs[0].LinkMbps != 2500 || devs[0].IPv6 != "2001:db8::16" || devs[0].UptimeSeconds != 7200 {
		t.Fatalf("main wired = %+v", devs[0])
	}
	// 1: sub-router 5G Wi-Fi (must NOT inherit eth4/LAN4 port label; falls back to ULA IPv6; uptime from LinkTime, never OnlineTimes)
	if devs[1].ConnectionType != "wifi" || devs[1].WiFiBand != "5G" || devs[1].PortLabel != "" || devs[1].MeshParent != "问天BE6800 Pro+" || devs[1].Signal != -56 || devs[1].LinkMbps != 2401 || devs[1].IPv6 != "fd00::22" || devs[1].UptimeSeconds != 5400 {
		t.Fatalf("sub-router wifi 5G = %+v", devs[1])
	}
	// 2: dormant row in LaninfoDev still identifies 2.4G Wi-Fi from SSID1 without stale RSSI
	if devs[2].ConnectionType != "wifi" || devs[2].WiFiBand != "2.4G" || devs[2].Signal != 0 || devs[2].PortLabel != "" {
		t.Fatalf("sub-router dormant wifi 2.4G = %+v", devs[2])
	}
	// 3: sub-router wired client without sub-router IFAliasName must NOT mislabel main router Port 4; no LinkTime => no uptime
	if devs[3].ConnectionType != "wired" || devs[3].MeshParent != "问天BE6800 Pro+" || devs[3].PortLabel != "" || devs[3].UptimeSeconds != 0 {
		t.Fatalf("sub-router wired no alias = %+v", devs[3])
	}
	// 4: sub-router wired client with explicit sub-router LAN1 alias
	if devs[4].ConnectionType != "wired" || devs[4].MeshParent != "巡天BE3600 Pro 青云版" || devs[4].PortLabel != "LAN1" {
		t.Fatalf("sub-router wired LAN1 = %+v", devs[4])
	}
	// 5: Mesh sub-router node itself
	if !devs[5].IsMeshNode || devs[5].MeshName != "问天BE6800 Pro+" || devs[5].ConnectionType != "wired" || devs[5].PortLabel != "LAN4" {
		t.Fatalf("mesh node = %+v", devs[5])
	}
	// 6: main-router MLO Wi-Fi
	if devs[6].ConnectionType != "wifi" || devs[6].WiFiBand != "MLO" || devs[6].MeshParent != "" || devs[6].Signal != -48 || devs[6].WiFiMode != "Wi-Fi 7" {
		t.Fatalf("main MLO wifi = %+v", devs[6])
	}
	// 7: fallback when absent from LaninfoDev
	if devs[7].ConnectionType != "wired" || devs[7].PortLabel != "LAN1" {
		t.Fatalf("fallback wired = %+v", devs[7])
	}
}

func TestMeshDataObserverSharesSingleFetchCache(t *testing.T) {
	now := time.Date(2026, 12, 26, 5, 25, 0, 0, time.UTC)
	calls := 0
	obs := NewMeshDataObserver(func(context.Context) MeshSnapshotResult {
		calls++
		return MeshSnapshotResult{
			Topology: &model.MeshTopology{Enabled: true, Nodes: []model.MeshNode{{MAC: "aa:bb:cc:00:00:01"}}},
			ClientLinks: map[string]DeviceLinkMeta{
				"11:22:33:44:55:01": {Active: true, ConnectionType: "wired", PortLabel: "LAN2"},
			},
		}
	}, func() time.Time { return now })

	if topo := obs.Snapshot(); topo == nil || len(topo.Nodes) != 1 {
		t.Fatalf("expected topology, got %+v", topo)
	}
	links := obs.ClientLinks()
	if calls != 1 || links["11:22:33:44:55:01"].PortLabel != "LAN2" {
		t.Fatalf("expected shared cache hit (calls=%d), links=%+v", calls, links)
	}
}

func TestNormalizeMeshBandWhitelist(t *testing.T) {
	for raw, want := range map[string]string{
		"2.4G": "2.4G", "5G": "5G", "6G": "6G", "MLO": "MLO",
		// Placeholders / bare DirectBand codes must not read as Wi-Fi.
		"NULL": "", "None": "", "-1": "", "N/A": "", "0": "", "": "",
		"1": "", "2": "", "3": "", "5": "",
		"2.5G": "", "15G": "", "notMLO": "", "6.1": "", " 5GHz ": "5G",
	} {
		if got := normalizeMeshBand(raw); got != want {
			t.Fatalf("normalizeMeshBand(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestParseLaninfoWirelessBackhaulSubRouterWiredClient(t *testing.T) {
	now := time.Date(2026, 12, 27, 7, 0, 0, 0, time.UTC)
	meshNodes := map[string]string{"aa:bb:cc:00:00:02": "问天BE6800 Pro+"}
	// Client on the sub-router's physical LAN1, but the sub-router's
	// wireless backhaul leaks wlan7 / InterfaceType=2 / Band=5G into
	// the main router's view. Explicit LAN1 + no DirectBand/DirectRssi
	// must win and classify as wired.
	lanXML := `<Tbl name="LaninfoDev" RowCount="1">
		<Row No="0"><DM name="MACAddress" val="11:22:33:44:55:07"/><DM name="Active" val="1"/><DM name="DevMeshType" val="3"/><DM name="InterfaceType" val="2"/><DM name="Interface" val="wlan7"/><DM name="IFAliasName" val="LAN1"/><DM name="Band" val="5G"/><DM name="DirectBand" val="0"/><DM name="DirectRssi" val="0"/><DM name="ParentRunningRole" val="0"/><DM name="ParentDeviceMac" val="aa:bb:cc:00:00:02"/><DM name="ParentDeviceName" val="问天BE6800 Pro+"/></Row>
	</Tbl>`
	for _, extra := range []string{"", `<DM name="Rssi" val="-47"/>`, `<DM name="MLOEnable" val="1"/>`} {
		xml := strings.Replace(lanXML, "</Row>", extra+"</Row>", 1)
		links := ParseLaninfoDeviceLinks(xml, meshNodes, now)
		got := links["11:22:33:44:55:07"]
		if got.ConnectionType != "wired" || got.PortLabel != "LAN1" || got.WiFiBand != "" || got.MeshParent != "问天BE6800 Pro+" {
			t.Fatalf("wireless-backhaul sub-router wired client = %+v", got)
		}
	}
	unnamed := strings.Replace(lanXML, "问天BE6800 Pro+", "", 1)
	got := ParseLaninfoDeviceLinks(unnamed, nil, now)["11:22:33:44:55:07"]
	if got.MeshParent != "aa:bb:cc:00:00:02" {
		t.Fatalf("unnamed parent: %+v", got)
	}
	for field, value := range map[string]string{"DirectBand": "2", "DirectRssi": "-45"} {
		xml := strings.Replace(lanXML, field+`" val="0"`, field+`" val="`+value+`"`, 1)
		if got := ParseLaninfoDeviceLinks(xml, meshNodes, now)["11:22:33:44:55:07"]; got.ConnectionType != "wifi" {
			t.Fatalf("direct Wi-Fi evidence: %+v", got)
		}
	}
}

func TestMeshObserverDisabledBackoffWithClientLinks(t *testing.T) {
	now := time.Date(2026, 12, 27, 7, 5, 0, 0, time.UTC)
	calls := 0
	obs := NewMeshDataObserver(func(context.Context) MeshSnapshotResult {
		calls++
		return MeshSnapshotResult{
			MeshDisabled: true,
			ClientLinks:  map[string]DeviceLinkMeta{"11:22:33:44:55:01": {Active: true, ConnectionType: "wired"}},
		}
	}, func() time.Time { return now })

	obs.ClientLinks()
	now = now.Add(30 * time.Second)
	obs.ClientLinks()
	if calls != 1 {
		t.Fatalf("expected 60s disabled backoff despite ClientLinks, calls=%d", calls)
	}
	now = now.Add(35 * time.Second)
	obs.ClientLinks()
	if calls != 2 {
		t.Fatalf("expected refresh after 60s, calls=%d", calls)
	}
}

func TestTwoHopMeshPort(t *testing.T) {
	const parent = "aa:bb:cc:00:00:02"
	const child = "aa:bb:cc:00:00:03"
	xml := `<Tbl name="LaninfoDev" RowCount="1"><Row No="0"><DM name="MACAddress" val="aa:bb:cc:00:00:03"/><DM name="DevMeshType" val="2"/><DM name="ParentDeviceMac" val="aa:bb:cc:00:00:02"/><DM name="Interface" val="eth4"/><DM name="Port" val="4"/></Row></Tbl>`
	got := ParseLaninfoDeviceLinks(xml, map[string]string{parent: "upstairs"}, time.Now())[child]
	if got.MeshParent != "upstairs" || got.PortLabel != "" || got.ConnectionType != "wired" {
		t.Fatalf("two-hop node: %+v", got)
	}
}

func TestConcurrentMeshSnapshotsAndLinks(t *testing.T) {
	var calls atomic.Int32
	entered, release, done := make(chan struct{}, 2), make(chan struct{}), make(chan struct{}, 2)
	obs := NewMeshDataObserver(func(context.Context) MeshSnapshotResult {
		calls.Add(1)
		<-release
		return MeshSnapshotResult{ClientLinks: map[string]DeviceLinkMeta{"client": {Active: true}}}
	}, func() time.Time {
		select {
		case entered <- struct{}{}:
		default:
		}
		return time.Unix(100, 0)
	})
	go func() { obs.Snapshot(); done <- struct{}{} }()
	go func() { links := obs.ClientLinks(); delete(links, "client"); done <- struct{}{} }()
	<-entered
	<-entered
	close(release)
	<-done
	<-done
	if !obs.ClientLinks()["client"].Active || calls.Load() != 1 {
		t.Fatalf("cache mutated or duplicate calls: %d", calls.Load())
	}
}

func TestParseLaninfoSubRouterDirectBandBeatsBackhaulBand(t *testing.T) {
	now := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	meshNodes := map[string]string{"aa:bb:cc:00:00:02": "问天BE6800 Pro+"}
	cases := []struct {
		name       string
		backhaul   string
		directBand string
		mlo        string
		wantBand   string
	}{
		{name: "5G backhaul + 2.4G client", backhaul: "5G", directBand: "1", wantBand: "2.4G"},
		{name: "2.4G backhaul + 5G client", backhaul: "2.4G", directBand: "2", wantBand: "5G"},
		{name: "MLO backhaul + 2.4G client", backhaul: "5G", directBand: "1", mlo: "1", wantBand: "2.4G"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mloAttr := ""
			if tc.mlo != "" {
				mloAttr = `<DM name="MLOEnable" val="` + tc.mlo + `"/>`
			}
			xml := `<Tbl name="LaninfoDev" RowCount="1"><Row No="0">` +
				`<DM name="MACAddress" val="11:22:33:44:55:20"/><DM name="Active" val="1"/>` +
				`<DM name="DevMeshType" val="3"/><DM name="InterfaceType" val="2"/><DM name="Interface" val="wlan7"/>` +
				`<DM name="Band" val="` + tc.backhaul + `"/><DM name="DirectBand" val="` + tc.directBand + `"/><DM name="DirectRssi" val="-55"/>` +
				mloAttr +
				`<DM name="ParentRunningRole" val="0"/><DM name="ParentDeviceMac" val="aa:bb:cc:00:00:02"/>` +
				`</Row></Tbl>`
			got := ParseLaninfoDeviceLinks(xml, meshNodes, now)["11:22:33:44:55:20"]
			if got.ConnectionType != "wifi" || got.WiFiBand != tc.wantBand || got.MeshParent != "问天BE6800 Pro+" {
				t.Fatalf("got %+v, want wifi/%s", got, tc.wantBand)
			}
		})
	}
}

func TestApplyDeviceLinkMetaLiveWiFiBeatsStaleWiredAndProtectsTwoHopPort(t *testing.T) {
	links := map[string]DeviceLinkMeta{
		"11:22:33:44:55:30": {
			Active:         false,
			ConnectionType: "wired",
			PortLabel:      "LAN1",
			MeshParent:     "书房节点",
			MeshParentMAC:  "aa:bb:cc:00:00:02",
			IPv6:           "2001:db8::30",
		},
		"aa:bb:cc:00:00:03": {
			Active:        true,
			IsMeshNode:    true,
			MeshName:      "阳台节点",
			MeshParent:    "upstairs",
			MeshParentMAC: "aa:bb:cc:00:00:02",
		},
	}
	devs := []model.Device{
		{
			MAC:        "11:22:33:44:55:30",
			Online:     true,
			Interface:  "wlan4",
			RateSource: "wifi",
			Signal:     -51,
			LinkMbps:   1201,
		},
		{
			MAC:       "aa:bb:cc:00:00:03",
			Online:    true,
			Interface: "eth4",
		},
	}
	ApplyDeviceLinkMeta(devs, links)

	if devs[0].ConnectionType != "wifi" || devs[0].PortLabel != "" || devs[0].MeshParent != "" || devs[0].MeshParentMAC != "" || devs[0].LinkMbps != 1201 || devs[0].IPv6 != "2001:db8::30" {
		t.Fatalf("live Wi-Fi overridden by stale wired row: %+v", devs[0])
	}
	if devs[1].PortLabel != "" || devs[1].MeshParent != "upstairs" || !devs[1].IsMeshNode {
		t.Fatalf("two-hop node inherited main-router LAN port: %+v", devs[1])
	}
}

func TestMeshObserverMissingTopologyKeepsDisabledBackoff(t *testing.T) {
	now := time.Date(2026, 12, 27, 8, 10, 0, 0, time.UTC)
	calls := 0
	obs := NewMeshDataObserver(func(context.Context) MeshSnapshotResult {
		calls++
		return MeshSnapshotResult{
			MeshDisabled: false,
			Topology:     nil,
			ClientLinks:  map[string]DeviceLinkMeta{"11:22:33:44:55:01": {Active: true, ConnectionType: "wired"}},
		}
	}, func() time.Time { return now })

	obs.ClientLinks()
	now = now.Add(30 * time.Second)
	obs.ClientLinks()
	if calls != 1 {
		t.Fatalf("expected 60s backoff when Topology is nil even with ClientLinks, calls=%d", calls)
	}
	now = now.Add(35 * time.Second)
	obs.ClientLinks()
	if calls != 2 {
		t.Fatalf("expected refresh after 60s, calls=%d", calls)
	}
}

func TestParseMeshTopologyWithP1905AndLaninfoAliases(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	cfgXML := `<Tbl name="MultiAPCfg" RowCount="1"><Row No="0"><DM name="Enable" val="1"/><DM name="Mode" val="2"/></Row></Tbl>`
	p1905XML := `<Tbl name="P1905DeviceInfo" RowCount="3">
		<Row No="0">
			<DM name="MacAddr" val="AA:BB:CC:00:00:01"/>
			<DM name="ModelName" val="ZXSLC SR7310"/>
			<DM name="Friendlyname" val="问天BE6800 Pro+"/>
			<DM name="Active" val="1"/>
		</Row>
		<Row No="1">
			<DM name="MacAddr" val="AA:BB:CC:00:00:02"/>
			<DM name="ModelName" val="ZXSLC SR7011"/>
			<DM name="Friendlyname" val="巡天BE3600 Pro"/>
			<DM name="Active" val="1"/>
		</Row>
		<Row No="2">
			<DM name="MacAddr" val="AA:BB:CC:00:00:03"/>
			<DM name="ModelName" val="ZXSLC SR7100"/>
			<DM name="Friendlyname" val="巡天BE5100"/>
			<DM name="Active" val="1"/>
		</Row>
	</Tbl>`
	p1905AliasXML := `<Tbl name="P1905DeviceAlias" RowCount="2">
		<Row No="0">
			<DM name="InstIdentity" val="aa:bb:cc:00:00:01"/>
			<DM name="Alias" val="卧室子路由"/>
		</Row>
		<Row No="1">
			<DM name="MacAddr" val="aa:bb:cc:00:00:03"/>
			<DM name="Alias" val="null"/>
		</Row>
	</Tbl>`
	lanXML := `<Tbl name="LaninfoDev" RowCount="4">
		<Row No="0">
			<DM name="MACAddress" val="aa:bb:cc:00:00:01"/>
			<DM name="IPAddress" val="192.168.5.20"/>
			<DM name="Active" val="1"/>
			<DM name="DevMeshType" val="2"/>
			<DM name="InterfaceType" val="1"/>
			<DM name="Interface" val="eth4"/>
			<DM name="AliasName" val="旧名字"/>
		</Row>
		<Row No="1">
			<DM name="MACAddress" val="aa:bb:cc:00:00:02"/>
			<DM name="IPAddress" val="192.168.5.21"/>
			<DM name="Active" val="1"/>
			<DM name="DevMeshType" val="2"/>
			<DM name="InterfaceType" val="2"/>
			<DM name="Band" val="5G"/>
			<DM name="ParentDeviceMac" val="aa:bb:cc:00:00:01"/>
			<DM name="AliasName" val="书房节点"/>
		</Row>
		<Row No="2">
			<DM name="MACAddress" val="aa:bb:cc:00:00:03"/>
			<DM name="IPAddress" val="192.168.5.22"/>
			<DM name="Active" val="1"/>
			<DM name="DevMeshType" val="2"/>
			<DM name="InterfaceType" val="1"/>
			<DM name="DevName" val="巡天BE5100"/>
		</Row>
		<Row No="3">
			<DM name="MACAddress" val="11:22:33:44:55:66"/>
			<DM name="IPAddress" val="192.168.5.88"/>
			<DM name="Active" val="1"/>
			<DM name="DevMeshType" val="3"/>
			<DM name="ParentDeviceMac" val="aa:bb:cc:00:00:01"/>
			<DM name="Band" val="5G"/>
		</Row>
	</Tbl>`

	topo := ParseMeshTopologyWithAliases(cfgXML, p1905XML, p1905AliasXML, lanXML, now)
	if topo == nil || len(topo.Nodes) != 3 {
		t.Fatalf("expected 3 nodes, got %+v", topo)
	}
	byMAC := map[string]model.MeshNode{}
	for _, n := range topo.Nodes {
		byMAC[n.MAC] = n
	}
	// Node 1: P1905DeviceAlias wins over LaninfoDev.AliasName and Friendlyname.
	if n := byMAC["aa:bb:cc:00:00:01"]; n.Name != "卧室子路由" || n.StockName != "卧室子路由" || n.StockAlias != "卧室子路由" {
		t.Fatalf("node1 mismatch: %+v", n)
	}
	// Node 2: falls back to LaninfoDev.AliasName and inherits 2-hop ParentName from node 1's alias.
	if n := byMAC["aa:bb:cc:00:00:02"]; n.Name != "书房节点" || n.StockName != "书房节点" || n.StockAlias != "书房节点" || n.ParentName != "卧室子路由" || n.Hops != 2 {
		t.Fatalf("node2 mismatch: %+v", n)
	}
	// Node 3: placeholder "null" ignored and factory DevName matching Friendlyname does not forge StockAlias.
	if n := byMAC["aa:bb:cc:00:00:03"]; n.Name != "巡天BE5100" || n.StockName != "巡天BE5100" || n.StockAlias != "" {
		t.Fatalf("node3 mismatch: %+v", n)
	}

	nodeNames := map[string]string{}
	nodeStockAliases := map[string]string{}
	for _, n := range topo.Nodes {
		nodeNames[n.MAC] = n.Name
		if n.StockAlias != "" {
			nodeStockAliases[n.MAC] = n.StockAlias
		}
	}
	links := ParseLaninfoDeviceLinksWithAliases(lanXML, nodeNames, nodeStockAliases, now)
	if m := links["aa:bb:cc:00:00:01"]; !m.IsMeshNode || m.StockAlias != "卧室子路由" || m.MeshName != "卧室子路由" {
		t.Fatalf("node1 link meta mismatch: %+v", m)
	}
	if m := links["11:22:33:44:55:66"]; m.MeshParent != "卧室子路由" || m.MeshParentMAC != "aa:bb:cc:00:00:01" {
		t.Fatalf("client link meta should inherit stock node alias, got %+v", m)
	}
}
