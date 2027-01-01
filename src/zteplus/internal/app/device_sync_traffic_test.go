package app

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/dnsguard"
	"zteplus/internal/model"
	"zteplus/internal/server"
	"zteplus/internal/stewards"
	"zteplus/internal/stockweb"
)

func TestAppSyncStockAliasesAndPushBack(t *testing.T) {
	var mu sync.Mutex
	pushed := map[string]string{}
	rejectRename := false

	stockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		tag := q.Get("_tag")
		switch tag {
		case "":
			w.Header().Set("x_xsrf_token", "tok1")
			fmt.Fprint(w, "<html></html>")
		case "login_token_json":
			fmt.Fprint(w, `{"_sessionToken":"tok1","logintoken":"salt"}`)
		case "login_entry":
			w.Header().Set("Set-Cookie", "SID=s1; Path=/")
			fmt.Fprint(w, `{"sess_token":"tok2"}`)
		case "vue_nowversion_lua":
			fmt.Fprint(w, `<ajax_response_xml_root><IF_ERRORID>0</IF_ERRORID><IF_ERRORSTR>SUCC</IF_ERRORSTR><OBJ_DEVINFO_ID><Instance><ParaName>ModelName</ParaName><ParaValue>ZXSLC SR7100</ParaValue></Instance></OBJ_DEVINFO_ID></ajax_response_xml_root>`)
		case "vue_logout_data":
			fmt.Fprint(w, `{"need_refresh":true}`)
		case "localnet_lan_detailinfo_lua":
			_ = r.ParseForm()
			mu.Lock()
			fail := rejectRename
			if !fail {
				pushed[strings.ToLower(r.FormValue("MACAddress"))] = r.FormValue("DevName")
			}
			mu.Unlock()
			if fail {
				fmt.Fprint(w, `<ajax_response_xml_root><IF_ERRORID>-1</IF_ERRORID><IF_ERRORSTR>FAIL</IF_ERRORSTR></ajax_response_xml_root>`)
				return
			}
			fmt.Fprint(w, `<ajax_response_xml_root><IF_ERRORID>0</IF_ERRORID><IF_ERRORSTR>SUCC</IF_ERRORSTR></ajax_response_xml_root>`)
		default:
			fmt.Fprint(w, `<ajax_response_xml_root><IF_ERRORID>0</IF_ERRORID><IF_ERRORSTR>SUCC</IF_ERRORSTR></ajax_response_xml_root>`)
		}
	}))
	defer stockSrv.Close()

	dir := t.TempDir()
	arp := filepath.Join(dir, "arp")
	if err := os.WriteFile(arp, []byte(
		"IP address HW type Flags HW address Mask Device\n"+
			"192.168.5.11 0x1 0x2 02:11:22:33:44:01 * br0\n"+
			"192.168.5.12 0x1 0x2 02:11:22:33:44:02 * br0\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}

	sw := stockweb.NewService(stockweb.ServiceOptions{
		BaseURL:  stockSrv.URL,
		CredPath: filepath.Join(dir, "stock-web.cred"),
	})
	a := newTestApp(t)
	a.stockWeb = sw
	a.devs = stewards.NewDeviceRegistry(arp, "", map[string]config.DeviceOverride{
		"02:11:22:33:44:01": {Alias: "旧名称", Role: "adblock_only"},
		"02:11:22:33:44:02": {Alias: "本地保留名", Role: "adblock_only"},
	}, time.Now)
	a.devs.Refresh()
	a.mesh = stewards.NewMeshDataObserver(func(context.Context) stewards.MeshSnapshotResult {
		return stewards.MeshSnapshotResult{
			MeshDisabled: true,
			ClientLinks: map[string]stewards.DeviceLinkMeta{
				"02:11:22:33:44:01": {Active: true, StockAlias: "客厅电视"},
				"02:11:22:33:44:02": {Active: true, StockAlias: ""},
			},
		}
	}, time.Now)

	// 1. Direct overwrite sync updates 01 and leaves 02 untouched.
	res, err := a.SyncStockAliases(t.Context())
	if err != nil {
		t.Fatalf("SyncStockAliases: %v", err)
	}
	if !res.OK || res.Updated != 1 || res.Skipped != 1 {
		t.Fatalf("unexpected sync result: %+v", res)
	}
	cfgDevs := a.store.Get().Devices
	if cfgDevs["02:11:22:33:44:01"].Alias != "客厅电视" {
		t.Fatalf("persisted alias for 01 = %q, want 客厅电视", cfgDevs["02:11:22:33:44:01"].Alias)
	}
	if cfgDevs["02:11:22:33:44:02"].Alias != "" && cfgDevs["02:11:22:33:44:02"].Alias != "本地保留名" {
		t.Fatalf("unexpected alias for 02: %q", cfgDevs["02:11:22:33:44:02"].Alias)
	}
	if d, ok := a.devs.Get("02:11:22:33:44:02"); !ok || d.Alias != "本地保留名" {
		t.Fatalf("device 02 alias changed unexpectedly: %+v", d)
	}

	// 1b. Pushing device alias before saving stock :80 credential returns clear guidance
	// noting that AI MCP does not need to be enabled.
	if err := a.SetStockDeviceName(t.Context(), "02:11:22:33:44:01", "未验证测试"); err == nil ||
		!strings.Contains(err.Error(), "尚未验证并保存原厂后台密码") ||
		!strings.Contains(err.Error(), "无需开启 AI 接口") {
		t.Fatalf("SetStockDeviceName without saved credential = %v, want unsaved credential guidance", err)
	}

	// 1c. VerifyStockWeb(enable=false) clears any stale AllowStockWeb=true left behind when
	// stock-web.cred was absent so save-only never silently re-enables AI :80 access.
	if err := a.store.Update(func(c *config.Config) error {
		c.AI.AllowStockWeb = true
		return nil
	}); err != nil {
		t.Fatalf("seed stale AllowStockWeb: %v", err)
	}
	aiStatus, err := a.VerifyStockWeb(t.Context(), "admin-pass", false, false)
	if err != nil {
		t.Fatalf("VerifyStockWeb(enable=false): %v", err)
	}
	if aiStatus.AllowStockWeb || aiStatus.StockWeb.Enabled || !aiStatus.StockWeb.CredentialSaved {
		t.Fatalf("VerifyStockWeb(enable=false) = %+v, want saved=true and allow_stock_web/enabled=false", aiStatus)
	}
	if !a.StockWebCredentialSaved() {
		t.Fatal("expected StockWebCredentialSaved=true")
	}
	newAlias := "主卧电视"
	dev, err := a.UpdateDevice("02:11:22:33:44:01", server.DevicePatch{
		Alias:     &newAlias,
		SyncStock: true,
	})
	if err != nil {
		t.Fatalf("UpdateDevice: %v", err)
	}
	if dev.Alias != "主卧电视" || dev.StockSyncOK == nil || !*dev.StockSyncOK {
		t.Fatalf("expected synced push-back success, got %+v", dev)
	}
	mu.Lock()
	gotPushed := pushed["02:11:22:33:44:01"]
	mu.Unlock()
	if gotPushed != "主卧电视" {
		t.Fatalf("stock :80 received DevName=%q, want 主卧电视", gotPushed)
	}

	// 3. When stock :80 rejects the rename, local save still succeeds (fail-soft).
	mu.Lock()
	rejectRename = true
	mu.Unlock()
	alias2 := "书房电视"
	dev2, err := a.UpdateDevice("02:11:22:33:44:01", server.DevicePatch{
		Alias:     &alias2,
		SyncStock: true,
	})
	if err != nil {
		t.Fatalf("UpdateDevice should not fail when stock push-back fails: %v", err)
	}
	if dev2.Alias != "书房电视" || dev2.StockSyncOK == nil || *dev2.StockSyncOK || dev2.StockSyncError == "" {
		t.Fatalf("expected local save + stock_sync_ok=false, got %+v", dev2)
	}
	if a.store.Get().Devices["02:11:22:33:44:01"].Alias != "书房电视" {
		t.Fatal("local config alias was rolled back on stock push failure")
	}
}

func TestAppDeviceTrafficPersistsAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	runDir := filepath.Join(dir, "run")
	now := time.Date(2026, 12, 28, 15, 0, 0, 0, time.Local)

	opts := Options{
		ConfigPath:      cfgPath,
		RuntimeDir:      runDir,
		PluginDir:       filepath.Join(dir, "plugins"),
		PluginConfigDir: filepath.Join(dir, "plugin-cfg"),
		BinDir:          filepath.Join(dir, "bin"),
		Plane:           &fakePlane{},
		NoClockWrite:    true,
		Now:             func() time.Time { return now },
		FreeSpace:       func(string) (int64, error) { return 30 << 20, nil },
	}
	a1, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	a1.devTraffic.RecordDelta("02:aa:bb:cc:dd:11", 4096, 8192, "wifi", now)
	a1.MarkDeviceTrafficExported()
	if err := a1.Close(t.Context()); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Re-open App against the same config directory and verify ledger reloaded.
	a2, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer a2.Close(t.Context())
	rep := a2.DeviceTraffic(7, false)
	if len(rep.Devices) != 1 || rep.Devices[0].RxBytes != 4096 || rep.Devices[0].TxBytes != 8192 {
		t.Fatalf("reloaded DeviceTraffic mismatch: %+v", rep)
	}
	if rep.LastExportedAt == "" || rep.ExportOverdue {
		t.Fatalf("reloaded export timestamp mismatch: %+v", rep)
	}
}

type fakeAppAccessDevCmd struct {
	mu  sync.Mutex
	xml string
}

func (f *fakeAppAccessDevCmd) Run(_ context.Context, _ string, args ...string) ([]byte, []byte, error) {
	f.mu.Lock()
	xml := f.xml
	f.mu.Unlock()
	if len(args) >= 4 && args[3] == "AccessDev" && xml != "" {
		return []byte(xml), nil, nil
	}
	return nil, nil, nil
}

func startMockUDPDNS(t *testing.T, ip [4]byte) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 17 {
				continue
			}
			// Find end of QNAME (0x00) + QTYPE(2) + QCLASS(2).
			idx := 12
			for idx < n && buf[idx] != 0 {
				idx += int(buf[idx]) + 1
			}
			qEnd := idx + 5
			if qEnd > n {
				continue
			}
			resp := make([]byte, 0, qEnd+16)
			resp = append(resp, buf[0], buf[1], 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)
			resp = append(resp, buf[12:qEnd]...)
			resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04)
			resp = append(resp, ip[:]...)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func buildTestAQuery(id uint16, domain string) []byte {
	q := binary.BigEndian.AppendUint16(nil, id)
	q = append(q, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	for _, label := range strings.Split(strings.TrimSuffix(domain, "."), ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	return append(q, 0x00, 0x00, 0x01, 0x00, 0x01)
}

func TestAppDiscoveryCalibratesBeforeDNSObserveAndPreservesPluginRoute(t *testing.T) {
	const (
		mac      = "02:11:22:33:44:55"
		clientIP = "192.168.5.42"
	)
	pluginIP := [4]byte{198, 18, 0, 42}
	defaultIP := [4]byte{198, 18, 0, 1}
	pluginAddr := startMockUDPDNS(t, pluginIP)
	defaultAddr := startMockUDPDNS(t, defaultIP)

	dir := t.TempDir()
	arp := filepath.Join(dir, "arp")
	if err := os.WriteFile(arp, []byte(
		"IP address HW type Flags HW address Mask Device\n"+
			clientIP+" 0x1 0x2 "+mac+" * br0\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}

	a := newTestApp(t)
	cmd := &fakeAppAccessDevCmd{
		xml: `<Tbl name="AccessDev"><Row No="0"><DM name="MACAddress" val="` + mac + `"/><DM name="IPAddress" val="` + clientIP + `"/><DM name="Interface" val="eth1"/><DM name="Active" val="1"/></Row></Tbl>`,
	}
	a.devs = stewards.NewDeviceRegistry(arp, "", nil, time.Now)
	a.devs.SetCommandRunner(cmd)
	a.dns = dnsguard.New(dnsguard.Config{Upstream: defaultAddr})
	if err := a.dns.AttachPluginDNS("dev-plugin", pluginAddr, dnsguard.PluginDNSScope{
		Mode:    "devices",
		Devices: []string{mac},
	}); err != nil {
		t.Fatalf("AttachPluginDNS: %v", err)
	}

	var (
		meshMu     sync.Mutex
		meshActive bool
	)
	a.mesh = stewards.NewMeshDataObserver(func(context.Context) stewards.MeshSnapshotResult {
		meshMu.Lock()
		active := meshActive
		meshMu.Unlock()
		return stewards.MeshSnapshotResult{
			MeshDisabled: true,
			ClientLinks: map[string]stewards.DeviceLinkMeta{
				mac: {Active: active, ConnectionType: "wired"},
			},
		}
	}, time.Now)

	queryAnswerIP := func() [4]byte {
		resp := a.dns.Process(buildTestAQuery(0x1234, "plugin-check.example"), clientIP, "udp")
		if len(resp) < 4 {
			t.Fatalf("short DNS response: %d bytes", len(resp))
		}
		return [4]byte{resp[len(resp)-4], resp[len(resp)-3], resp[len(resp)-2], resp[len(resp)-1]}
	}

	// 1. Fresh AccessDev Active=1 + stale cached LaninfoDev Active=0 must keep
	//    the client online and routed to its per-device DNS plugin across rounds.
	for round := 0; round < 3; round++ {
		devs, started := a.discoverDevices()
		a.applyDeviceTraffic(devs, true, started)
		if got := queryAnswerIP(); got != pluginIP {
			t.Fatalf("round %d routed to %v, want plugin %v", round, got, pluginIP)
		}
	}

	// 2. Without AccessDev, ARP-only suppression drops the plugin route while
	//    LaninfoDev Active=0, and restores it on the SAME discovery round when
	//    LaninfoDev flips back to Active=1 (no one-round lag).
	cmd.mu.Lock()
	cmd.xml = ""
	cmd.mu.Unlock()
	devs, started := a.discoverDevices()
	a.applyDeviceTraffic(devs, true, started)
	if got := queryAnswerIP(); got != defaultIP {
		t.Fatalf("suppressed ARP-only client routed to %v, want default %v", got, defaultIP)
	}

	meshMu.Lock()
	meshActive = true
	meshMu.Unlock()
	_ = a.mesh.ForceClientLinks()
	devs, started = a.discoverDevices()
	a.applyDeviceTraffic(devs, true, started)
	if got := queryAnswerIP(); got != pluginIP {
		t.Fatalf("recovered ARP-only client lagged behind calibration: got %v, want plugin %v", got, pluginIP)
	}
}

func TestAppMeshNodeLocalRenameAndReadOnlyStockSync(t *testing.T) {
	var pushCalls int
	stockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("_tag") {
		case "":
			w.Header().Set("x_xsrf_token", "tok1")
			fmt.Fprint(w, "<html></html>")
		case "login_token_json":
			fmt.Fprint(w, `{"_sessionToken":"tok1","logintoken":"salt"}`)
		case "login_entry":
			w.Header().Set("Set-Cookie", "SID=s1; Path=/")
			fmt.Fprint(w, `{"sess_token":"tok2"}`)
		case "vue_nowversion_lua":
			fmt.Fprint(w, `<ajax_response_xml_root><IF_ERRORID>0</IF_ERRORID><IF_ERRORSTR>SUCC</IF_ERRORSTR><OBJ_DEVINFO_ID><Instance><ParaName>ModelName</ParaName><ParaValue>ZXSLC SR7100</ParaValue></Instance></OBJ_DEVINFO_ID></ajax_response_xml_root>`)
		case "vue_logout_data":
			fmt.Fprint(w, `{"need_refresh":true}`)
		case "localnet_lan_detailinfo_lua":
			pushCalls++
			fmt.Fprint(w, `<ajax_response_xml_root><IF_ERRORID>0</IF_ERRORID><IF_ERRORSTR>SUCC</IF_ERRORSTR></ajax_response_xml_root>`)
		default:
			fmt.Fprint(w, `<ajax_response_xml_root><IF_ERRORID>0</IF_ERRORID><IF_ERRORSTR>SUCC</IF_ERRORSTR></ajax_response_xml_root>`)
		}
	}))
	defer stockSrv.Close()

	dir := t.TempDir()
	arp := filepath.Join(dir, "arp")
	if err := os.WriteFile(arp, []byte(
		"IP address HW type Flags HW address Mask Device\n"+
			"192.168.5.20 0x1 0x2 aa:bb:cc:00:00:01 * br0\n"+
			"192.168.5.88 0x1 0x2 02:22:33:44:55:66 * br0\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}

	sw := stockweb.NewService(stockweb.ServiceOptions{
		BaseURL:  stockSrv.URL,
		CredPath: filepath.Join(dir, "stock-web.cred"),
	})
	a := newTestApp(t)
	a.stockWeb = sw
	if _, err := a.VerifyStockWeb(t.Context(), "admin-pass", false, false); err != nil {
		t.Fatalf("VerifyStockWeb: %v", err)
	}
	a.devs = stewards.NewDeviceRegistry(arp, "", nil, time.Now)
	a.devs.Refresh()
	offlineStockName := "阁楼节点"
	a.mesh = stewards.NewMeshDataObserver(func(context.Context) stewards.MeshSnapshotResult {
		return stewards.MeshSnapshotResult{
			Topology: &model.MeshTopology{
				Enabled:     true,
				Role:        "master",
				OnlineCount: 1,
				TotalCount:  2,
				Nodes: []model.MeshNode{
					{
						ID:         "mesh-aabbcc000001",
						Name:       "卧室子路由",
						StockName:  "卧室子路由",
						StockAlias: "卧室子路由",
						Model:      "ZXSLC SR7310",
						MAC:        "aa:bb:cc:00:00:01",
						IP:         "192.168.5.20",
						Online:     true,
						Backhaul:   "wired",
						Hops:       1,
					},
					{
						ID:         "mesh-aabbcc000002",
						Name:       offlineStockName,
						StockName:  offlineStockName,
						StockAlias: offlineStockName,
						Model:      "ZXSLC SR7011",
						MAC:        "aa:bb:cc:00:00:02",
						Online:     false,
						ParentMAC:  "aa:bb:cc:00:00:01",
						ParentName: "卧室子路由",
						Hops:       2,
					},
				},
			},
			ClientLinks: map[string]stewards.DeviceLinkMeta{
				"aa:bb:cc:00:00:01": {Active: true, IsMeshNode: true, MeshName: "卧室子路由", StockAlias: "卧室子路由", ConnectionType: "wired"},
				"02:22:33:44:55:66": {Active: true, BehindMesh: true, MeshParent: "卧室子路由", MeshParentMAC: "aa:bb:cc:00:00:01", ConnectionType: "wifi", WiFiBand: "5G"},
			},
		}
	}, time.Now)

	// 1. Local rename persists in config, skips stock :80 write-back even if SyncStock=true,
	//    updates Status().Mesh, cascades to 2-hop child ParentName, and cascades to client MeshParent.
	alias := "主卧节点"
	updated, err := a.UpdateDevice("aa:bb:cc:00:00:01", server.DevicePatch{Alias: &alias, SyncStock: true})
	if err != nil {
		t.Fatalf("UpdateDevice mesh node: %v", err)
	}
	if updated.Alias != "主卧节点" || updated.StockSyncOK != nil {
		t.Fatalf("unexpected mesh update result: %+v", updated)
	}
	if pushCalls != 0 {
		t.Fatalf("Mesh node rename must not push back to stock :80, got %d calls", pushCalls)
	}

	st := a.Status()
	if st.Mesh == nil || len(st.Mesh.Nodes) != 2 {
		t.Fatalf("unexpected status mesh: %+v", st.Mesh)
	}
	byMAC := map[string]model.MeshNode{}
	for _, n := range st.Mesh.Nodes {
		byMAC[n.MAC] = n
	}
	if n := byMAC["aa:bb:cc:00:00:01"]; n.Name != "主卧节点" || n.Alias != "主卧节点" || n.StockName != "卧室子路由" {
		t.Fatalf("status mesh node1 after rename = %+v", n)
	}
	if n := byMAC["aa:bb:cc:00:00:02"]; n.ParentName != "主卧节点" {
		t.Fatalf("2-hop child ParentName = %q, want 主卧节点", n.ParentName)
	}
	devs := a.Devices()
	foundClient := false
	for _, d := range devs {
		if d.MAC == "02:22:33:44:55:66" {
			foundClient = true
			if d.MeshParent != "主卧节点" {
				t.Fatalf("attached client MeshParent = %q, want 主卧节点", d.MeshParent)
			}
		}
	}
	if !foundClient {
		t.Fatal("attached client missing from Devices()")
	}
	netSnap, ok := a.signedHostOptions().NetworkSnapshot().(map[string]any)
	if !ok {
		t.Fatalf("NetworkSnapshot = %T, want map[string]any", a.signedHostOptions().NetworkSnapshot())
	}
	netMesh, ok := netSnap["mesh"].(*model.MeshTopology)
	if !ok || netMesh == nil || len(netMesh.Nodes) != 2 {
		t.Fatalf("NetworkSnapshot[mesh] = %#v, want 2-node *model.MeshTopology", netSnap["mesh"])
	}
	for _, n := range netMesh.Nodes {
		if n.MAC == "aa:bb:cc:00:00:01" && n.Name != "主卧节点" {
			t.Fatalf("NetworkSnapshot[mesh] node1 Name = %q, want 主卧节点", n.Name)
		}
		if n.MAC == "aa:bb:cc:00:00:02" && n.ParentName != "主卧节点" {
			t.Fatalf("NetworkSnapshot[mesh] node2 ParentName = %q, want 主卧节点", n.ParentName)
		}
	}

	// 2. Clearing local alias restores stock display name across Mesh topology and clients.
	empty := ""
	if _, err := a.UpdateDevice("aa:bb:cc:00:00:01", server.DevicePatch{Alias: &empty}); err != nil {
		t.Fatalf("clear mesh node alias: %v", err)
	}
	st = a.Status()
	for _, n := range st.Mesh.Nodes {
		if n.MAC == "aa:bb:cc:00:00:01" && (n.Name != "卧室子路由" || n.Alias != "") {
			t.Fatalf("node1 after clear = %+v", n)
		}
		if n.MAC == "aa:bb:cc:00:00:02" && n.ParentName != "卧室子路由" {
			t.Fatalf("node2 ParentName after clear = %q", n.ParentName)
		}
	}

	// 3. SyncStockAliases pulls stock aliases for both online and offline Mesh sub-routers.
	res, err := a.SyncStockAliases(t.Context())
	if err != nil {
		t.Fatalf("SyncStockAliases: %v", err)
	}
	if res.Updated != 2 {
		t.Fatalf("expected 2 mesh stock aliases synced (online + offline), got %+v", res)
	}
	saved := a.store.Get().Devices
	if saved["aa:bb:cc:00:00:01"].Alias != "卧室子路由" || saved["aa:bb:cc:00:00:02"].Alias != "阁楼节点" {
		t.Fatalf("synced mesh aliases mismatch: %+v", saved)
	}
	// 4. Second sync updates an offline Mesh node whose stock alias changed.
	offlineStockName = "阁楼新名"
	res2, err := a.SyncStockAliases(t.Context())
	if err != nil {
		t.Fatalf("second SyncStockAliases: %v", err)
	}
	if res2.Updated != 1 || a.store.Get().Devices["aa:bb:cc:00:00:02"].Alias != "阁楼新名" {
		t.Fatalf("second offline mesh sync failed: res=%+v alias=%q", res2, a.store.Get().Devices["aa:bb:cc:00:00:02"].Alias)
	}
}
