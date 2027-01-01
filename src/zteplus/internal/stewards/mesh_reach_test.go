package stewards

import (
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func meshStaleFixture(p1905Active, lanActive string) (cfg, p1905, lan string) {
	cfg = `<Tbl name="MultiAPCfg" RowCount="1"><Row No="0"><DM name="Mode" val="2"/><DM name="Enable" val="1"/></Row></Tbl>`
	p1905 = fmt.Sprintf(`<Tbl name="P1905DeviceInfo" RowCount="1"><Row No="0"><DM name="MacAddr" val="aa:bb:cc:00:00:01"/><DM name="ModelName" val="ZXSLC SR7105"/><DM name="Active" val="%s"/></Row></Tbl>`, p1905Active)
	lan = fmt.Sprintf(`<Tbl name="LaninfoDev" RowCount="2">
		<Row No="0"><DM name="MACAddress" val="aa:bb:cc:00:00:01"/><DM name="IPAddress" val="192.0.2.11"/><DM name="Active" val="%s"/><DM name="DevMeshType" val="2"/><DM name="InterfaceType" val="2"/><DM name="Interface" val="wlan7"/></Row>
		<Row No="1"><DM name="MACAddress" val="11:22:33:44:55:01"/><DM name="Active" val="1"/><DM name="DevMeshType" val="3"/><DM name="ParentDeviceMac" val="aa:bb:cc:00:00:01"/></Row>
	</Tbl>`, lanActive)
	return cfg, p1905, lan
}

func TestMeshNodeOnlineEvidence(t *testing.T) {
	answers := func([]string) map[string]string {
		return map[string]string{"aa:bb:cc:00:00:01": "192.0.2.21"}
	}
	noIP := func([]string) map[string]string { return map[string]string{"aa:bb:cc:00:00:01": ""} }
	silent := func([]string) map[string]string { return nil }
	for _, tc := range []struct {
		name, p1905, lan string
		probe            meshReachProbe
		online, probed   bool
		ip               string
	}{
		{"p1905 active", "1", "0", silent, true, false, "192.0.2.11"},
		{"stale p1905, laninfo active, node answers", "0", "1", answers, true, true, "192.0.2.21"},
		{"stale laninfo active, no answer", "0", "1", silent, false, true, "192.0.2.11"},
		{"empty probe IP keeps known address", "0", "0", noIP, true, true, "192.0.2.11"},
		{"both stale, node answers", "0", "0", answers, true, true, "192.0.2.21"},
		{"both inactive, no answer", "0", "0", silent, false, true, "192.0.2.11"},
		{"both inactive, no probe", "0", "0", nil, false, false, "192.0.2.11"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probed := false
			var probe meshReachProbe
			if tc.probe != nil {
				probe = func(macs []string) map[string]string {
					probed = true
					return tc.probe(macs)
				}
			}
			cfg, p1905, lan := meshStaleFixture(tc.p1905, tc.lan)
			topo := parseMeshTopology(cfg, p1905, lan, time.Now(), probe)
			if topo == nil || len(topo.Nodes) != 1 {
				t.Fatalf("unexpected topology: %+v", topo)
			}
			want := 0
			if tc.online {
				want = 1
			}
			n := topo.Nodes[0]
			// The attached client is only reported while its node is online.
			if n.Online != tc.online || topo.OnlineCount != want || n.ClientCount != want || n.IP != tc.ip || probed != tc.probed || n.StockOffline {
				t.Fatalf("probed=%v online_count=%d node=%+v", probed, topo.OnlineCount, n)
			}
		})
	}
}

func TestMeshNodeStockOfflineWhenProbeOnlyAndZeroClients(t *testing.T) {
	cfg := `<Tbl name="MultiAPCfg" RowCount="1"><Row No="0"><DM name="Mode" val="2"/><DM name="Enable" val="1"/></Row></Tbl>`
	p1905 := `<Tbl name="P1905DeviceInfo" RowCount="1"><Row No="0"><DM name="MacAddr" val="aa:bb:cc:00:00:01"/><DM name="ModelName" val="ZXSLC SR7310"/><DM name="Active" val="0"/></Row></Tbl>`
	lan := `<Tbl name="LaninfoDev" RowCount="1"><Row No="0"><DM name="MACAddress" val="aa:bb:cc:00:00:01"/><DM name="IPAddress" val="192.0.2.11"/><DM name="Active" val="0"/><DM name="DevMeshType" val="2"/><DM name="InterfaceType" val="1"/><DM name="Interface" val="eth2"/></Row></Tbl>`
	probe := func([]string) map[string]string {
		return map[string]string{"aa:bb:cc:00:00:01": "192.0.2.11"}
	}
	topo := parseMeshTopology(cfg, p1905, lan, time.Now(), probe)
	if topo == nil || len(topo.Nodes) != 1 {
		t.Fatalf("unexpected topology: %+v", topo)
	}
	n := topo.Nodes[0]
	if !n.Online || !n.StockOffline || n.ClientCount != 0 {
		t.Fatalf("expected online=true stock_offline=true client_count=0, got %+v", n)
	}
}

const meshARPHeader = "IP address       HW type     Flags       HW address            Mask     Device\n"

func meshARPRow(ip, flags, mac, dev string) string {
	return fmt.Sprintf("%s 0x1 %s %s * %s\n", ip, flags, mac, dev)
}

func probeMeshARP(ctx context.Context, macs []string, arp string, dial meshDialFunc) map[string]string {
	return probeMeshNodes(ctx, macs, []byte(meshARPHeader+arp), dial, 20*time.Millisecond)
}

func meshRefused() error { return &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED} }

func TestMeshProbeRequiresLiveAnswer(t *testing.T) {
	arp := meshARPRow("192.168.5.1", "0x2", "aa:bb:cc:00:00:01", "br0") +
		meshARPRow("192.168.5.2", "0x2", "aa:bb:cc:00:00:02", "br0") +
		meshARPRow("192.168.5.3", "0x2", "aa:bb:cc:00:00:03", "br0") +
		meshARPRow("192.168.5.4", "0x0", "aa:bb:cc:00:00:04", "br0") +
		meshARPRow("192.168.5.6", "0x2", "aa:bb:cc:00:00:06", "br0")
	dial := func(ctx context.Context, _, address string) (net.Conn, error) {
		switch address {
		case "192.168.5.1:80":
			client, server := net.Pipe()
			_ = server.Close()
			return client, nil
		case "192.168.5.2:80":
			return nil, meshRefused()
		case "192.168.5.3:80": // completed ARP entry left behind by a dead node
			<-ctx.Done()
			return nil, ctx.Err()
		}
		t.Errorf("unexpected dial to %s", address)
		return nil, errors.New("unexpected")
	}
	// 04 is an incomplete ARP entry, 05 is absent, 06 was not asked about.
	macs := []string{"aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02", "aa:bb:cc:00:00:03", "aa:bb:cc:00:00:04", "aa:bb:cc:00:00:05"}
	got := probeMeshARP(context.Background(), macs, arp, dial)
	want := map[string]string{"aa:bb:cc:00:00:01": "192.168.5.1", "aa:bb:cc:00:00:02": "192.168.5.2"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestMeshProbeOnlyDialsPrivateLANAddresses(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	for _, tc := range []struct{ ip, dev string }{
		{"203.0.113.1", "br0"},     // public
		{"100.64.0.1", "br0"},      // CGNAT
		{"169.254.1.1", "br0"},     // link-local
		{"224.0.0.1", "br0"},       // multicast
		{"255.255.255.255", "br0"}, // broadcast
		{"192.168.5.1", "nbif0"},   // private but on the WAN side
		{"192.168.5.1", "eth4"},
	} {
		got := probeMeshARP(context.Background(), []string{mac}, meshARPRow(tc.ip, "0x2", mac, tc.dev),
			func(_ context.Context, _, address string) (net.Conn, error) {
				t.Errorf("%s on %s: dialed %s", tc.ip, tc.dev, address)
				return nil, meshRefused()
			})
		if len(got) != 0 {
			t.Errorf("%s on %s: got %v", tc.ip, tc.dev, got)
		}
	}
}

func TestMeshProbeDedupesAndBoundsConcurrency(t *testing.T) {
	var arp string
	var macs []string
	for i := 1; i <= 3*meshProbeConcurrency; i++ {
		mac := fmt.Sprintf("aa:bb:cc:00:00:%02x", i)
		arp += meshARPRow(fmt.Sprintf("192.168.5.%d", i), "0x2", mac, "br0")
		macs = append(macs, mac, mac)
	}
	var dials, running, peak atomic.Int32
	dial := func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		n := running.Add(1)
		defer running.Add(-1)
		for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
		}
		time.Sleep(2 * time.Millisecond)
		return nil, meshRefused()
	}
	var nilCtx context.Context // must not panic
	got := probeMeshARP(nilCtx, macs, arp, dial)
	if len(got) != 3*meshProbeConcurrency || int(dials.Load()) != 3*meshProbeConcurrency || peak.Load() > meshProbeConcurrency {
		t.Fatalf("online=%d dials=%d peak=%d", len(got), dials.Load(), peak.Load())
	}
}
