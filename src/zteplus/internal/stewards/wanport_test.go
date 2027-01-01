package stewards

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"zteplus/internal/hwprofile"
	"zteplus/internal/model"
)

type portFS struct{ fstest.MapFS }

func (p portFS) ReadFile(path string) ([]byte, error) {
	return p.MapFS.ReadFile(strings.TrimPrefix(path, "/"))
}

func (p portFS) Stat(path string) (fs.FileInfo, error) {
	return p.MapFS.Stat(strings.TrimPrefix(path, "/"))
}

func (p portFS) ReadDir(path string) ([]fs.DirEntry, error) {
	return p.MapFS.ReadDir(strings.TrimPrefix(path, "/"))
}

func (p portFS) swapWAN(old, next string) {
	delete(p.MapFS, "sys/class/net/br0/brif/"+next)
	p.MapFS["sys/class/net/br0/brif/"+old] = &fstest.MapFile{}
}

func (p portFS) liveProfile(t *testing.T) hwprofile.Profile {
	t.Helper()
	hw := hwprofile.Probe(context.Background(), p, nil)
	if !hw.EnableLiveWAN(p, "br0", "") {
		t.Fatal("SR7420 live mapping disabled")
	}
	return hw
}

func customWANFixture() (portFS, fakeLinkCmd) {
	proc := portFS{fstest.MapFS{
		"proc/capability/boardtype":    {Data: []byte("type: SR7420\n")},
		"proc/capability/ethernetmac":  {Data: []byte("eth0 2500Mbps full\neth1 2500Mbps full\neth2 2500Mbps full\neth3 2500Mbps full\neth4 10000Mbps full\nwan_lport: 0\n")},
		"proc/net/dev":                 {Data: []byte(netdevLine(11, 12))},
		"sys/class/net/br0/brif/eth0":  {},
		"sys/class/net/br0/brif/eth1":  {},
		"sys/class/net/br0/brif/eth2":  {},
		"sys/class/net/br0/brif/eth3":  {},
		"sys/class/net/br0/brif/wlan0": {},
		"sys/class/net/eth0/carrier":   {Data: []byte("1\n")},
		"sys/class/net/eth4/carrier":   {Data: []byte("1\n")},
	}}
	cmd := fakeLinkCmd{out: map[string]string{
		"/bin/switchtst -gpstatics 0": switchOutput(0, 101, 102),
		"/bin/switchtst -gpstatics 4": switchOutput(4, 401, 402),
	}}
	return proc, cmd
}

func TestSR7420CustomWAN(t *testing.T) {
	proc, cmd := customWANFixture()
	hw := proc.liveProfile(t)
	m := NewMonitor(proc, "", nil, nil)
	m.Switch = probeProfileSwitch(hw, cmd, nil, proc)
	if got := m.Tick(); got.RxTotal != 401 || got.TxTotal != 402 || m.WAN().Iface != "ppp0" {
		t.Fatalf("ppp0 got rx=%d tx=%d, want eth4 rx=401 tx=402, ports=%+v", got.RxTotal, got.TxTotal, hw.Ports)
	}
}

func TestSR7420BridgeTransitionAtStartup(t *testing.T) {
	proc, cmd := customWANFixture()
	proc.MapFS["sys/class/net/br0/brif/eth4"] = &fstest.MapFile{}
	now := time.Unix(120, 0)
	hw := proc.liveProfile(t)
	m := NewMonitor(proc, "", func() time.Time { return now }, nil)
	var reads []byte
	direct := func(port byte) (netCounters, bool) {
		reads = append(reads, port)
		return netCounters{Rx: 5_000_000_000 + uint64(port)}, true
	}
	m.Switch = probeProfileSwitch(hw, cmd, direct, proc)
	reads = nil // Startup probes counter support once, independently of traffic.
	if got := m.Tick(); got.RxTotal != 11 || len(reads) != 0 {
		t.Fatalf("bridged sockets used for WAN: sample=%+v ports=%v", got, reads)
	}
	delete(proc.MapFS, "sys/class/net/br0/brif/eth4")
	now = now.Add(2 * time.Second)
	if got := m.Tick(); got.RxTotal != 5_000_000_004 || got.RxBps != 0 || len(reads) != 1 || reads[0] != 4 {
		t.Fatalf("failed to pick up SFP+ after startup: sample=%+v ports=%v", got, reads)
	}
	// Dual WAN mode without a second netdev yet also disables substitution.
	m.SetDualWANProvider(func(context.Context) DualWANMeta { return DualWANMeta{Enabled: true} })
	now = now.Add(2 * time.Second)
	if got := m.Tick(); got.RxTotal != 11 || got.RxBps != 0 || len(reads) != 1 {
		t.Fatalf("hardware read in dual WAN mode: sample=%+v ports=%v", got, reads)
	}
}

func TestSR7420MixedDualWAN(t *testing.T) {
	proc, cmd := customWANFixture()
	delete(proc.MapFS, "sys/class/net/br0/brif/eth0")
	proc.MapFS["proc/net/dev"].Data = []byte("eth0: 280 0 0 0 0 0 0 0 7\nppp1: 30 0 0 0 0 0 0 0 8\n")
	proc.MapFS["proc/net/route"] = &fstest.MapFile{Data: []byte("Iface Destination\neth0 00000000\n")}
	hw := proc.liveProfile(t)
	m := NewMonitor(proc, "", nil, nil)
	m.Switch = probeProfileSwitch(hw, cmd, nil, proc)
	if got := m.Tick(); got.RxTotal != 310 || got.TxTotal != 15 || len(got.WANs) != 2 || got.WANs[0].Iface != "eth0" {
		t.Fatalf("valid physical default was dropped: %+v", got)
	}
}

func TestSR7420BridgeWithoutSwitchCounters(t *testing.T) {
	proc, _ := customWANFixture()
	hw := proc.liveProfile(t)
	cmd := newCmdFake()
	sw := probeProfileSwitch(hw, cmd, nil, proc)
	probes := len(cmd.calls)
	m := NewMonitor(proc, "", nil, nil)
	m.Switch = sw
	if got := m.Tick(); got.RxTotal != 11 {
		t.Fatalf("logical fallback lost: %+v", got)
	}
	meter := LinkMeter{Switch: sw}
	clients := []model.Device{
		{MAC: "02:00:00:00:00:01", Interface: "eth0", Online: true},
		{MAC: "02:00:00:00:00:04", Interface: "eth4", Online: true},
	}
	for i := range 2 {
		nets := map[string]netCounters{"eth0": {Tx: uint64(i) * 20}, "eth4": {Tx: uint64(i) * 900}}
		meter.update(clients, map[string]int{"eth0": 1, "eth4": 1}, nil, nets, time.Unix(120+int64(i)*2, 0))
	}
	if clients[0].RxBps != 80 || clients[1].RateSource != "" || len(cmd.calls) != probes {
		t.Fatalf("wrong software fallback or repeated probe: %+v calls=%v", clients, cmd.calls)
	}
}

func TestSR7420WANSelection(t *testing.T) {
	const eth = "eth0: 30 0 0 0 0 0 0 0 25\neth4: 40 0 0 0 0 0 0 0 35\n"
	const nbif = "nbif0: 50 0 0 0 0 0 0 0 45\n"
	const br = "br0: 60 0 0 0 0 0 0 0 55\n"
	for _, tc := range []struct {
		name, nets, pinned string
		change             func(portFS)
		iface              string
		rx                 uint64
	}{
		{"ipoe", nbif + eth, "", nil, "nbif0", 401},
		{"physical", eth, "", nil, "eth4", 401},
		{"stale default", nbif + eth, "", func(p portFS) {
			p.MapFS["proc/net/route"] = &fstest.MapFile{Data: []byte("Iface Destination\neth0 00000000\n")}
		}, "nbif0", 401},
		{"pinned", nbif + eth, "nbif0", nil, "nbif0", 50},
		{"dual", netdevLine(11, 12) + "ppp1: 91 0 0 0 0 0 0 0 80\n" + eth, "", nil, "ppp0", 102},
		{"two unbridged", nbif + eth, "", func(p portFS) { delete(p.MapFS, "sys/class/net/br0/brif/eth0") }, "nbif0", 50},
		{"AP", br + eth, "", func(p portFS) { p.MapFS["sys/class/net/br0/brif/eth4"] = &fstest.MapFile{} }, "br0", 60},
		{"VLAN", nbif + eth, "", func(p portFS) { p.MapFS["sys/class/net/br0/brif/eth4.2"] = &fstest.MapFile{} }, "nbif0", 50},
		{"other master", nbif + eth, "", func(p portFS) { p.MapFS["sys/class/net/eth4/master"] = &fstest.MapFile{} }, "nbif0", 50},
		{"absent interface", nbif, "", func(p portFS) { delete(p.MapFS, "sys/class/net/eth4/carrier") }, "nbif0", 50},
		{"unreadable bridge", nbif + eth, "", func(p portFS) {
			for name := range p.MapFS {
				if strings.HasPrefix(name, "sys/class/net/br0/") {
					delete(p.MapFS, name)
				}
			}
		}, "nbif0", 50},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proc, cmd := customWANFixture()
			hw := proc.liveProfile(t)
			proc.MapFS["proc/net/dev"] = &fstest.MapFile{Data: []byte(tc.nets)}
			if tc.change != nil {
				tc.change(proc)
			}
			m := NewMonitor(proc, tc.pinned, nil, nil)
			m.Switch = probeProfileSwitch(hw, cmd, nil, proc)
			if got := m.Tick(); got.RxTotal != tc.rx || m.WAN().Iface != tc.iface {
				t.Fatalf("got %s rx=%d, want %s rx=%d", m.WAN().Iface, got.RxTotal, tc.iface, tc.rx)
			}
		})
	}
}

func TestSR7420LiveWANSwap(t *testing.T) {
	proc, cmd := customWANFixture()
	now := time.Unix(120, 0)
	hw := proc.liveProfile(t)
	m := NewMonitor(proc, "", func() time.Time { return now }, nil)
	m.Switch = probeProfileSwitch(hw, cmd, nil, proc)
	m.Tick()
	now = now.Add(2 * time.Second)
	cmd.out["/bin/switchtst -gpstatics 4"] = switchOutput(4, 501, 452)
	if got := m.Tick(); got.RxBps != 400 || got.TxBps != 200 {
		t.Fatalf("initial WAN rates: %+v", got)
	}

	proc.swapWAN("eth4", "eth0")
	if wan, lan := m.Switch.Mapping(); wan != "eth0" || strings.Join(lan, ",") != "eth1,eth2,eth3,eth4" {
		t.Fatalf("diagnostic mapping after swap: WAN %s LAN %v", wan, lan)
	}
	cmd.out["/bin/switchtst -gpstatics 0"] = switchOutput(0, 9_000_000_000, 8_000_000_000)
	now = now.Add(2 * time.Second)
	if got := m.Tick(); got.RxTotal != 9_000_000_000 || got.TxTotal != 8_000_000_000 || got.RxBps != 0 || got.TxBps != 0 || m.WAN().DailyRxBytes != 100 {
		t.Fatalf("expected a fresh eth0 baseline, got %+v", m.WAN())
	}
	now = now.Add(2 * time.Second)
	cmd.out["/bin/switchtst -gpstatics 0"] = switchOutput(0, 9_000_000_010, 8_000_000_020)
	if got := m.Tick(); got.RxBps != 40 || got.TxBps != 80 || m.WAN().DailyRxBytes != 110 || m.WAN().DailyTxBytes != 70 {
		t.Fatalf("wrong eth0 delta: %+v", m.WAN())
	}
	proc.swapWAN("eth0", "eth4")
	now = now.Add(2 * time.Second)
	if got := m.Tick(); got.RxTotal != 501 || got.TxTotal != 452 || got.RxBps != 0 || got.TxBps != 0 {
		t.Fatalf("expected a fresh eth4 baseline: %+v", got)
	}
	if h := m.History(); len(h) != 1 || h[0].RxBytes != 110 || h[0].TxBytes != 70 {
		t.Fatalf("port switch polluted history: %+v", h)
	}
}

func TestSR7420LANMeterFollowsWAN(t *testing.T) {
	proc, cmd := customWANFixture()
	hw := proc.liveProfile(t)
	sw := probeProfileSwitch(hw, cmd, nil, proc)
	meter := LinkMeter{Switch: sw}
	clients := []model.Device{
		{MAC: "02:00:00:00:00:01", Interface: "eth0", Online: true},
		{MAC: "02:00:00:00:00:04", Interface: "eth4", Online: true},
	}
	now := time.Unix(120, 0)
	sample := func() {
		now = now.Add(2 * time.Second)
		meter.update(clients, map[string]int{"eth0": 1, "eth4": 1}, nil, nil, now)
	}
	sample()
	cmd.out["/bin/switchtst -gpstatics 0"] = switchOutput(0, 111, 122)
	sample()
	if clients[0].RateSource != "port" || clients[0].RxBps != 80 || clients[0].TxBps != 40 || clients[1].RateSource != "" {
		t.Fatalf("eth0 should be the only LAN client: %+v", clients)
	}
	proc.swapWAN("eth4", "eth0")
	cmd.out["/bin/switchtst -gpstatics 0"] = switchOutput(0, 100000, 200000)
	sample()
	if clients[0].RateSource != "" || clients[1].RateSource != "" {
		t.Fatal("WAN traffic attributed to a LAN client on port swap")
	}
	cmd.out["/bin/switchtst -gpstatics 4"] = switchOutput(4, 411, 432)
	sample()
	if clients[1].RateSource != "port" || clients[1].RxBps != 120 || clients[1].TxBps != 40 || clients[0].RateSource != "" {
		t.Fatalf("SFP should be the only LAN client: %+v", clients)
	}
}

func TestSR7420RoundTripBetweenDeviceSamples(t *testing.T) {
	proc, cmd := customWANFixture()
	now := time.Unix(120, 0)
	m := NewMonitor(proc, "", func() time.Time { return now }, nil)
	hw := proc.liveProfile(t)
	m.Switch = probeProfileSwitch(hw, cmd, nil, proc)
	links := LinkMeter{Switch: m.Switch}
	client := []model.Device{
		{MAC: "02:00:00:00:00:01", Interface: "eth0", Online: true},
		{MAC: "02:00:00:00:00:02", Interface: "eth1", Online: true},
	}
	cmd.out["/bin/switchtst -gpstatics 1"] = switchOutput(1, 0, 50)
	sample := func() { links.update(client, map[string]int{"eth0": 1, "eth1": 1}, nil, nil, now) }
	sample()
	// WAN sampling runs every 2 s, device discovery may be 20 s apart.
	proc.swapWAN("eth4", "eth0")
	now = now.Add(2 * time.Second)
	m.Tick()
	cmd.out["/bin/switchtst -gpstatics 0"] = switchOutput(0, 100101, 200102)
	cmd.out["/bin/switchtst -gpstatics 1"] = switchOutput(1, 0, 110)
	proc.swapWAN("eth0", "eth4")
	now = now.Add(4 * time.Second)
	sample()
	if client[0].RateSource != "" {
		t.Fatalf("reused a client baseline across an intervening WAN role: %+v", client[0])
	}
	if client[1].RxBps != 80 || client[1].RateSource != "port" {
		t.Fatalf("lost traffic from an unaffected LAN socket: %+v", client[1])
	}
}

func TestSR7420ConcurrentSamplers(t *testing.T) {
	proc, cmd := customWANFixture()
	hw := proc.liveProfile(t)
	m := NewMonitor(proc, "", nil, nil)
	m.Switch = probeProfileSwitch(hw, cmd, nil, proc)
	links := LinkMeter{Switch: m.Switch}
	r := NewDeviceRegistry("", "", nil, nil)
	r.SetSwitchStats(m.Switch)
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 20 {
			if got := m.Tick(); got.RxTotal != 401 {
				t.Errorf("wrong WAN counter: %d", got.RxTotal)
			}
		}
	})
	wg.Go(func() {
		for range 20 {
			r.Refresh()
		}
	})
	wg.Go(func() {
		for range 20 {
			if wan, lan := m.Switch.Mapping(); wan != "eth4" || len(lan) != 4 || lan[0] != "eth0" {
				t.Errorf("inconsistent diagnostic mapping: WAN %s LAN %v", wan, lan)
			}
		}
	})
	client := []model.Device{{MAC: "02:00:00:00:00:01", Interface: "eth0", Online: true}}
	for i := range 20 {
		links.update(client, map[string]int{"eth0": 1}, nil, nil, time.Unix(int64(120+i*2), 0))
		r.ApplyDeviceLinkMeta(client, nil)
	}
	wg.Wait()
	if client[0].RateSource != "port" {
		t.Fatal("concurrent discovery reset a stable LAN baseline")
	}
}

func TestSR7420ClientDiscoveryFollowsWAN(t *testing.T) {
	proc, cmd := customWANFixture()
	hw := proc.liveProfile(t)
	sw := probeProfileSwitch(hw, cmd, nil, proc)
	arp := filepath.Join(t.TempDir(), "arp")
	data := "IP address HW type Flags HW address Mask Device\n" +
		"192.0.2.1 0x1 0x2 02:00:00:00:00:01 * eth0\n" +
		"192.0.2.4 0x1 0x2 02:00:00:00:00:04 * eth4\n"
	if err := os.WriteFile(arp, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	r := NewDeviceRegistry(arp, "", nil, nil)
	r.SetSwitchStats(sw)
	devs := r.Refresh()
	if len(devs) != 1 || devs[0].Interface != "eth0" {
		t.Fatalf("expected only LAN eth0, got %+v", devs)
	}
	r.ApplyDeviceLinkMeta(devs, nil)
	if devs[0].ConnectionType != "wired" || devs[0].PortLabel != "eth0" {
		t.Fatalf("eth0 needs a wired label without guessing the socket number: %+v", devs[0])
	}
	proc.swapWAN("eth4", "eth0")
	devs = r.Refresh()
	r.ApplyDeviceLinkMeta(devs, nil)
	if len(devs) != 2 || !devs[0].Online || devs[0].Interface != "eth4" || devs[0].PortLabel != "SFP+" || devs[1].Online {
		t.Fatalf("expected only SFP+ online after swap, got %+v", devs)
	}
	proc.swapWAN("eth0", "eth4")
	if err := os.WriteFile(arp, []byte(strings.ReplaceAll(data, "* eth4", "* eth0")), 0600); err != nil {
		t.Fatal(err)
	}
	for _, d := range r.Refresh() {
		if !d.Online || d.Interface != "eth0" {
			t.Fatalf("ARP-only client kept its former WAN interface: %+v", d)
		}
	}
}

func TestSFPPortAlias(t *testing.T) {
	links := ParseLaninfoDeviceLinks(`<Tbl name="LaninfoDev"><Row No="0">
		<DM name="MACAddress" val="02:00:00:00:00:04"/><DM name="Active" val="1"/>
		<DM name="IFAliasName" val="SFP+"/></Row></Tbl>`, nil, time.Now())
	if got := links["02:00:00:00:00:04"]; got.ConnectionType != "wired" || got.PortLabel != "SFP+" {
		t.Fatalf("SFP+ alias lost: %+v", got)
	}
}

func TestLegacyWiredLabelWithoutPort(t *testing.T) {
	devs := []model.Device{{Interface: "eth1", ConnectionType: "wired"}}
	ApplyDeviceLinkMeta(devs, nil)
	if devs[0].PortLabel != "" {
		t.Fatalf("changed an existing wired label outside SR7420: %+v", devs[0])
	}
}

func TestSR7420WANSwapWithSharedPortCache(t *testing.T) {
	proc, cmd := customWANFixture()
	now := time.Unix(120, 0)
	hw := proc.liveProfile(t)
	m := NewMonitor(proc, "", func() time.Time { return now }, nil)
	m.Switch = probeProfileSwitch(hw, cmd, nil, proc)
	m.Switch.cache = new(portCache)
	poll := func(lan, sfp int) {
		now = now.Add(time.Second)
		data := fmt.Sprintf("eth0 rx_bps:%d tx_bps:0\neth4 rx_bps:%d tx_bps:0\n", lan*8, sfp*8)
		proc.MapFS["proc/laninfo/portspeed"] = &fstest.MapFile{Data: []byte(data)}
		m.Switch.cache.poll(proc, now)
	}
	poll(1, 10)
	m.Tick()
	poll(2, 20)
	poll(3, 30)
	if got := m.Tick(); got.RxBps != 200 || m.WAN().DailyRxBytes != 30 {
		t.Fatalf("wrong SFP preview: %+v", m.WAN())
	}
	// Both ports have the same cache epoch. The old pending 30 bytes
	// should settle exactly once, with no LAN bytes added to the new WAN.
	proc.swapWAN("eth4", "eth0")
	poll(4, 40)
	poll(5, 50)
	if got := m.Tick(); got.RxTotal != 101 || got.RxBps != 0 || got.PrevRxDelta != 30 || got.RxDelta != 0 || m.WAN().DailyRxBytes != 30 {
		t.Fatalf("old preview crossed ports: sample=%+v status=%+v", got, m.WAN())
	}
	poll(6, 60)
	poll(7, 70)
	if got := m.Tick(); got.RxBps != 52 || got.RxTotal != 108 || m.WAN().DailyRxBytes != 37 {
		t.Fatalf("eth0 inherited LAN bytes: %+v", m.WAN())
	}
	cmd.out["/bin/switchtst -gpstatics 0"] = switchOutput(0, 201, 122)
	for i := 8; i <= 30; i++ {
		poll(i, i*10)
		if i%2 == 0 {
			m.Tick()
		}
	}
	if w := m.WAN(); w.DailyRxBytes != 130 || w.DailyTxBytes != 20 || w.RxBytesTotal != 201 {
		t.Fatalf("wrong port at 30s calibration: %+v", w)
	}
}

// eth0 becomes a LAN socket on blind-mate SR7410 wiring. The dashboard label
// must come from the stock chassis silkscreen (DevInfo.DeviceSummary) when it
// is known, and fall back to "eth0" (never a guessed LAN number) otherwise.
func TestEth0LANLabelUsesStockSilkscreen(t *testing.T) {
	proc, cmd := customWANFixture()
	hw := proc.liveProfile(t)
	sw := probeProfileSwitch(hw, cmd, nil, proc)
	arp := filepath.Join(t.TempDir(), "arp")
	data := "IP address HW type Flags HW address Mask Device\n" +
		"192.0.2.1 0x1 0x2 02:00:00:00:00:01 * eth0\n"
	if err := os.WriteFile(arp, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	r := NewDeviceRegistry(arp, "", nil, nil)
	r.SetSwitchStats(sw)

	// Without silkscreen data the legacy "eth0" fallback stays.
	devs := r.Refresh()
	r.ApplyDeviceLinkMeta(devs, nil)
	if len(devs) != 1 || devs[0].PortLabel != "eth0" {
		t.Fatalf("eth0 label without silk = %+v", devs)
	}

	// With DevInfo.DeviceSummary silk on SR7410, eth0 shows its chassis name.
	r.SetPortSilk(map[string]string{
		"eth0": "W-2.5-WAN", "eth1": "E-2.5-LAN1", "eth2": "E-1-LAN2", "eth3": "E-1-LAN3", "eth4": "E-1-LAN4",
	})
	devs = r.Refresh()
	r.ApplyDeviceLinkMeta(devs, nil)
	if len(devs) != 1 || devs[0].Interface != "eth0" || devs[0].PortLabel != "W-2.5-WAN" {
		t.Fatalf("eth0 label with silk = %+v", devs)
	}

	// An explicit alias already supplied by stock LaninfoDev wins over the
	// silkscreen fallback; silk only fills an unset label.
	devs[0].PortLabel = "LAN1"
	r.ApplyDeviceLinkMeta(devs, nil)
	if devs[0].PortLabel != "LAN1" {
		t.Fatalf("existing stock label must win over silk: %+v", devs[0])
	}
}

// A non-eth0 LAN client still receives its existing LANn fallback and never a
// silkscreen override, so the change is scoped to the old WAN socket only.
func TestSilkDoesNotOverrideOtherLANPorts(t *testing.T) {
	roles := portRoles{wan: "eth4", lan: 0x0f, silk: map[string]string{
		"eth0": "W-2.5-WAN", "eth1": "E-2.5-LAN1", "eth2": "E-1-LAN2", "eth3": "E-1-LAN3",
	}}
	devs := []model.Device{
		{MAC: "02:00:00:00:00:01", Interface: "eth1", Online: true},
		{MAC: "02:00:00:00:00:02", Interface: "eth2", Online: true},
	}
	roles.applyDeviceLinkMeta(devs, nil)
	if devs[0].PortLabel != "LAN1" || devs[1].PortLabel != "LAN2" {
		t.Fatalf("other LAN ports changed label: %+v", devs)
	}
}
