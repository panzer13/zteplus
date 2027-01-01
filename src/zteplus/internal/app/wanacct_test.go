package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"zteplus/internal/stewards"
)

func newWANAcctTestApp(t *testing.T) (*App, string, string) {
	t.Helper()
	dir := t.TempDir()
	acct := filepath.Join(dir, "nf_conntrack_acct")
	proc := filepath.Join(dir, "nf_conntrack")
	if err := os.WriteFile(acct, []byte("0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(proc, []byte("ipv4     2 tcp      6 431997 ESTABLISHED src=192.168.5.23 dst=93.184.216.34 sport=51234 dport=443 packets=10 bytes=1000 src=93.184.216.34 dst=192.168.5.23 sport=443 dport=51234 packets=8 bytes=9000 [ASSURED] mark=0 use=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := New(Options{
		ConfigPath:         filepath.Join(dir, "config", "config.json"),
		RuntimeDir:         filepath.Join(dir, "run"),
		Plane:              &fakePlane{guard: true},
		PluginDir:          filepath.Join(dir, "plugins"),
		PluginConfigDir:    filepath.Join(dir, "plugin-config"),
		PluginDecompressor: fakeXZ{},
		ConntrackPath:      proc,
		ConntrackAcctPath:  acct,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = a.Close(context.Background()) })
	return a, acct, proc
}

func TestSetWANBreakdownTogglesAcctAndPersistsConfig(t *testing.T) {
	a, acct, _ := newWANAcctTestApp(t)

	st := a.WANBreakdownStatus()
	if st.Enabled || !st.Supported {
		t.Fatalf("initial status mismatch: %+v", st)
	}

	st, err := a.SetWANBreakdown(true)
	if err != nil {
		t.Fatalf("enable: %v", err)
	}
	if !st.Enabled || !st.Supported || st.Source != "conntrack-acct" {
		t.Fatalf("enabled status mismatch: %+v", st)
	}
	if !a.Store().Get().Traffic.WANBreakdown {
		t.Fatal("config.traffic.wan_breakdown not persisted as true")
	}
	if got, _ := os.ReadFile(acct); string(got) != "1\n" {
		t.Fatalf("acct after enable = %q, want 1", got)
	}

	// DeviceTraffic report exposes the current switch state.
	rep := a.DeviceTraffic(7, false)
	if rep.WANBreakdown == nil || !rep.WANBreakdown.Enabled || rep.WANBreakdown.Source != "conntrack-acct" {
		t.Fatalf("report wan_breakdown mismatch: %+v", rep.WANBreakdown)
	}

	st, err = a.SetWANBreakdown(false)
	if err != nil {
		t.Fatalf("disable: %v", err)
	}
	if st.Enabled {
		t.Fatalf("disabled status mismatch: %+v", st)
	}
	if a.Store().Get().Traffic.WANBreakdown {
		t.Fatal("config.traffic.wan_breakdown not persisted as false")
	}
	if got, _ := os.ReadFile(acct); string(got) != "0\n" {
		t.Fatalf("acct after disable = %q, want 0", got)
	}
}

func TestSetWANBreakdownUnsupportedReturnsSentinel(t *testing.T) {
	a, acct, _ := newWANAcctTestApp(t)
	if err := os.Remove(acct); err != nil {
		t.Fatal(err)
	}
	st, err := a.SetWANBreakdown(true)
	if !errors.Is(err, stewards.ErrWANAccountingUnsupported) {
		t.Fatalf("err = %v, want ErrWANAccountingUnsupported", err)
	}
	if st.Enabled || st.Supported {
		t.Fatalf("unsupported status mismatch: %+v", st)
	}
	if a.Store().Get().Traffic.WANBreakdown {
		t.Fatal("config must stay false when enabling failed")
	}
}

func TestCloseRestoresConntrackAcctAndRejectsLateToggle(t *testing.T) {
	a, acct, _ := newWANAcctTestApp(t)
	if _, err := a.SetWANBreakdown(true); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if got, _ := os.ReadFile(acct); string(got) != "1\n" {
		t.Fatalf("acct after enable = %q, want 1", got)
	}
	if err := a.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got, _ := os.ReadFile(acct); string(got) != "0\n" {
		t.Fatalf("acct after Close = %q, want restored 0", got)
	}
	if _, err := a.SetWANBreakdown(true); err == nil {
		t.Fatal("expected SetWANBreakdown after Close to fail")
	}
	if got, _ := os.ReadFile(acct); string(got) != "0\n" {
		t.Fatalf("acct after rejected late enable = %q, want 0", got)
	}
}

func TestSetWANBreakdownConcurrentTogglesStayConsistent(t *testing.T) {
	a, acct, _ := newWANAcctTestApp(t)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range 10 {
				if _, err := a.SetWANBreakdown((id+j)%2 == 0); err != nil {
					t.Errorf("concurrent SetWANBreakdown failed: %v", err)
				}
			}
		}(i)
	}
	wg.Wait()
	enabled := a.WANBreakdownStatus().Enabled
	persisted := a.Store().Get().Traffic.WANBreakdown
	if enabled != persisted {
		t.Fatalf("split-brain after concurrent toggles: runtime=%v config=%v", enabled, persisted)
	}
	wantAcct := "0\n"
	if enabled {
		wantAcct = "1\n"
	}
	if got, _ := os.ReadFile(acct); string(got) != wantAcct {
		t.Fatalf("acct=%q want %q", got, wantAcct)
	}
}

func TestWANAccountSameDayNoFlashWritesAndOnlineLeaseAttribution(t *testing.T) {
	dir := t.TempDir()
	acct := filepath.Join(dir, "nf_conntrack_acct")
	proc := filepath.Join(dir, "nf_conntrack")
	if err := os.WriteFile(acct, []byte("0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(proc, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	a, err := New(Options{
		ConfigPath:         filepath.Join(dir, "config", "config.json"),
		RuntimeDir:         filepath.Join(dir, "run"),
		Plane:              &fakePlane{guard: true},
		PluginDir:          filepath.Join(dir, "plugins"),
		PluginConfigDir:    filepath.Join(dir, "plugin-config"),
		PluginDecompressor: fakeXZ{},
		ConntrackPath:      proc,
		ConntrackAcctPath:  acct,
		Now:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = a.Close(context.Background()) }()

	// Simulate DHCP IP reuse: device A owned 192.168.5.23 earlier and went
	// offline; device B now holds 192.168.5.23 online.
	arp := filepath.Join(dir, "arp")
	if err := os.WriteFile(arp, []byte("IP address       HW type     Flags       HW address            Mask     Device\n192.168.5.23     0x1         0x2         02:aa:bb:cc:dd:01     *        br0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.devs = stewards.NewDeviceRegistry(arp, "", nil, func() time.Time { return now })
	a.devs.Refresh()
	if err := os.WriteFile(arp, []byte("IP address       HW type     Flags       HW address            Mask     Device\n192.168.5.23     0x1         0x2         02:aa:bb:cc:dd:02     *        br0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.devs.Refresh()

	if _, err := a.SetWANBreakdown(true); err != nil {
		t.Fatalf("enable: %v", err)
	}
	// Continuous same-day traffic across 3+ minutes must produce ZERO flash writes.
	for step := 1; step <= 40; step++ {
		now = now.Add(5 * time.Second)
		line := fmt.Sprintf("ipv4     2 tcp      6 431997 ESTABLISHED src=192.168.5.23 dst=93.184.216.34 sport=51234 dport=443 packets=%d bytes=%d src=93.184.216.34 dst=192.168.5.23 sport=443 dport=51234 packets=%d bytes=%d [ASSURED] mark=0 use=1\n",
			step, step*100, step, step*900)
		if err := os.WriteFile(proc, []byte(line), 0o600); err != nil {
			t.Fatal(err)
		}
		a.wanAccountTick()
	}
	if _, err := os.Stat(a.devTrafficPath); !os.IsNotExist(err) {
		t.Fatalf("same-day wanAccountTick wrote flash ledger prematurely: stat err=%v", err)
	}

	// Verify 100% of traffic was attributed to online device B (not offline device A).
	rep := a.DeviceTraffic(7, false)
	byMAC := map[string]stewards.DeviceTrafficItem{}
	for _, item := range rep.Devices {
		byMAC[item.MAC] = item
	}
	if got := byMAC["02:aa:bb:cc:dd:01"]; got.WANRxBytes != 0 || got.WANTxBytes != 0 {
		t.Fatalf("offline device A stole traffic: %+v", got)
	}
	if got := byMAC["02:aa:bb:cc:dd:02"]; got.WANRxBytes != 36000 || got.WANTxBytes != 4000 {
		t.Fatalf("online device B WAN bytes = %+v, want rx=36000 tx=4000", got)
	}

	// Day rollover persists once, and re-enabling/restarting never double-counts.
	now = now.Add(24 * time.Hour)
	line := "ipv4     2 tcp      6 431997 ESTABLISHED src=192.168.5.23 dst=93.184.216.34 sport=51234 dport=443 packets=41 bytes=4500 src=93.184.216.34 dst=192.168.5.23 sport=443 dport=51234 packets=41 bytes=37000 [ASSURED] mark=0 use=1\n"
	if err := os.WriteFile(proc, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	a.wanAccountTick()
	if _, err := os.Stat(a.devTrafficPath); err != nil {
		t.Fatalf("day rollover did not persist ledger: %v", err)
	}

	// Toggle off and back on while the same connection remains at 4500/37000:
	// next tick must NOT double-count historical bytes.
	if _, err := a.SetWANBreakdown(false); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if _, err := a.SetWANBreakdown(true); err != nil {
		t.Fatalf("re-enable: %v", err)
	}
	a.wanAccountTick()
	rep = a.DeviceTraffic(7, false)
	for _, item := range rep.Devices {
		if item.MAC == "02:aa:bb:cc:dd:02" && (item.WANRxBytes != 37000 || item.WANTxBytes != 4500) {
			t.Fatalf("re-enable double-counted long-lived flow: %+v", item)
		}
	}
}

func TestNewFailureNeverLeavesConntrackAcctEnabledAndCloseRejectsMidShutdownToggle(t *testing.T) {
	// 1) Corrupt restore journal causes New() to fail; nf_conntrack_acct must stay 0.
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config", "config.json")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte(`{"traffic":{"wan_breakdown":true}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	restoreDir := filepath.Join(filepath.Dir(cfgPath), ".settings-restore")
	if err := os.MkdirAll(restoreDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoreDir, "journal"), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	acct := filepath.Join(dir, "nf_conntrack_acct")
	proc := filepath.Join(dir, "nf_conntrack")
	if err := os.WriteFile(acct, []byte("0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(proc, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Options{
		ConfigPath:         cfgPath,
		RuntimeDir:         filepath.Join(dir, "run"),
		Plane:              &fakePlane{guard: true},
		PluginDir:          filepath.Join(dir, "plugins"),
		PluginConfigDir:    filepath.Join(dir, "plugin-config"),
		PluginDecompressor: fakeXZ{},
		ConntrackPath:      proc,
		ConntrackAcctPath:  acct,
	}); err == nil {
		t.Fatal("expected New() to fail on corrupt restore journal")
	}
	if got, _ := os.ReadFile(acct); string(got) != "0\n" {
		t.Fatalf("failed New() leaked nf_conntrack_acct=%q, want 0", got)
	}

	// 2) While Close() is paused mid-shutdown on modeMu, SetWANBreakdown(true)
	// must already be rejected and leave persisted config=false and acct=0.
	a, acct2, _ := newWANAcctTestApp(t)
	a.modeMu.Lock()
	closed := make(chan error, 1)
	go func() {
		closed <- a.Close(context.Background())
	}()
	deadline := time.Now().Add(2 * time.Second)
	for !a.pluginHost.closing.Load() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	// Give Close() a moment to set wanAcctClosed right after closing.Store(true).
	for time.Now().Before(deadline) {
		a.wanAcctMu.Lock()
		isClosed := a.wanAcctClosed
		a.wanAcctMu.Unlock()
		if isClosed {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	_, toggleErr := a.SetWANBreakdown(true)
	a.modeMu.Unlock()
	if err := <-closed; err != nil {
		t.Fatalf("Close: %v", err)
	}
	if toggleErr == nil {
		t.Fatal("SetWANBreakdown(true) succeeded while Close() was in flight")
	}
	if a.Store().Get().Traffic.WANBreakdown {
		t.Fatal("config.traffic.wan_breakdown persisted as true during shutdown")
	}
	if got, _ := os.ReadFile(acct2); string(got) != "0\n" {
		t.Fatalf("acct=%q after shutdown, want 0", got)
	}
}

func TestWANAccountTickSplitsAttributedUnattributed(t *testing.T) {
	a, _, proc := newWANAcctTestApp(t)

	// Two ARP devices so attribution has targets; 192.168.5.124 only ever
	// appears as the reply side of an inbound DNAT flow (BT seeding).
	arp := filepath.Join(t.TempDir(), "arp")
	arpRows := "IP address HW type Flags HW address Mask Device\n" +
		"192.168.5.23 0x1 0x2 02:00:00:00:00:23 * br0\n" +
		"192.168.5.124 0x1 0x2 02:00:00:00:00:24 * br0\n"
	if err := os.WriteFile(arp, []byte(arpRows), 0o600); err != nil {
		t.Fatal(err)
	}
	a.devs = stewards.NewDeviceRegistry(arp, "", nil, time.Now)
	a.devs.Refresh()

	if _, err := a.SetWANBreakdown(true); err != nil {
		t.Fatalf("enable: %v", err)
	}

	const (
		scan1 = `ipv4     2 tcp      6 431997 ESTABLISHED src=192.168.5.23 dst=93.184.216.34 sport=51234 dport=443 packets=12 bytes=1200 src=93.184.216.34 dst=192.168.5.23 sport=443 dport=51234 packets=9 bytes=9500 [ASSURED] mark=0 use=1
ipv4     2 udp      17 100 src=116.147.107.153 dst=1.2.3.4 sport=9000 dport=51413 packets=2 bytes=500 src=5.6.7.8 dst=116.147.107.153 sport=51413 dport=9000 packets=2 bytes=600 [ASSURED] mark=0 use=1
ipv4     2 tcp      6 431997 ESTABLISHED src=198.51.100.7 dst=203.0.113.1 sport=40000 dport=51413 packets=40 bytes=4000 src=192.168.5.124 dst=198.51.100.7 sport=51413 dport=40000 packets=25 bytes=2500 [ASSURED] mark=0 use=1
`
		scan2 = `ipv4     2 tcp      6 431997 ESTABLISHED src=192.168.5.23 dst=93.184.216.34 sport=51234 dport=443 packets=13 bytes=1300 src=93.184.216.34 dst=192.168.5.23 sport=443 dport=51234 packets=10 bytes=9700 [ASSURED] mark=0 use=1
ipv4     2 udp      17 100 src=116.147.107.153 dst=1.2.3.4 sport=9000 dport=51413 packets=3 bytes=700 src=5.6.7.8 dst=116.147.107.153 sport=51413 dport=9000 packets=3 bytes=800 [ASSURED] mark=0 use=1
ipv4     2 tcp      6 431997 ESTABLISHED src=198.51.100.7 dst=203.0.113.1 sport=40000 dport=51413 packets=45 bytes=4500 src=192.168.5.124 dst=198.51.100.7 sport=51413 dport=40000 packets=26 bytes=2600 [ASSURED] mark=0 use=1
`
	)
	if err := os.WriteFile(proc, []byte(scan1), 0o600); err != nil {
		t.Fatal(err)
	}
	a.wanAccountTick()
	if err := os.WriteFile(proc, []byte(scan2), 0o600); err != nil {
		t.Fatal(err)
	}
	a.wanAccountTick()

	st := a.WANBreakdownStatus()
	// Scan 2 deltas: device .23 tx=100 rx=200 (outbound), device .124 tx=100
	// rx=500 (inbound DNAT), router-local tx=200 rx=200.
	if st.AttributedRxBytes != 700 || st.AttributedTxBytes != 200 {
		t.Fatalf("attributed = %d/%d, want 700/200", st.AttributedRxBytes, st.AttributedTxBytes)
	}
	if st.UnattributedRxBytes != 200 || st.UnattributedTxBytes != 200 {
		t.Fatalf("unattributed = %d/%d, want 200/200", st.UnattributedRxBytes, st.UnattributedTxBytes)
	}

	// The ledger carries both devices, including the inbound DNAT upload.
	rep := a.DeviceTraffic(1, false)
	byMAC := map[string]stewards.DeviceTrafficItem{}
	for _, d := range rep.Devices {
		byMAC[d.MAC] = d
	}
	if d := byMAC["02:00:00:00:00:23"]; d.WANRxBytes != 700 || d.WANTxBytes != 300 {
		t.Fatalf("outbound device ledger = %+v, want rx=700 tx=300", d)
	}
	if d := byMAC["02:00:00:00:00:24"]; d.WANRxBytes != 4500 || d.WANTxBytes != 2600 {
		t.Fatalf("inbound device ledger = %+v, want rx=4500 tx=2600 (directions swapped)", d)
	}
}
func TestClampWANDeltasToWANPort(t *testing.T) {
	deltas := []stewards.WANFlowDelta{
		{IP: "192.168.5.27", RxBytes: 6 << 20, TxBytes: 4 << 20},
		{IP: "192.168.5.124", RxBytes: 4 << 20, TxBytes: 6 << 20},
	}
	if rawRx, rawTx, clamped := clampWANDeltasToWANPort(deltas, 100<<20, 100<<20); clamped || rawRx != 10<<20 || rawTx != 10<<20 {
		t.Fatalf("no clamp expected when the sum fits the WAN port delta: raw=%d/%d clamped=%v", rawRx, rawTx, clamped)
	}
	if deltas[0].RxBytes != 6<<20 || deltas[1].TxBytes != 6<<20 {
		t.Fatal("unchanged batch was mutated")
	}

	rawRx, rawTx, clamped := clampWANDeltasToWANPort(deltas, 5<<20, 5<<20)
	if !clamped || rawRx != 10<<20 || rawTx != 10<<20 {
		t.Fatalf("expected clamp with pre-scale totals 10MiB/10MiB, got raw=%d/%d clamped=%v", rawRx, rawTx, clamped)
	}
	var sumRx, sumTx uint64
	for _, d := range deltas {
		sumRx += d.RxBytes
		sumTx += d.TxBytes
	}
	if sumRx > 5<<20 || sumTx > 5<<20 {
		t.Fatalf("scaled sums exceed WAN port delta: rx %d tx %d", sumRx, sumTx)
	}
	if deltas[0].RxBytes != 3<<20 || deltas[0].TxBytes != 2<<20 {
		t.Fatalf("proportional scaling mismatch: %+v", deltas[0])
	}

	// Asymmetric clamp: an upload spike or zero wanTx must not touch legitimate RxBytes.
	asym := []stewards.WANFlowDelta{
		{IP: "192.168.5.27", RxBytes: 50 << 20, TxBytes: 1000},
	}
	if _, _, clamped := clampWANDeltasToWANPort(asym, 50<<20, 0); !clamped {
		t.Fatal("expected asymmetric tx clamp")
	}
	if asym[0].RxBytes != 50<<20 || asym[0].TxBytes != 0 {
		t.Fatalf("asymmetric clamp corrupted rx: %+v", asym[0])
	}

	zeroed := []stewards.WANFlowDelta{{IP: "192.168.5.27", RxBytes: 1, TxBytes: 2}}
	if _, _, clamped := clampWANDeltasToWANPort(zeroed, 0, 0); !clamped || zeroed[0].RxBytes != 0 || zeroed[0].TxBytes != 0 {
		t.Fatal("zero WAN delta must zero all attributed bytes")
	}

	zeroBatch := []stewards.WANFlowDelta{{IP: "192.168.5.27", RxBytes: 0, TxBytes: 0}}
	if _, _, clamped := clampWANDeltasToWANPort(zeroBatch, 0, 0); clamped {
		t.Fatal("all-zero batch against zero WAN delta must not report clamp")
	}

	empty := []stewards.WANFlowDelta{}
	if _, _, clamped := clampWANDeltasToWANPort(empty, 100<<20, 100<<20); clamped {
		t.Fatal("empty batch must be a no-op")
	}
}

type wanTestProcReader struct {
	netDev string
}

func (r *wanTestProcReader) ReadFile(path string) ([]byte, error) {
	if path == "/proc/net/dev" {
		return []byte(r.netDev), nil
	}
	return nil, os.ErrNotExist
}

func TestWANPortDeltaSinceLastTickResetsAndStaleSamples(t *testing.T) {
	now := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	pr := &wanTestProcReader{
		netDev: "Inter-|   Receive\n face |bytes\n ppp0: 1000 0 0 0 0 0 0 0 2000 0 0 0 0 0 0 0\n",
	}
	a := &App{
		mon: stewards.NewMonitor(pr, "", func() time.Time { return now }, nil),
	}

	// First tick only primes the baseline.
	a.mon.Tick()
	if _, _, ok := a.wanPortDeltaSinceLastTick(now); ok {
		t.Fatal("first call must only prime baseline")
	}

	// Un-refreshed monitor sample (same UpdatedAt) must not produce a zero delta.
	if _, _, ok := a.wanPortDeltaSinceLastTick(now.Add(5 * time.Second)); ok {
		t.Fatal("un-refreshed monitor sample must be skipped")
	}

	// Normal monotonic advance returns the exact delta.
	now = now.Add(5 * time.Second)
	pr.netDev = "Inter-|   Receive\n face |bytes\n ppp0: 6000 0 0 0 0 0 0 0 9000 0 0 0 0 0 0 0\n"
	a.mon.Tick()
	rx, tx, ok := a.wanPortDeltaSinceLastTick(now)
	if !ok || rx != 5000 || tx != 7000 {
		t.Fatalf("normal delta = %d/%d ok=%v, want 5000/7000 true", rx, tx, ok)
	}

	// Counter reset (PPPoE reconnect) must skip clamping instead of returning 0/0 true.
	now = now.Add(5 * time.Second)
	pr.netDev = "Inter-|   Receive\n face |bytes\n ppp0: 500 0 0 0 0 0 0 0 800 0 0 0 0 0 0 0\n"
	a.mon.Tick()
	if _, _, ok := a.wanPortDeltaSinceLastTick(now); ok {
		t.Fatal("counter reset must return ok=false")
	}

	// Next tick after reset resumes cleanly from the new baseline.
	now = now.Add(5 * time.Second)
	pr.netDev = "Inter-|   Receive\n face |bytes\n ppp0: 1500 0 0 0 0 0 0 0 2800 0 0 0 0 0 0 0\n"
	a.mon.Tick()
	rx, tx, ok = a.wanPortDeltaSinceLastTick(now)
	if !ok || rx != 1000 || tx != 2000 {
		t.Fatalf("post-reset delta = %d/%d ok=%v, want 1000/2000 true", rx, tx, ok)
	}

	// Interface switch must skip clamping instead of subtracting mismatched counters.
	now = now.Add(5 * time.Second)
	pr.netDev = "Inter-|   Receive\n face |bytes\n eth0: 99999 0 0 0 0 0 0 0 88888 0 0 0 0 0 0 0\n"
	a.mon.Tick()
	if _, _, ok := a.wanPortDeltaSinceLastTick(now); ok {
		t.Fatal("interface switch must return ok=false")
	}

	// Stale monitor resets wanWANSeen so recovery re-primes cleanly.
	if _, _, ok := a.wanPortDeltaSinceLastTick(now.Add(wanMonitorStaleLimit + time.Second)); ok {
		t.Fatal("stale monitor must return ok=false")
	}
	if a.wanWANSeen {
		t.Fatal("stale monitor must reset wanWANSeen")
	}

	// 2s monitor vs 5s conntrack beat: a 4s monitor delta observed across a 5s
	// conntrack scan is pro-rated by 5/4 so steady downloads aren't under-counted.
	base := time.Date(2027, 1, 1, 11, 0, 0, 0, time.UTC)
	now = base
	pr.netDev = "Inter-|   Receive\n face |bytes\n ppp0: 100000 0 0 0 0 0 0 0 200000 0 0 0 0 0 0 0\n"
	a.mon.Tick()
	_, _, _ = a.wanPortDeltaSinceLastTick(base)
	// Monitor advances 4s (+40 MiB rx / +8 MiB tx) while scan runs at t+5s.
	now = base.Add(4 * time.Second)
	pr.netDev = fmt.Sprintf("Inter-|   Receive\n face |bytes\n ppp0: %d 0 0 0 0 0 0 0 %d 0 0 0 0 0 0 0\n", 100000+(40<<20), 200000+(8<<20))
	a.mon.Tick()
	rx, tx, ok = a.wanPortDeltaSinceLastTick(base.Add(5 * time.Second))
	if !ok || rx != 50<<20 || tx != 10<<20 {
		t.Fatalf("beat-pro-rated delta = %d/%d ok=%v, want 50MiB/10MiB true", rx, tx, ok)
	}
}
