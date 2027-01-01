package stewards

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTestConntrack(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write conntrack fixture: %v", err)
	}
}

func readTestAcct(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read acct: %v", err)
	}
	return string(b)
}

const testWANConntrack = `ipv4     2 tcp      6 431997 ESTABLISHED src=192.168.5.23 dst=93.184.216.34 sport=51234 dport=443 packets=10 bytes=1000 src=93.184.216.34 dst=192.168.5.23 sport=443 dport=51234 packets=8 bytes=9000 [ASSURED] mark=0 use=1
ipv4     2 tcp      6 431997 ESTABLISHED src=192.168.5.23 dst=192.168.5.10 sport=50000 dport=445 packets=5 bytes=50000 src=192.168.5.10 dst=192.168.5.23 sport=445 dport=50000 packets=4 bytes=40000 [ASSURED] mark=0 use=1
ipv4     2 tcp      6 119 SYN_SENT src=192.168.5.24 dst=1.1.1.1 sport=40000 dport=443 packets=1 bytes=60 [UNREPLIED] src=1.1.1.1 dst=192.168.5.24 sport=443 dport=40000 packets=0 bytes=0 mark=0 use=1
ipv6     10 tcp     6 431997 ESTABLISHED src=2408:1::2 dst=2606:4700::1111 sport=52000 dport=443 packets=2 bytes=200 src=2606:4700::1111 dst=2408:1::2 sport=443 dport=52000 packets=2 bytes=1800 [ASSURED] mark=0 use=1
`

func TestWANAccountingEnableScanDisable(t *testing.T) {
	dir := t.TempDir()
	acctPath := filepath.Join(dir, "nf_conntrack_acct")
	procPath := filepath.Join(dir, "nf_conntrack")
	if err := os.WriteFile(acctPath, []byte("0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Start with an empty conntrack table before Enable so flows added after
	// Enable are credited in full, then verify pre-existing flows on re-enable
	// are baselined rather than double-counted.
	writeTestConntrack(t, procPath, "")

	w := NewWANAccounting(WANAccountingOptions{ProcPath: procPath, AcctPath: acctPath})
	if !w.Probe() {
		t.Fatal("Probe should report supported with acct and proc files present")
	}
	st := w.Status()
	if st.Enabled || !st.Supported || st.Source != "" {
		t.Fatalf("initial status mismatch: %+v", st)
	}

	if err := w.Enable(); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	if got := readTestAcct(t, acctPath); got != "1\n" {
		t.Fatalf("acct after Enable = %q, want 1", got)
	}
	st = w.Status()
	if !st.Enabled || !st.Supported || st.Source != "conntrack-acct" {
		t.Fatalf("enabled status mismatch: %+v", st)
	}

	// Flows appearing after Enable are credited in full, splitting upload
	// (original) vs download (reply), and ignoring LAN + unreplied flows.
	writeTestConntrack(t, procPath, testWANConntrack)
	deltas, err := w.Scan()
	if err != nil {
		t.Fatalf("Scan 1: %v", err)
	}
	byIP := map[string]WANFlowDelta{}
	for _, d := range deltas {
		byIP[d.IP] = d
	}
	if len(byIP) != 2 {
		t.Fatalf("Scan 1 IPs = %+v, want 2 WAN sources", byIP)
	}
	if d := byIP["192.168.5.23"]; d.RxBytes != 9000 || d.TxBytes != 1000 {
		t.Fatalf("Scan 1 v4 delta = %+v, want rx=9000 tx=1000", d)
	}
	if d := byIP["2408:1::2"]; d.RxBytes != 1800 || d.TxBytes != 200 {
		t.Fatalf("Scan 1 v6 delta = %+v, want rx=1800 tx=200", d)
	}
	if _, ok := byIP["192.168.5.24"]; ok {
		t.Fatal("unreplied flow must not be credited as WAN")
	}
	if _, ok := byIP["192.168.5.10"]; ok {
		t.Fatal("LAN-to-LAN flow must not be credited as WAN")
	}
	if st := w.Status(); st.ActiveFlows != 2 {
		t.Fatalf("ActiveFlows = %d, want 2", st.ActiveFlows)
	}

	// Second scan: only growth is credited; unchanged IPv6 flow yields nothing;
	// a newly replied flow is credited in full.
	writeTestConntrack(t, procPath, `ipv4     2 tcp      6 431997 ESTABLISHED src=192.168.5.23 dst=93.184.216.34 sport=51234 dport=443 packets=15 bytes=1500 src=93.184.216.34 dst=192.168.5.23 sport=443 dport=51234 packets=12 bytes=12000 [ASSURED] mark=0 use=1
ipv4     2 tcp      6 431997 ESTABLISHED src=192.168.5.24 dst=1.1.1.1 sport=40000 dport=443 packets=2 bytes=300 src=1.1.1.1 dst=192.168.5.24 sport=443 dport=40000 packets=2 bytes=700 [ASSURED] mark=0 use=1
ipv6     10 tcp     6 431997 ESTABLISHED src=2408:1::2 dst=2606:4700::1111 sport=52000 dport=443 packets=2 bytes=200 src=2606:4700::1111 dst=2408:1::2 sport=443 dport=52000 packets=2 bytes=1800 [ASSURED] mark=0 use=1
`)
	deltas, err = w.Scan()
	if err != nil {
		t.Fatalf("Scan 2: %v", err)
	}
	byIP = map[string]WANFlowDelta{}
	for _, d := range deltas {
		byIP[d.IP] = d
	}
	if len(byIP) != 2 {
		t.Fatalf("Scan 2 IPs = %+v, want 2", byIP)
	}
	if d := byIP["192.168.5.23"]; d.RxBytes != 3000 || d.TxBytes != 500 {
		t.Fatalf("Scan 2 growth delta = %+v, want rx=3000 tx=500", d)
	}
	if d := byIP["192.168.5.24"]; d.RxBytes != 700 || d.TxBytes != 300 {
		t.Fatalf("Scan 2 newly replied delta = %+v, want rx=700 tx=300", d)
	}
	if _, ok := byIP["2408:1::2"]; ok {
		t.Fatal("unchanged IPv6 flow must not produce a delta")
	}

	// Shrinking counters (5-tuple reuse/reset) must never underflow, AND must
	// reset the flow baseline so subsequent growth on the reused tuple is counted.
	writeTestConntrack(t, procPath, `ipv4     2 tcp      6 431997 ESTABLISHED src=192.168.5.23 dst=93.184.216.34 sport=51234 dport=443 packets=1 bytes=100 src=93.184.216.34 dst=192.168.5.23 sport=443 dport=51234 packets=1 bytes=100 [ASSURED] mark=0 use=1
`)
	deltas, err = w.Scan()
	if err != nil {
		t.Fatalf("Scan 3: %v", err)
	}
	if len(deltas) != 0 {
		t.Fatalf("Scan 3 deltas = %+v, want none on counter shrink", deltas)
	}
	// Stale entries were pruned; only the remaining flow is tracked.
	if st := w.Status(); st.ActiveFlows != 1 {
		t.Fatalf("ActiveFlows after prune = %d, want 1", st.ActiveFlows)
	}

	// Scan 4: growth after reset is counted from the reset baseline (100 -> 400 / 900).
	writeTestConntrack(t, procPath, `ipv4     2 tcp      6 431997 ESTABLISHED src=192.168.5.23 dst=93.184.216.34 sport=51234 dport=443 packets=3 bytes=400 src=93.184.216.34 dst=192.168.5.23 sport=443 dport=51234 packets=4 bytes=900 [ASSURED] mark=0 use=1
`)
	deltas, err = w.Scan()
	if err != nil {
		t.Fatalf("Scan 4: %v", err)
	}
	if len(deltas) != 1 || deltas[0].TxBytes != 300 || deltas[0].RxBytes != 800 {
		t.Fatalf("Scan 4 deltas after reset = %+v, want tx=300 rx=800", deltas)
	}

	if err := w.Disable(); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	if got := readTestAcct(t, acctPath); got != "0\n" {
		t.Fatalf("acct after Disable = %q, want restored 0", got)
	}
	st = w.Status()
	if st.Enabled || st.ActiveFlows != 0 {
		t.Fatalf("disabled status mismatch: %+v", st)
	}
	if deltas, err := w.Scan(); err != nil || len(deltas) != 0 {
		t.Fatalf("Scan while disabled = %+v, %v; want nil, nil", deltas, err)
	}

	// Re-enabling while the same long-lived flow is still present must baseline
	// it instead of double-counting its historical 400/900 bytes.
	if err := w.Enable(); err != nil {
		t.Fatalf("re-Enable: %v", err)
	}
	if deltas, err := w.Scan(); err != nil || len(deltas) != 0 {
		t.Fatalf("re-Enable double-counted pre-existing flow: deltas=%+v err=%v", deltas, err)
	}
	writeTestConntrack(t, procPath, `ipv4     2 tcp      6 431997 ESTABLISHED src=192.168.5.23 dst=93.184.216.34 sport=51234 dport=443 packets=4 bytes=650 src=93.184.216.34 dst=192.168.5.23 sport=443 dport=51234 packets=5 bytes=1400 [ASSURED] mark=0 use=1
`)
	if deltas, err := w.Scan(); err != nil || len(deltas) != 1 || deltas[0].TxBytes != 250 || deltas[0].RxBytes != 500 {
		t.Fatalf("post-re-Enable growth = %+v err=%v, want tx=250 rx=500", deltas, err)
	}
}

func TestWANAccountingUnsupported(t *testing.T) {
	dir := t.TempDir()
	w := NewWANAccounting(WANAccountingOptions{
		ProcPath: filepath.Join(dir, "nf_conntrack"),
		AcctPath: filepath.Join(dir, "missing_acct"),
	})
	if w.Probe() {
		t.Fatal("Probe should be false when acct path is missing")
	}
	err := w.Enable()
	if !errors.Is(err, ErrWANAccountingUnsupported) {
		t.Fatalf("Enable err = %v, want ErrWANAccountingUnsupported", err)
	}
	st := w.Status()
	if st.Enabled || st.Supported {
		t.Fatalf("unsupported status mismatch: %+v", st)
	}

	// Present acct file without readable conntrack table is also unsupported.
	acctPath := filepath.Join(dir, "acct_only")
	if err := os.WriteFile(acctPath, []byte("0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w2 := NewWANAccounting(WANAccountingOptions{
		ProcPath: filepath.Join(dir, "missing_conntrack"),
		AcctPath: acctPath,
	})
	if w2.Probe() {
		t.Fatal("Probe should be false when proc table is missing")
	}
	if err := w2.Enable(); !errors.Is(err, ErrWANAccountingUnsupported) {
		t.Fatalf("Enable without proc table = %v, want ErrWANAccountingUnsupported", err)
	}
	if got := readTestAcct(t, acctPath); got != "0\n" {
		t.Fatalf("acct mutated when proc table missing: %q", got)
	}
}

func TestWANAccountingDisableRetryAfterWriteFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0400 does not block root writes")
	}
	dir := t.TempDir()
	acctPath := filepath.Join(dir, "acct")
	procPath := filepath.Join(dir, "conntrack")
	if err := os.WriteFile(acctPath, []byte("0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeTestConntrack(t, procPath, "")
	w := NewWANAccounting(WANAccountingOptions{ProcPath: procPath, AcctPath: acctPath})
	if err := w.Enable(); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	// Make acct read-only so Disable fails to restore "0".
	if err := os.Chmod(acctPath, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := w.Disable(); err == nil {
		t.Fatal("expected Disable to fail on read-only acct file")
	}
	if !w.Enabled() {
		t.Fatal("Disable failure must keep enabled=true so retry restores sysctl")
	}
	if err := os.Chmod(acctPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w.Disable(); err != nil {
		t.Fatalf("Disable retry failed: %v", err)
	}
	if got := readTestAcct(t, acctPath); got != "0\n" {
		t.Fatalf("acct after retry = %q, want 0", got)
	}
}

func TestWANAccountingFlowCapSharedAcrossDualStack(t *testing.T) {
	dir := t.TempDir()
	acctPath := filepath.Join(dir, "acct")
	procPath := filepath.Join(dir, "conntrack")
	if err := os.WriteFile(acctPath, []byte("0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeTestConntrack(t, procPath, "")
	w := NewWANAccounting(WANAccountingOptions{ProcPath: procPath, AcctPath: acctPath, MaxFlows: 1})
	if err := w.Enable(); err != nil {
		t.Fatal(err)
	}
	writeTestConntrack(t, procPath, `ipv4     2 tcp      6 431997 ESTABLISHED src=192.168.5.23 dst=93.184.216.34 sport=51234 dport=443 packets=10 bytes=1000 src=93.184.216.34 dst=192.168.5.23 sport=443 dport=51234 packets=8 bytes=9000 [ASSURED] mark=0 use=1
ipv6     10 tcp     6 431997 ESTABLISHED src=2408:1::2 dst=2606:4700::1111 sport=52000 dport=443 packets=2 bytes=200 src=2606:4700::1111 dst=2408:1::2 sport=443 dport=52000 packets=2 bytes=1800 [ASSURED] mark=0 use=1
`)
	deltas, err := w.Scan()
	if err != nil {
		t.Fatal(err)
	}
	if len(deltas) != 1 || w.Status().ActiveFlows != 1 {
		t.Fatalf("shared dual-stack flow cap not enforced: deltas=%+v flows=%d", deltas, w.Status().ActiveFlows)
	}
}

func TestWANAccountingBaselineOverflowNeverDoubleCountsOnSlotRelease(t *testing.T) {
	dir := t.TempDir()
	acctPath := filepath.Join(dir, "acct")
	procPath := filepath.Join(dir, "conntrack")
	if err := os.WriteFile(acctPath, []byte("0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const (
		flowA = "ipv4     2 tcp      6 431997 ESTABLISHED src=192.168.5.20 dst=1.1.1.1 sport=40001 dport=443 packets=10 bytes=1000 src=1.1.1.1 dst=192.168.5.20 sport=443 dport=40001 packets=10 bytes=2000 [ASSURED] mark=0 use=1\n"
		flowB = "ipv4     2 tcp      6 431997 ESTABLISHED src=192.168.5.21 dst=8.8.8.8 sport=40002 dport=443 packets=10000 bytes=1073741824 src=8.8.8.8 dst=192.168.5.21 sport=443 dport=40002 packets=10000 bytes=1073741824 [ASSURED] mark=0 use=1\n"
	)
	// Two pre-existing flows exceed MaxFlows=1 at Enable() time (flowB overflows).
	writeTestConntrack(t, procPath, flowA+flowB)
	w := NewWANAccounting(WANAccountingOptions{ProcPath: procPath, AcctPath: acctPath, MaxFlows: 1})
	if err := w.Enable(); err != nil {
		t.Fatalf("Enable: %v", err)
	}

	// Flow A exits, freeing its slot after scan 1 prunes it; flow B stays at 1 GiB.
	writeTestConntrack(t, procPath, flowB)
	if deltas, err := w.Scan(); err != nil || len(deltas) != 0 {
		t.Fatalf("Scan 1 (slot prune) = %+v, %v; want no delta", deltas, err)
	}
	// Scan 2 admits flow B into the freed slot as baseline-only (0 GiB credited!).
	if deltas, err := w.Scan(); err != nil || len(deltas) != 0 {
		t.Fatalf("Scan 2 double-counted overflowed 1 GiB pre-existing flow: deltas=%+v err=%v", deltas, err)
	}
	if got := w.Status().ActiveFlows; got != 1 {
		t.Fatalf("ActiveFlows after admitting flowB = %d, want 1", got)
	}

	// Scan 3: subsequent growth on flow B is credited accurately.
	flowBGrown := "ipv4     2 tcp      6 431997 ESTABLISHED src=192.168.5.21 dst=8.8.8.8 sport=40002 dport=443 packets=10001 bytes=1073742324 src=8.8.8.8 dst=192.168.5.21 sport=443 dport=40002 packets=10002 bytes=1073742824 [ASSURED] mark=0 use=1\n"
	writeTestConntrack(t, procPath, flowBGrown)
	deltas, err := w.Scan()
	if err != nil || len(deltas) != 1 || deltas[0].TxBytes != 500 || deltas[0].RxBytes != 1000 {
		t.Fatalf("Scan 3 post-admission growth = %+v, %v; want tx=500 rx=1000", deltas, err)
	}
}

func TestWANAccountingInboundDNATAndHairpin(t *testing.T) {
	dir := t.TempDir()
	acctPath := filepath.Join(dir, "acct")
	procPath := filepath.Join(dir, "conntrack")
	if err := os.WriteFile(acctPath, []byte("0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeTestConntrack(t, procPath, "")
	w := NewWANAccounting(WANAccountingOptions{
		ProcPath: procPath,
		AcctPath: acctPath,
		IsLANClient: func(addr netip.Addr) bool {
			s := addr.String()
			return strings.HasPrefix(s, "192.168.5.") || s == "2408:1::2"
		},
	})
	if err := w.Enable(); err != nil {
		t.Fatal(err)
	}

	// Inbound DNAT (BT seeding / port forward): the reply side is the LAN
	// client, so upload = reply bytes and download = original bytes.
	// Hairpin NAT via the public address (both sides LAN) stays excluded.
	writeTestConntrack(t, procPath, `ipv4     2 tcp      6 431997 ESTABLISHED src=198.51.100.7 dst=203.0.113.1 sport=40000 dport=51413 packets=40 bytes=4000 src=192.168.5.124 dst=198.51.100.7 sport=51413 dport=40000 packets=25 bytes=2500 [ASSURED] mark=0 use=1
ipv4     2 tcp      6 431997 ESTABLISHED src=192.168.5.23 dst=203.0.113.1 sport=41000 dport=8443 packets=5 bytes=500 src=192.168.5.10 dst=192.168.5.23 sport=8443 dport=41000 packets=4 bytes=600 [ASSURED] mark=0 use=1
ipv6     10 tcp      6 431997 ESTABLISHED src=2606:4700::1111 dst=2408:1::2 sport=44000 dport=443 packets=7 bytes=700 src=2408:1::2 dst=2606:4700::1111 sport=443 dport=44000 packets=3 bytes=300 [ASSURED] mark=0 use=1
`)
	deltas, err := w.Scan()
	if err != nil {
		t.Fatal(err)
	}
	byIP := map[string]WANFlowDelta{}
	for _, d := range deltas {
		byIP[d.IP] = d
	}
	if len(byIP) != 2 {
		t.Fatalf("scan IPs = %+v, want inbound v4 + v6 only", byIP)
	}
	if d := byIP["192.168.5.124"]; d.TxBytes != 2500 || d.RxBytes != 4000 {
		t.Fatalf("inbound v4 delta = %+v, want tx=2500 rx=4000 (directions swapped)", d)
	}
	if d := byIP["2408:1::2"]; d.TxBytes != 300 || d.RxBytes != 700 {
		t.Fatalf("inbound v6 delta = %+v, want tx=300 rx=700", d)
	}
}

func TestWANAccountingIPv6InboundIdentityChangeDoesNotSpike(t *testing.T) {
	dir := t.TempDir()
	acctPath := filepath.Join(dir, "acct")
	procPath := filepath.Join(dir, "conntrack")
	if err := os.WriteFile(acctPath, []byte("0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeTestConntrack(t, procPath, "")
	known := false
	w := NewWANAccounting(WANAccountingOptions{
		ProcPath: procPath,
		AcctPath: acctPath,
		IsLANClient: func(addr netip.Addr) bool {
			return known && addr.String() == "2408:1::2"
		},
	})
	if err := w.Enable(); err != nil {
		t.Fatal(err)
	}
	row := "ipv6     10 tcp      6 431997 ESTABLISHED src=2606:4700::1111 dst=2408:1::2 sport=44000 dport=443 packets=100 bytes=1000000 src=2408:1::2 dst=2606:4700::1111 sport=443 dport=44000 packets=1 bytes=100 [ASSURED] mark=0 use=1\n"
	writeTestConntrack(t, procPath, row)
	if _, err := w.Scan(); err != nil {
		t.Fatal(err)
	}
	// Client transitions from unknown -> known while flow counters stay unchanged: zero phantom delta.
	known = true
	deltas, err := w.Scan()
	if err != nil {
		t.Fatal(err)
	}
	if len(deltas) != 0 {
		t.Fatalf("expected zero phantom delta on client identity flip, got %+v", deltas)
	}
}

func TestWANAccountingSoftDeleteGrace(t *testing.T) {
	dir := t.TempDir()
	acctPath := filepath.Join(dir, "nf_conntrack_acct")
	procPath := filepath.Join(dir, "nf_conntrack")
	if err := os.WriteFile(acctPath, []byte("0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeTestConntrack(t, procPath, "")

	w := NewWANAccounting(WANAccountingOptions{ProcPath: procPath, AcctPath: acctPath})
	if err := w.Enable(); err != nil {
		t.Fatalf("Enable: %v", err)
	}

	flow := "ipv4     2 tcp      6 431997 ESTABLISHED src=192.168.5.27 dst=93.184.216.34 sport=64873 dport=443 packets=10 bytes=1000 src=93.184.216.34 dst=192.168.5.27 sport=443 dport=64873 packets=8 bytes=9000 [ASSURED] mark=0 use=1\n"

	// Scan 1: first-seen flow is credited in full.
	writeTestConntrack(t, procPath, flow)
	deltas, err := w.Scan()
	if err != nil || len(deltas) != 1 || deltas[0].TxBytes != 1000 || deltas[0].RxBytes != 9000 {
		t.Fatalf("Scan 1 first-seen = %+v, %v; want tx=1000 rx=9000", deltas, err)
	}

	// Scan 2: flow absent -> no delta, baseline retained within the grace window.
	writeTestConntrack(t, procPath, "")
	if deltas, err = w.Scan(); err != nil || len(deltas) != 0 {
		t.Fatalf("Scan 2 absent flow produced deltas: %+v, %v", deltas, err)
	}

	// Scan 3: flow back with grown counters -> incremental delta, not a full re-credit.
	grown := "ipv4     2 tcp      6 431997 ESTABLISHED src=192.168.5.27 dst=93.184.216.34 sport=64873 dport=443 packets=12 bytes=1200 src=93.184.216.34 dst=192.168.5.27 sport=443 dport=64873 packets=9 bytes=9500 [ASSURED] mark=0 use=1\n"
	writeTestConntrack(t, procPath, grown)
	if deltas, err = w.Scan(); err != nil || len(deltas) != 1 || deltas[0].TxBytes != 200 || deltas[0].RxBytes != 500 {
		t.Fatalf("Scan 3 re-seen growth = %+v, %v; want tx=200 rx=500 (grace kept baseline)", deltas, err)
	}

	// Scans 4-6: three consecutive absences drop the baseline.
	for i := 0; i < wanFlowMissGrace; i++ {
		writeTestConntrack(t, procPath, "")
		if deltas, err = w.Scan(); err != nil || len(deltas) != 0 {
			t.Fatalf("Scan %d absent produced deltas: %+v, %v", 4+i, deltas, err)
		}
	}

	// Scan 7: flow re-appears (counters restarted) -> treated as new and
	// credited in full only because the baseline was dropped after grace.
	writeTestConntrack(t, procPath, flow)
	if deltas, err = w.Scan(); err != nil || len(deltas) != 1 || deltas[0].TxBytes != 1000 || deltas[0].RxBytes != 9000 {
		t.Fatalf("Scan 7 post-grace first-seen = %+v, %v; want tx=1000 rx=9000", deltas, err)
	}
	if w.Status().ActiveFlows != 1 {
		t.Fatalf("ActiveFlows = %d, want 1", w.Status().ActiveFlows)
	}
}

func TestWANAccountingCapacityPressurePreservesActiveFlows(t *testing.T) {
	dir := t.TempDir()
	acctPath := filepath.Join(dir, "nf_conntrack_acct")
	procPath := filepath.Join(dir, "nf_conntrack")
	if err := os.WriteFile(acctPath, []byte("0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeTestConntrack(t, procPath, "")

	w := NewWANAccounting(WANAccountingOptions{ProcPath: procPath, AcctPath: acctPath, MaxFlows: 2})
	if err := w.Enable(); err != nil {
		t.Fatalf("Enable: %v", err)
	}

	flowA := "ipv4     2 tcp      6 431997 ESTABLISHED src=192.168.5.10 dst=93.184.216.34 sport=40001 dport=443 packets=100 bytes=5000000 src=93.184.216.34 dst=192.168.5.10 sport=443 dport=40001 packets=100 bytes=9000000 [ASSURED] mark=0 use=1\n"
	flowB := "ipv4     2 tcp      6 431997 ESTABLISHED src=192.168.5.11 dst=93.184.216.34 sport=40002 dport=443 packets=10 bytes=1000 src=93.184.216.34 dst=192.168.5.11 sport=443 dport=40002 packets=10 bytes=2000 [ASSURED] mark=0 use=1\n"
	flowC := "ipv4     2 tcp      6 431997 ESTABLISHED src=192.168.5.12 dst=93.184.216.34 sport=40003 dport=443 packets=5 bytes=300 src=93.184.216.34 dst=192.168.5.12 sport=443 dport=40003 packets=5 bytes=400 [ASSURED] mark=0 use=1\n"

	// Scan 1: seed A and B (table full at 2/2).
	writeTestConntrack(t, procPath, flowA+flowB)
	if _, err := w.Scan(); err != nil {
		t.Fatal(err)
	}

	// Scan 2: B disappears into grace (misses=1), A remains active (misses=0).
	writeTestConntrack(t, procPath, flowA)
	if deltas, err := w.Scan(); err != nil || len(deltas) != 0 {
		t.Fatalf("Scan 2 = %+v, %v; want empty", deltas, err)
	}

	// Scan 3: new flow C appears BEFORE active flow A in nf_conntrack.
	// Capacity pressure must evict grace flow B (misses>0) and NEVER evict A
	// (misses==0) which appears later in the same scan.
	flowAGrown := "ipv4     2 tcp      6 431997 ESTABLISHED src=192.168.5.10 dst=93.184.216.34 sport=40001 dport=443 packets=101 bytes=5000100 src=93.184.216.34 dst=192.168.5.10 sport=443 dport=40001 packets=101 bytes=9000200 [ASSURED] mark=0 use=1\n"
	writeTestConntrack(t, procPath, flowC+flowAGrown)
	deltas, err := w.Scan()
	if err != nil {
		t.Fatal(err)
	}
	byIP := map[string]WANFlowDelta{}
	for _, d := range deltas {
		byIP[d.IP] = d
	}
	if d := byIP["192.168.5.10"]; d.TxBytes != 100 || d.RxBytes != 200 {
		t.Fatalf("active flow A was evicted mid-scan and re-credited: got %+v, want tx=100 rx=200", d)
	}
	if d := byIP["192.168.5.12"]; d.TxBytes != 300 || d.RxBytes != 400 {
		t.Fatalf("new flow C = %+v, want tx=300 rx=400", d)
	}

	// Scan 4: all 2 slots hold active flows (A, C) and a 3rd new flow appears BEFORE A.
	// Must overflow cleanly instead of evicting active flow A.
	writeTestConntrack(t, procPath, flowB+flowAGrown+flowC)
	deltas, err = w.Scan()
	if err != nil {
		t.Fatal(err)
	}
	if !w.overflowed {
		t.Fatal("expected overflow when all slots hold active flows")
	}
	for _, d := range deltas {
		if d.IP == "192.168.5.10" {
			t.Fatalf("active flow A re-credited during overflow: %+v", d)
		}
	}
}

func TestWANAccountingOwnershipMarkerLifecycle(t *testing.T) {
	dir := t.TempDir()
	procPath := filepath.Join(dir, "nf_conntrack")
	acctPath := filepath.Join(dir, "nf_conntrack_acct")
	markerPath := filepath.Join(dir, "conntrack-acct-owned")
	writeTestConntrack(t, procPath, "")
	if err := os.WriteFile(acctPath, []byte("0\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	w := NewWANAccounting(WANAccountingOptions{
		ProcPath:   procPath,
		AcctPath:   acctPath,
		MarkerPath: markerPath,
	})
	if err := w.Enable(); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	if _, err := os.Stat(markerPath); err != nil {
		t.Fatalf("expected ownership marker after Enable: %v", err)
	}
	if err := w.Disable(); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	if _, err := os.Stat(markerPath); !os.IsNotExist(err) {
		t.Fatalf("expected ownership marker removed after Disable, err=%v", err)
	}
}
