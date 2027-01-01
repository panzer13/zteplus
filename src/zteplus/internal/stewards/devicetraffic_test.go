package stewards

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zteplus/internal/model"
)

func TestDeviceTrafficAccumulatesAcrossWiFiReconnects(t *testing.T) {
	const mac = "02:aa:bb:cc:dd:01"
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.Local)
	now := t0
	ledger := NewDeviceTrafficLedger(func() time.Time { return now }, 30)

	var m LinkMeter
	m.OnDelta = func(mac string, rx, tx uint64, source string, at time.Time) {
		ledger.RecordDelta(mac, rx, tx, source, at)
	}

	devs := []model.Device{{MAC: mac, Online: true, Interface: "wlan0"}}
	ports := map[string]int{"wlan0": 1}
	wifi := map[string]map[string]*station{
		"wlan0": {
			mac: {netCounters: netCounters{Rx: 1000, Tx: 2000}, rxOK: true, txOK: true},
		},
	}

	// Baseline sample (no delta).
	m.update(devs, ports, wifi, nil, now)
	// First session: client uploads +500 MiB (AP Rx), downloads +100 MiB (AP Tx).
	const mib = 1024 * 1024
	now = now.Add(5 * time.Second)
	wifi["wlan0"][mac].Rx += 500 * mib
	wifi["wlan0"][mac].Tx += 100 * mib
	m.update(devs, ports, wifi, nil, now)

	// Simulate Wi-Fi disconnect/reconnect: driver resets counters to 0.
	now = now.Add(5 * time.Second)
	wifi["wlan0"][mac].Rx = 100
	wifi["wlan0"][mac].Tx = 200
	m.update(devs, ports, wifi, nil, now)

	// Second session after reconnect: client uploads another +200 MiB, downloads +50 MiB.
	now = now.Add(5 * time.Second)
	wifi["wlan0"][mac].Rx += 200 * mib
	wifi["wlan0"][mac].Tx += 50 * mib
	m.update(devs, ports, wifi, nil, now)

	rep := ledger.Report(1, devs, 0.80, 512, false)
	if len(rep.Devices) != 1 {
		t.Fatalf("devices = %d, want 1", len(rep.Devices))
	}
	got := rep.Devices[0]
	if got.RxBytes != 150*mib || got.TxBytes != 700*mib {
		t.Fatalf("got rx=%d tx=%d, want rx=%d tx=%d", got.RxBytes, got.TxBytes, 150*mib, 700*mib)
	}
	if !got.PCDNSuspect {
		t.Fatalf("expected PCDNSuspect=true for 700 MiB up / 150 MiB down, got %+v", got)
	}
	if got.Source != "wifi" {
		t.Fatalf("source = %q, want wifi", got.Source)
	}
}

func TestDeviceTrafficLaninfoFallbackWithoutDoubleCount(t *testing.T) {
	const macDirect = "02:aa:bb:cc:dd:01"
	const macMeshClient = "02:aa:bb:cc:dd:02"
	t0 := time.Date(2026, 12, 20, 12, 0, 0, 0, time.Local)
	now := t0
	ledger := NewDeviceTrafficLedger(func() time.Time { return now }, 30)

	// Both devices have initial LaninfoDev baselines.
	ledger.RecordCounter(macDirect, 1000, 2000, "laninfo", now)
	ledger.RecordCounter(macMeshClient, 1000, 2000, "laninfo", now)

	// Direct LinkMeter covers macDirect (including an idle 0-delta tick at +40s).
	ledger.RecordDelta(macDirect, 5000, 8000, "wifi", now.Add(10*time.Second))
	ledger.RecordDelta(macDirect, 0, 0, "wifi", now.Add(40*time.Second))

	// At +60s, LaninfoDev reports jumps for both clients.
	now = now.Add(60 * time.Second)
	ledger.RecordCounter(macDirect, 6000, 10000, "laninfo", now)
	ledger.RecordCounter(macMeshClient, 4000, 9000, "laninfo", now)

	rep := ledger.Report(1, nil, 0.80, 512, false)
	byMAC := map[string]DeviceTrafficItem{}
	for _, it := range rep.Devices {
		byMAC[it.MAC] = it
	}
	// macDirect must only contain the direct LinkMeter delta (no double counting).
	if d := byMAC[macDirect]; d.RxBytes != 5000 || d.TxBytes != 8000 || d.Source != "wifi" {
		t.Fatalf("macDirect double-counted or wrong: %+v", d)
	}
	// macMeshClient fell back to LaninfoDev delta: rx=3000, tx=7000.
	if d := byMAC[macMeshClient]; d.RxBytes != 3000 || d.TxBytes != 7000 || d.Source != "laninfo" {
		t.Fatalf("macMeshClient fallback mismatch: %+v", d)
	}
}

func TestDeviceTrafficRetentionSnapshotAndOverdueReminder(t *testing.T) {
	const mac = "02:aa:bb:cc:dd:09"
	base := time.Date(2026, 12, 28, 9, 0, 0, 0, time.Local)
	now := base
	ledger := NewDeviceTrafficLedger(func() time.Time { return now }, 30)

	// Record data across 35 days; oldest 5 days must be pruned.
	for off := 34; off >= 0; off-- {
		ledger.RecordDelta(mac, 1000, 2000, "wifi", base.AddDate(0, 0, -off))
	}
	rep30 := ledger.Report(30, []model.Device{{MAC: mac, Alias: "=SUM(A1)", Online: true}}, 0.80, 1, true)
	if rep30.TrackedDays != 30 {
		t.Fatalf("TrackedDays = %d, want 30", rep30.TrackedDays)
	}
	if len(rep30.Devices) != 1 || rep30.Devices[0].RxBytes != 30*1000 || rep30.Devices[0].TxBytes != 30*2000 {
		t.Fatalf("unexpected 30d totals: %+v", rep30.Devices)
	}
	if len(rep30.Daily) != 30 {
		t.Fatalf("daily rows = %d, want 30", len(rep30.Daily))
	}
	if !rep30.ExportOverdue || rep30.DaysSinceExport < 7 {
		t.Fatalf("expected export_overdue=true before first export, got %+v", rep30)
	}

	// CSV export must start with UTF-8 BOM and neutralize Excel formula prefixes.
	csvBytes := FormatDeviceTrafficCSV(rep30)
	if !bytes.HasPrefix(csvBytes, []byte{0xEF, 0xBB, 0xBF}) {
		t.Fatal("CSV missing UTF-8 BOM")
	}
	rows, err := csv.NewReader(bytes.NewReader(csvBytes[3:])).ReadAll()
	if err != nil || len(rows) != 2 {
		t.Fatalf("CSV parse err=%v rows=%d", err, len(rows))
	}
	if rows[1][2] != "'=SUM(A1)" {
		t.Fatalf("CSV formula cell not neutralized: %q", rows[1][2])
	}

	// Flash floor guard refuses save when free space is below floor + headroom.
	path := filepath.Join(t.TempDir(), "device-traffic.json.gz")
	if err := ledger.Save(path, 2_621_440, func(string) (int64, error) { return 2_621_440, nil }, true); err == nil {
		t.Fatal("expected Save to skip when free space lacks headroom above flash floor")
	}

	// Mark exported and save with ample free space, then reload into fresh ledger.
	ledger.MarkExported(now)
	if err := ledger.Save(path, 2_621_440, func(string) (int64, error) { return 20 << 20, nil }, false); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	reloaded := NewDeviceTrafficLedger(func() time.Time { return now }, 30)
	if err := reloaded.Load(path); err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	repAfter := reloaded.Report(7, nil, 0.80, 512, false)
	if repAfter.ExportOverdue {
		t.Fatalf("expected export_overdue=false right after export, got %+v", repAfter)
	}
	if len(repAfter.Devices) != 1 || repAfter.Devices[0].RxBytes != 7*1000 || repAfter.Devices[0].TxBytes != 7*2000 {
		t.Fatalf("unexpected 7d totals after reload: %+v", repAfter.Devices)
	}

	// Advance 8 days without exporting -> overdue again.
	now = now.AddDate(0, 0, 8)
	repLater := reloaded.Report(7, nil, 0.80, 512, false)
	if !repLater.ExportOverdue || repLater.DaysSinceExport != 8 {
		t.Fatalf("expected export_overdue=true after 8 days, got overdue=%v days=%d", repLater.ExportOverdue, repLater.DaysSinceExport)
	}
}

func TestParseStockAliasAndBytesFromLaninfoAndAccessDev(t *testing.T) {
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.Local)
	lanXML := `<Tbl name="LaninfoDev" RowCount="4">
		<Row No="0">
			<DM name="MACAddress" val="02:11:22:33:44:01"/>
			<DM name="IPAddress" val="192.168.5.11"/>
			<DM name="Active" val="1"/>
			<DM name="HostName" val="MiTV-65"/>
			<DM name="AliasName" val="客厅电视"/>
			<DM name="DevName" val="ignored-when-alias-set"/>
			<DM name="BytesReceived" val="1234567"/>
			<DM name="BytesSend" val="7654321"/>
		</Row>
		<Row No="1">
			<DM name="MACAddress" val="02:11:22:33:44:02"/>
			<DM name="IPAddress" val="192.168.5.12"/>
			<DM name="Active" val="1"/>
			<DM name="HostName" val="iPhone-15"/>
			<DM name="AliasName" val=""/>
			<DM name="DevName" val="iPhone-15"/>
		</Row>
		<Row No="2">
			<DM name="MACAddress" val="02:11:22:33:44:03"/>
			<DM name="IPAddress" val="192.168.5.13"/>
			<DM name="Active" val="1"/>
			<DM name="HostName" val="esp32"/>
			<DM name="AliasName" val=""/>
			<DM name="DevName" val="书房温湿度计"/>
		</Row>
		<Row No="3">
			<DM name="MACAddress" val="02:11:22:33:44:04"/>
			<DM name="IPAddress" val="192.168.5.14"/>
			<DM name="Active" val="1"/>
			<DM name="AliasName" val="02:11:22:33:44:04"/>
			<DM name="DevName" val="Unknown"/>
			<DM name="BytesReceived" val="8612392799"/>
			<DM name="ByetsSend" val="84340656622"/>
		</Row>
		<Row No="4">
			<DM name="MACAddress" val="02:11:22:33:44:05"/>
			<DM name="IPAddress" val="192.168.5.15"/>
			<DM name="Active" val="1"/>
			<DM name="HostName" val="nas-wired"/>
			<DM name="BytesReceived" val="2048"/>
			<DM name="BytesSend" val="0"/>
			<DM name="ByetsSend" val="9876543"/>
		</Row>
	</Tbl>`

	links := ParseLaninfoDeviceLinks(lanXML, nil, now)
	if m := links["02:11:22:33:44:01"]; m.StockAlias != "客厅电视" || m.RxBytes != 1234567 || m.TxBytes != 7654321 {
		t.Fatalf("row0 mismatch: %+v", m)
	}
	if m := links["02:11:22:33:44:02"]; m.StockAlias != "" {
		t.Fatalf("row1 should ignore DevName equal to HostName, got %q", m.StockAlias)
	}
	if m := links["02:11:22:33:44:03"]; m.StockAlias != "书房温湿度计" {
		t.Fatalf("row2 should use distinct DevName, got %q", m.StockAlias)
	}
	if m := links["02:11:22:33:44:04"]; m.StockAlias != "" || m.RxBytes != 8612392799 || m.TxBytes != 84340656622 {
		t.Fatalf("row3 should reject MAC/placeholder alias and parse stock ByetsSend typo, got %+v", m)
	}
	if m := links["02:11:22:33:44:05"]; m.RxBytes != 2048 || m.TxBytes != 9876543 {
		t.Fatalf("row4 should prefer non-zero ByetsSend over zero BytesSend, got %+v", m)
	}

	// Verify AccessDev AliasName parsing and TruncateDeviceAlias rune boundary safety.
	accessXML := `<Tbl name="AccessDev"><Row No="0"><DM name="MACAddress" val="02:11:22:33:44:05"/><DM name="IPAddress" val="192.168.5.15"/><DM name="HostName" val="host5"/><DM name="AliasName" val="卧室音箱"/><DM name="Active" val="1"/></Row></Tbl>`
	recs := ParseAccessDev([]byte(accessXML))
	if len(recs) != 1 || recs[0].dev.StockAlias != "卧室音箱" {
		t.Fatalf("AccessDev StockAlias mismatch: %+v", recs)
	}
	longCN := strings.Repeat("客厅设备", 10) // 120 UTF-8 bytes
	trunc := TruncateDeviceAlias(longCN)
	if len(trunc) > 64 || !strings.HasPrefix(longCN, trunc) || len(trunc) < 60 {
		t.Fatalf("TruncateDeviceAlias bad result len=%d val=%q", len(trunc), trunc)
	}
}

func TestDeviceTrafficLedgerFlashFloorAndGenerationCounter(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	ledger := NewDeviceTrafficLedger(func() time.Time { return now }, 30)
	for d := 0; d < 30; d++ {
		ts := now.AddDate(0, 0, -d)
		for i := 0; i < 60; i++ {
			mac := fmt.Sprintf("02:aa:bb:%02x:%02x:%02x", d, i/16, i%16)
			ledger.RecordDelta(mac, uint64(10000+d*100+i), uint64(5000+i), "wifi", ts)
		}
	}

	snapPath := filepath.Join(t.TempDir(), "device-traffic.json.gz")
	const floor int64 = 2_621_440

	// 1. Free-space probe failure must fail closed and retain dirty state.
	if err := ledger.Save(snapPath, floor, func(string) (int64, error) {
		return 0, errors.New("statfs failed")
	}, false); err == nil {
		t.Fatal("expected Save to fail closed when freeSpace returns an error")
	}
	if !ledger.Dirty() {
		t.Fatal("ledger must remain dirty after failed Save")
	}

	// 2. Just barely above floor+64KiB but below floor+64KiB+compressedPayload must be rejected.
	if err := ledger.Save(snapPath, floor, func(string) (int64, error) {
		return floor + deviceTrafficSaveHeadroomBytes + 100, nil
	}, false); err == nil {
		t.Fatal("expected Save to account for actual compressed payload bytes above floor+headroom")
	}
	if !ledger.Dirty() {
		t.Fatal("ledger must remain dirty after floor rejection")
	}

	// 3. A delta recorded concurrently during Save must keep dirty=true after Save completes.
	if err := ledger.Save(snapPath, floor, func(string) (int64, error) {
		ledger.RecordDelta("02:ff:ee:dd:cc:01", 1234, 5678, "wifi", now)
		return floor + 10*1024*1024, nil
	}, false); err != nil {
		t.Fatalf("Save with ample headroom failed: %v", err)
	}
	if !ledger.Dirty() {
		t.Fatal("expected ledger to remain dirty when a new delta arrived during Save")
	}

	// 4. Subsequent Save with no concurrent mutation clears dirty cleanly.
	if err := ledger.Save(snapPath, floor, func(string) (int64, error) {
		return floor + 10*1024*1024, nil
	}, false); err != nil {
		t.Fatalf("second Save failed: %v", err)
	}
	if ledger.Dirty() {
		t.Fatal("expected ledger dirty=false after clean Save")
	}
}

func TestDeviceTrafficClockSuspectResilience(t *testing.T) {
	const mac = "02:aa:bb:cc:dd:77"
	validNow := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	now := validNow
	suspect := false

	// Save a valid 2026 snapshot first.
	path := filepath.Join(t.TempDir(), "device-traffic.json.gz")
	seed := NewDeviceTrafficLedger(func() time.Time { return now }, 30)
	seed.RecordDelta(mac, 1000, 2000, "wifi", validNow)
	if err := seed.Save(path, 0, nil, true); err != nil {
		t.Fatalf("seed Save failed: %v", err)
	}
	seedInfo, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate cold boot in 1970 with clockSuspect=true.
	now = time.Date(1970, 1, 1, 0, 0, 10, 0, time.UTC)
	suspect = true
	ledger := NewDeviceTrafficLedger(func() time.Time { return now }, 30)
	ledger.SetClockSuspect(func() bool { return suspect })
	if err := ledger.Load(path); err != nil {
		t.Fatalf("Load while suspect failed: %v", err)
	}

	if rolled := ledger.RecordDelta(mac, 5000, 9000, "wifi", now); rolled {
		t.Fatal("RecordDelta must not report dayRolled while clock is suspect")
	}
	if rolled := ledger.RecordCounter(mac, 1000, 2000, "laninfo", now); rolled {
		t.Fatal("RecordCounter baseline must not roll while clock is suspect")
	}
	if rolled := ledger.RecordCounter(mac, 9000, 15000, "laninfo", now.Add(10*time.Second)); rolled {
		t.Fatal("RecordCounter must not roll while clock is suspect")
	}
	if err := ledger.Save(path, 0, nil, true); err != nil {
		t.Fatalf("Save while suspect returned error: %v", err)
	}
	afterInfo, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !afterInfo.ModTime().Equal(seedInfo.ModTime()) || afterInfo.Size() != seedInfo.Size() {
		t.Fatal("Save while suspect must not overwrite existing snapshot")
	}

	// Transition to synced clock in 2026: no 1970 bucket, no false dayRolled.
	suspect = false
	now = validNow.Add(5 * time.Minute)
	if rolled := ledger.RecordDelta(mac, 500, 700, "wifi", now); rolled {
		t.Fatal("first synced RecordDelta after suspect boot must not falsely trigger dayRolled")
	}
	rep := ledger.Report(30, nil, 0.80, 512, true)
	if rep.TrackedDays != 1 || len(rep.Daily) != 1 || rep.Daily[0].Date != "2026-12-28" {
		t.Fatalf("unexpected tracked days after sync: %+v", rep)
	}
	if rep.Devices[0].RxBytes != 1500 || rep.Devices[0].TxBytes != 2700 {
		t.Fatalf("unexpected totals after sync (1970 bytes leaked?): %+v", rep.Devices[0])
	}
}

func TestDeviceTrafficPCDNLocalTransferCrossCheck(t *testing.T) {
	const (
		mib       = uint64(1024 * 1024)
		macNAS    = "02:aa:bb:cc:dd:31"
		macWiFi   = "02:aa:bb:cc:dd:32"
		macMixed  = "02:aa:bb:cc:dd:33"
		macPCDN   = "02:aa:bb:cc:dd:34"
		macLanInf = "02:aa:bb:cc:dd:35"
	)
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	ledger := NewDeviceTrafficLedger(func() time.Time { return now }, 30)

	// Wired NAS uploading 2 GiB locally (100 MiB down) -> ratio 20.48.
	ledger.RecordDelta(macNAS, 100*mib, 2048*mib, "port", now)
	// Wi-Fi client uploading 900 MiB locally (100 MiB down).
	ledger.RecordDelta(macWiFi, 100*mib, 900*mib, "wifi", now)
	// Mixed-source client uploading 900 MiB locally.
	ledger.RecordDelta(macMixed, 50*mib, 450*mib, "wifi", now)
	ledger.RecordDelta(macMixed, 50*mib, 450*mib, "port", now)
	// Laninfo-only device uploading 900 MiB.
	ledger.RecordCounter(macLanInf, 100, 100, "laninfo", now.Add(-10*time.Second))
	ledger.RecordCounter(macLanInf, 100+100*mib, 100+900*mib, "laninfo", now)

	// Backward-compatible Report() leaves WAN totals empty and flags suspect.
	compat := ledger.Report(1, nil, 0.80, 512, false)
	if compat.WANTotalRxBytes != 0 || compat.WANTotalTxBytes != 0 {
		t.Fatalf("compat Report must keep WAN totals zero, got %+v", compat)
	}
	byMAC := func(rep DeviceTrafficReport) map[string]DeviceTrafficItem {
		m := make(map[string]DeviceTrafficItem, len(rep.Devices))
		for _, it := range rep.Devices {
			m[it.MAC] = it
		}
		return m
	}
	cm := byMAC(compat)
	if !cm[macNAS].PCDNSuspect || cm[macNAS].PossibleLocalTransfer || cm[macNAS].TrafficScope != "lan_and_wan" {
		t.Fatalf("compat NAS item mismatch: %+v", cm[macNAS])
	}

	// Case 1: Whole-router WAN upload is only 50 MiB (< 512 MiB threshold).
	// All link-layer clients exceed 1.2 * wanTx -> PossibleLocalTransfer=true and PCDNSuspect=false!
	repLocal := ledger.ReportWithWAN(1, nil, 0.80, 512, false, 200*mib, 50*mib)
	if repLocal.WANTotalRxBytes != 200*mib || repLocal.WANTotalTxBytes != 50*mib {
		t.Fatalf("WAN totals not echoed: %+v", repLocal)
	}
	lm := byMAC(repLocal)
	for _, mac := range []string{macNAS, macWiFi, macMixed} {
		it := lm[mac]
		if !it.PossibleLocalTransfer || it.PCDNSuspect || it.TrafficScope != "lan_and_wan" {
			t.Fatalf("expected NAS/local false positive cleared for %s, got %+v", mac, it)
		}
	}
	if it := lm[macLanInf]; it.PossibleLocalTransfer || it.TrafficScope != "" {
		t.Fatalf("laninfo source should not be marked PossibleLocalTransfer: %+v", it)
	}

	// Case 2: Whole-router WAN upload is 700 MiB (>= 512 MiB threshold).
	// NAS at 2 GiB exceeds 840 MiB -> PossibleLocalTransfer=true AND PCDNSuspect stays true (qualified).
	// Real PCDN at 700 MiB <= 840 MiB -> PossibleLocalTransfer=false AND PCDNSuspect=true.
	ledger.RecordDelta(macPCDN, 100*mib, 700*mib, "port", now)
	repHigh := ledger.ReportWithWAN(1, nil, 0.80, 512, false, 500*mib, 700*mib)
	hm := byMAC(repHigh)
	if it := hm[macNAS]; !it.PossibleLocalTransfer || !it.PCDNSuspect {
		t.Fatalf("high-WAN NAS should be both possible_local_transfer and pcdn_suspect: %+v", it)
	}
	if it := hm[macPCDN]; it.PossibleLocalTransfer || !it.PCDNSuspect {
		t.Fatalf("real PCDN matching WAN upload should be suspect without local flag: %+v", it)
	}

	// Case 3: Overflow safety with math.MaxUint64 WAN counter.
	repMax := ledger.ReportWithWAN(1, nil, 0.80, 512, false, math.MaxUint64, math.MaxUint64)
	if byMAC(repMax)[macNAS].PossibleLocalTransfer {
		t.Fatal("MaxUint64 wanTx must not overflow and falsely flag PossibleLocalTransfer")
	}

	// Case 4: Incomplete WAN coverage keeps PCDNSuspect set even when wanTx < minUploadMiB.
	repIncomplete := ledger.ReportWithWANCoverage(1, nil, 0.80, 512, false, 200*mib, 50*mib, false)
	if it := byMAC(repIncomplete)[macNAS]; !it.PossibleLocalTransfer || !it.PCDNSuspect {
		t.Fatalf("incomplete WAN coverage must not clear PCDNSuspect: %+v", it)
	}

	// Case 5: Per-device IgnoreHighUpload clears PCDNSuspect while leaving other devices unaffected.
	repIgnored := ledger.ReportWithWAN(1, []model.Device{
		{MAC: macNAS, Alias: "Home NAS", IgnoreHighUpload: true},
		{MAC: macPCDN, Alias: "Other"},
	}, 0.80, 512, false, 500*mib, 700*mib)
	im := byMAC(repIgnored)
	if it := im[macNAS]; it.PCDNSuspect || !it.IgnoreHighUpload {
		t.Fatalf("ignored NAS must clear PCDNSuspect and report IgnoreHighUpload=true: %+v", it)
	}
	if it := im[macPCDN]; !it.PCDNSuspect || it.IgnoreHighUpload {
		t.Fatalf("non-ignored device should keep PCDNSuspect=true: %+v", it)
	}
}

func TestDeviceTrafficLedgerDayRolledAfterCleanSave(t *testing.T) {
	now := time.Date(2026, 12, 28, 23, 55, 0, 0, time.Local)
	l := NewDeviceTrafficLedger(func() time.Time { return now }, 30)
	if rolled := l.RecordDelta("02:aa:bb:cc:dd:01", 100, 200, "wifi", now); rolled {
		t.Fatal("first same-day delta must not report day_rolled")
	}
	flashPath := filepath.Join(t.TempDir(), "dt.json.gz")
	if err := l.Save(flashPath, 1<<20, func(string) (int64, error) { return 64 << 20, nil }, true); err != nil {
		t.Fatal(err)
	}
	if l.Dirty() {
		t.Fatal("expected clean ledger after flash Save")
	}
	nextDay := time.Date(2026, 12, 29, 0, 1, 0, 0, time.Local)
	now = nextDay
	if rolled := l.RecordDelta("02:aa:bb:cc:dd:01", 10, 20, "wifi", nextDay); !rolled {
		t.Fatal("expected day_rolled=true on next day's first traffic even after clean save")
	}
}

func TestDeviceTrafficWANBreakdownAccumulatesAndPersists(t *testing.T) {
	const mac = "02:aa:bb:cc:dd:77"
	base := time.Date(2026, 12, 30, 10, 0, 0, 0, time.Local)
	now := base
	ledger := NewDeviceTrafficLedger(func() time.Time { return now }, 30)

	ledger.RecordDelta(mac, 10_000, 2_000, "wifi", base)
	if rolled := ledger.RecordWANDelta(mac, 8_000, 500, base); rolled {
		t.Fatal("first record of the day must not report day rollover")
	}
	now = base.Add(24 * time.Hour)
	if rolled := ledger.RecordWANDelta(mac, 1_000, 200, now); !rolled {
		t.Fatal("expected day rollover on the next day's first WAN delta")
	}

	rep := ledger.Report(7, []model.Device{{MAC: mac, Alias: "NAS", Online: true}}, 0.80, 1, true)
	if len(rep.Devices) != 1 {
		t.Fatalf("devices = %d, want 1", len(rep.Devices))
	}
	d := rep.Devices[0]
	if d.RxBytes != 10_000 || d.TxBytes != 2_000 || d.WANRxBytes != 9_000 || d.WANTxBytes != 700 {
		t.Fatalf("WAN breakdown mismatch: %+v", d)
	}
	if len(rep.Daily) != 2 || rep.Daily[0].WANRxBytes != 8_000 || rep.Daily[1].WANRxBytes != 1_000 || rep.Daily[1].WANTxBytes != 200 {
		t.Fatalf("daily WAN breakdown mismatch: %+v", rep.Daily)
	}

	// CSV keeps existing columns and appends the two WAN columns at the end.
	csvBytes := FormatDeviceTrafficCSV(rep)
	rows, err := csv.NewReader(bytes.NewReader(csvBytes[3:])).ReadAll()
	if err != nil || len(rows) != 2 {
		t.Fatalf("CSV parse err=%v rows=%d", err, len(rows))
	}
	if len(rows[0]) != 17 || rows[0][15] != "外网下载(字节)" || rows[0][16] != "外网上传(字节)" {
		t.Fatalf("CSV WAN header mismatch: %v", rows[0])
	}
	if rows[1][15] != "9000" || rows[1][16] != "700" {
		t.Fatalf("CSV WAN values mismatch: %v", rows[1])
	}

	// Snapshot round-trip preserves the WAN fields.
	path := filepath.Join(t.TempDir(), "device-traffic.json.gz")
	if err := ledger.Save(path, 0, func(string) (int64, error) { return 20 << 20, nil }, true); err != nil {
		t.Fatalf("Save: %v", err)
	}
	reloaded := NewDeviceTrafficLedger(func() time.Time { return now }, 30)
	if err := reloaded.Load(path); err != nil {
		t.Fatalf("Load: %v", err)
	}
	rep2 := reloaded.Report(7, nil, 0.80, 1, false)
	if len(rep2.Devices) != 1 || rep2.Devices[0].WANRxBytes != 9_000 || rep2.Devices[0].WANTxBytes != 700 {
		t.Fatalf("WAN fields lost after reload: %+v", rep2.Devices)
	}
	if rep2.Devices[0].RxBytes != 10_000 || rep2.Devices[0].TxBytes != 2_000 {
		t.Fatalf("total fields changed after reload: %+v", rep2.Devices[0])
	}
}

func TestClampWANDeltaBoundsToTotalLedger(t *testing.T) {
	const mac = "02:aa:bb:cc:dd:88"
	now := time.Date(2027, 1, 1, 9, 0, 0, 0, time.Local)
	l := NewDeviceTrafficLedger(func() time.Time { return now }, 30)

	// Seed the device's total ledger: cumulative 1 MiB rx / 2 MiB tx.
	l.RecordDelta(mac, 1<<20, 2<<20, "wifi", now)

	// A garbage WAN delta (FFE writeback amplification) of 5 GiB per
	// direction is capped at total + in-flight slack at ingestion, and the
	// parked excess is bounded by wanPendingCapBytes (4 GiB).
	rx, tx, rolled := l.ClampWANDelta(mac, 5<<30, 5<<30, now.Add(5*time.Second))
	if rolled {
		t.Fatal("same-day clamp must not report day rollover")
	}
	wantRx := uint64(1<<20) + wanClampSlackBytes
	wantTx := uint64(2<<20) + wanClampSlackBytes
	if rx != wantRx || tx != wantTx {
		t.Fatalf("clamped credit = rx %d tx %d, want rx %d tx %d", rx, tx, wantRx, wantTx)
	}

	// Parked excess drains automatically as soon as the total ledger catches up
	// (bounded by the per-MAC pending cap), without needing another WAN delta.
	l.RecordDelta(mac, 5<<30, 5<<30, "wifi", now.Add(10*time.Second))
	rep := l.Report(1, []model.Device{{MAC: mac, Online: true}}, 0.80, 1, false)
	d := rep.Devices[0]
	if d.WANRxBytes != wantRx+wanPendingCapBytes || d.WANTxBytes != wantTx+wanPendingCapBytes {
		t.Fatalf("RecordDelta drain = rx %d tx %d, want rx %d tx %d", d.WANRxBytes, d.WANTxBytes, wantRx+wanPendingCapBytes, wantTx+wanPendingCapBytes)
	}
	rx, tx, _ = l.ClampWANDelta(mac, 1, 1, now.Add(15*time.Second))
	if rx != 1 || tx != 1 {
		t.Fatalf("subsequent delta = rx %d tx %d, want 1/1", rx, tx)
	}

	// Invariant: cumulative per-day WAN credit never exceeds the device's
	// cumulative total ledger plus the in-flight slack.
	rep = l.Report(1, []model.Device{{MAC: mac, Online: true}}, 0.80, 1, false)
	d = rep.Devices[0]
	if d.WANRxBytes > d.RxBytes+wanClampSlackBytes || d.WANTxBytes > d.TxBytes+wanClampSlackBytes {
		t.Fatalf("WAN credit exceeded total ledger + slack: rx %d/%d tx %d/%d", d.WANRxBytes, d.RxBytes, d.WANTxBytes, d.TxBytes)
	}
}

func TestClampWANDeltaHighSpeedBurstNotTruncatedAndIdleDrain(t *testing.T) {
	now := time.Date(2027, 1, 1, 9, 0, 0, 0, time.Local)
	l := NewDeviceTrafficLedger(func() time.Time { return now }, 30)

	// 1) Multi-gigabit burst (200 MiB in 5s) with sufficient total headroom must
	// not be truncated at wanPendingCapBytes (64 MiB).
	const fastMAC = "02:aa:bb:cc:dd:91"
	l.RecordDelta(fastMAC, 500<<20, 500<<20, "port", now)
	rx, tx, _ := l.ClampWANDelta(fastMAC, 200<<20, 150<<20, now.Add(5*time.Second))
	if rx != 200<<20 || tx != 150<<20 {
		t.Fatalf("high-speed burst truncated: rx=%d tx=%d, want 200MiB/150MiB", rx, tx)
	}

	// 2) Burst arrives before total ledger updates across an idle 20s deviceLoop
	// window (3 x 200 MiB ticks before RecordDelta catches up with 600 MiB):
	// must credit all 600 MiB with zero truncation once RecordDelta arrives.
	const idleMAC = "02:aa:bb:cc:dd:92"
	rx, tx, _ = l.ClampWANDelta(idleMAC, 200<<20, 0, now.Add(5*time.Second))
	if rx != wanClampSlackBytes || tx != 0 {
		t.Fatalf("initial slack credit = %d/%d, want %d/0", rx, tx, wanClampSlackBytes)
	}
	rx2, _, _ := l.ClampWANDelta(idleMAC, 200<<20, 0, now.Add(10*time.Second))
	rx3, _, _ := l.ClampWANDelta(idleMAC, 200<<20, 0, now.Add(15*time.Second))
	if rx2 != 0 || rx3 != 0 {
		t.Fatalf("subsequent pre-total ticks leaked credit: %d, %d", rx2, rx3)
	}
	l.RecordDelta(idleMAC, 600<<20, 0, "port", now.Add(20*time.Second))
	rep := l.Report(1, []model.Device{{MAC: idleMAC, Online: true}}, 0.80, 1, false)
	for _, item := range rep.Devices {
		if item.MAC == idleMAC {
			if item.WANRxBytes != 600<<20 {
				t.Fatalf("idle 20s gigabit burst drained WANRxBytes = %d, want 600MiB", item.WANRxBytes)
			}
			return
		}
	}
	t.Fatal("idleMAC missing from report")
}

func TestClampWANDeltaDayRolloverClearsPending(t *testing.T) {
	const mac = "02:aa:bb:cc:dd:89"
	now := time.Date(2027, 1, 1, 23, 58, 0, 0, time.Local)
	l := NewDeviceTrafficLedger(func() time.Time { return now }, 30)

	l.RecordDelta(mac, 1<<20, 1<<20, "wifi", now)
	if _, _, rolled := l.ClampWANDelta(mac, 100<<20, 100<<20, now.Add(5*time.Second)); rolled {
		t.Fatal("same-day clamp must not report day rollover")
	}

	next := now.Add(24 * time.Hour)
	rx, tx, rolled := l.ClampWANDelta(mac, 10<<20, 10<<20, next)
	if !rolled {
		t.Fatal("expected day rollover")
	}
	// New day: fresh bucket, parked old-day deltas dropped, only slack available.
	if rx != wanClampSlackBytes || tx != wanClampSlackBytes {
		t.Fatalf("next-day credit = rx %d tx %d, want slack %d", rx, tx, wanClampSlackBytes)
	}
}

func TestClampWANDeltaPendingExpires(t *testing.T) {
	const mac = "02:aa:bb:cc:dd:8a"
	now := time.Date(2027, 1, 1, 9, 0, 0, 0, time.Local)
	l := NewDeviceTrafficLedger(func() time.Time { return now }, 30)

	l.RecordDelta(mac, 1<<20, 1<<20, "wifi", now)
	_, _, _ = l.ClampWANDelta(mac, 500<<20, 0, now.Add(5*time.Second))

	// Parked backlog older than the TTL is discarded instead of credited even
	// after total headroom opens up.
	l.RecordDelta(mac, 100<<20, 100<<20, "wifi", now.Add(2*time.Hour))
	rx, _, _ := l.ClampWANDelta(mac, 1, 1, now.Add(2*time.Hour))
	if rx != 1 {
		t.Fatalf("credit after TTL expiry = %d, want 1 (parked backlog dropped)", rx)
	}
}

func TestClampWANDeltaRepeatedTicksNeverExceedSlackAndTTLDoesNotExtend(t *testing.T) {
	const mac = "02:aa:bb:cc:dd:8b"
	now := time.Date(2027, 1, 1, 9, 0, 0, 0, time.Local)
	l := NewDeviceTrafficLedger(func() time.Time { return now }, 30)

	l.RecordDelta(mac, 1<<20, 1<<20, "wifi", now)
	rx, tx, _ := l.ClampWANDelta(mac, 500<<20, 500<<20, now.Add(5*time.Second))
	want := uint64(1<<20) + wanClampSlackBytes
	if rx != want || tx != want {
		t.Fatalf("first tick credit = %d/%d, want %d/%d", rx, tx, want, want)
	}

	// Repeated ticks while total ledger is unchanged must credit 0 (never leak +8 MiB/tick)
	// and must not keep extending the pending backlog TTL indefinitely.
	for step := 1; step <= 10; step++ {
		rx, tx, _ = l.ClampWANDelta(mac, 500<<20, 500<<20, now.Add(time.Duration(step)*5*time.Minute))
		if rx != 0 || tx != 0 {
			t.Fatalf("step %d leaked WAN credit beyond slack: rx=%d tx=%d", step, rx, tx)
		}
	}

	// Past 1 hour from initial park: backlog must expire despite intermediate ticks.
	later := now.Add(wanPendingTTL + 2*time.Minute)
	l.RecordDelta(mac, 200<<20, 200<<20, "wifi", later)
	rx, tx, _ = l.ClampWANDelta(mac, 100, 200, later)
	if rx != 100 || tx != 200 {
		t.Fatalf("credit after TTL with periodic heartbeats = %d/%d, want 100/200", rx, tx)
	}
}

func TestClampWANDeltaDayRolloverViaRecordDeltaClearsPending(t *testing.T) {
	const mac = "02:aa:bb:cc:dd:8c"
	now := time.Date(2027, 1, 1, 23, 59, 55, 0, time.Local)
	l := NewDeviceTrafficLedger(func() time.Time { return now }, 30)

	l.RecordDelta(mac, 1<<20, 1<<20, "wifi", now)
	_, _, _ = l.ClampWANDelta(mac, 100<<20, 100<<20, now.Add(1*time.Second))

	// Total ledger crosses midnight first (2s loop before 5s WAN loop).
	next := now.Add(10 * time.Second) // 2027-01-02 00:00:05
	if !l.RecordDelta(mac, 50<<20, 50<<20, "wifi", next) {
		t.Fatal("expected RecordDelta to observe day rollover")
	}
	rx, tx, _ := l.ClampWANDelta(mac, 1024, 2048, next.Add(1*time.Second))
	if rx != 1024 || tx != 2048 {
		t.Fatalf("new-day WAN credit leaked yesterday pending backlog: rx=%d tx=%d, want 1024/2048", rx, tx)
	}
}

func TestClearTraffic(t *testing.T) {
	const mac = "02:aa:bb:cc:dd:8b"
	now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.Local)
	l := NewDeviceTrafficLedger(func() time.Time { return now }, 30)
	day1 := now.Add(-24 * time.Hour)

	// Yesterday and today both accumulate total + WAN bytes.
	l.RecordDelta(mac, 1<<20, 2<<20, "wifi", day1)
	_, _, _ = l.ClampWANDelta(mac, 100<<20, 200<<20, day1.Add(time.Minute))
	l.RecordDelta(mac, 3<<20, 4<<20, "wifi", now)
	_, _, _ = l.ClampWANDelta(mac, 150<<20, 250<<20, now.Add(time.Minute))

	// WAN scope: both days' WAN fields zeroed, totals intact.
	if got := l.ClearTraffic("wan", 0); got != 2 {
		t.Fatalf("ClearTraffic(wan) cleared %d entries, want 2", got)
	}
	if l.Dirty() != true {
		t.Fatal("clear should mark the ledger dirty")
	}
	rep := l.Report(7, []model.Device{{MAC: mac, Online: true}}, 0.80, 1, true)
	d := rep.Devices[0]
	if d.RxBytes != 4<<20 || d.TxBytes != 6<<20 {
		t.Fatalf("totals lost after WAN clear: %+v", d)
	}
	if d.WANRxBytes != 0 || d.WANTxBytes != 0 || len(rep.Daily) != 2 {
		t.Fatalf("WAN fields not fully cleared: %+v daily=%+v", d, rep.Daily)
	}

	// Parked WAN deltas are dropped by a clear.
	l.ClampWANDelta(mac, 400<<20, 0, now.Add(2*time.Minute)) // parks most of it
	if got := l.ClearTraffic("wan", 0); got != 1 {
		t.Fatalf("ClearTraffic(wan) after re-accumulate cleared %d, want 1", got)
	}
	rx, _, _ := l.ClampWANDelta(mac, 1, 1, now.Add(3*time.Minute))
	if rx != 1 {
		t.Fatalf("parked delta survived clear: credited %d, want 1 (fresh slack only)", rx)
	}

	// days=1 restricts clearing to today only.
	l.ClearTraffic("wan", 0)
	l.RecordDelta(mac, 8<<20, 8<<20, "wifi", day1)
	_, _, _ = l.ClampWANDelta(mac, 4<<20, 4<<20, day1.Add(2*time.Minute))
	l.RecordDelta(mac, 16<<20, 16<<20, "wifi", now)
	l.ClampWANDelta(mac, 32<<20, 32<<20, now.Add(4*time.Minute))
	if got := l.ClearTraffic("wan", 1); got != 1 {
		t.Fatalf("ClearTraffic(wan, days=1) cleared %d, want 1 (today only)", got)
	}
	rep = l.Report(7, []model.Device{{MAC: mac, Online: true}}, 0.80, 1, true)
	if rep.Devices[0].WANRxBytes != 4<<20 {
		t.Fatalf("yesterday's WAN bytes must survive days=1 clear: %+v", rep.Devices[0])
	}

	// all scope removes day entries entirely.
	if got := l.ClearTraffic("all", 0); got != 2 {
		t.Fatalf("ClearTraffic(all) cleared %d entries, want 2", got)
	}
	rep = l.Report(7, nil, 0.80, 1, false)
	if len(rep.Devices) != 0 || len(rep.Daily) != 0 {
		t.Fatalf("ledger not empty after clear all: %+v %+v", rep.Devices, rep.Daily)
	}
	l.dirty = false
	if got := l.ClearTraffic("all", 0); got != 0 {
		t.Fatalf("clear on empty ledger returned %d, want 0", got)
	}
	if l.Dirty() {
		t.Fatal("clearing an already-empty ledger must not dirty the snapshot")
	}
}
