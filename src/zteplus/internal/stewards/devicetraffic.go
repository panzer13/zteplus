package stewards

import (
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"zteplus/internal/model"
	"zteplus/internal/util"
)

const (
	defaultDeviceTrafficRetentionDays = 30
	defaultDeviceTrafficMaxMACsPerDay = 256
	defaultDeviceTrafficExportDays    = 7
	deviceTrafficSnapshotMaxBytes     = 4 << 20 // 4 MiB uncompressed safety cap
	deviceTrafficDirectGraceWindow    = 90 * time.Second
	deviceTrafficCounterMaxGap        = 5 * time.Minute
	deviceTrafficSaveHeadroomBytes    = 64 << 10
)

// DeviceDayTraffic stores one calendar day's accumulated client bytes for one MAC.
type DeviceDayTraffic struct {
	RxBytes uint64 `json:"rx_bytes"`
	TxBytes uint64 `json:"tx_bytes"`
	// WANRxBytes/WANTxBytes hold the subset measured as internet (WAN) traffic
	// by the optional conntrack accountant. Zero when the split is off.
	WANRxBytes uint64 `json:"wan_rx_bytes,omitempty"`
	WANTxBytes uint64 `json:"wan_tx_bytes,omitempty"`
	Source     string `json:"source,omitempty"`
	LastSeen   int64  `json:"last_seen,omitempty"`
}

// DeviceTrafficItem is one client's aggregated traffic over a requested day window.
type DeviceTrafficItem struct {
	MAC                   string  `json:"mac"`
	Name                  string  `json:"name"`
	IP                    string  `json:"ip,omitempty"`
	Vendor                string  `json:"vendor,omitempty"`
	Online                bool    `json:"online"`
	RxBytes               uint64  `json:"rx_bytes"`
	TxBytes               uint64  `json:"tx_bytes"`
	TotalBytes            uint64  `json:"total_bytes"`
	UploadRatio           float64 `json:"upload_ratio"`
	UploadRatioInf        bool    `json:"upload_ratio_inf,omitempty"`
	PCDNSuspect           bool    `json:"pcdn_suspect,omitempty"`
	IgnoreHighUpload      bool    `json:"ignore_high_upload,omitempty"`
	PossibleLocalTransfer bool    `json:"possible_local_transfer,omitempty"`
	TrafficScope          string  `json:"traffic_scope,omitempty"`
	WANRxBytes            uint64  `json:"wan_rx_bytes,omitempty"`
	WANTxBytes            uint64  `json:"wan_tx_bytes,omitempty"`
	DaysActive            int     `json:"days_active"`
	Source                string  `json:"source,omitempty"`
}

// DeviceTrafficDailyRow is one per-day breakdown row included in JSON exports.
type DeviceTrafficDailyRow struct {
	Date       string `json:"date"`
	MAC        string `json:"mac"`
	Name       string `json:"name"`
	RxBytes    uint64 `json:"rx_bytes"`
	TxBytes    uint64 `json:"tx_bytes"`
	TotalBytes uint64 `json:"total_bytes"`
	WANRxBytes uint64 `json:"wan_rx_bytes,omitempty"`
	WANTxBytes uint64 `json:"wan_tx_bytes,omitempty"`
	Source     string `json:"source,omitempty"`
}

// DeviceTrafficReport is the payload for GET /api/v1/traffic/devices and JSON exports.
type DeviceTrafficReport struct {
	Days               int                     `json:"days"`
	SinceDate          string                  `json:"since_date"`
	UntilDate          string                  `json:"until_date"`
	RetentionDays      int                     `json:"retention_days"`
	TrackedDays        int                     `json:"tracked_days"`
	TotalRxBytes       uint64                  `json:"total_rx_bytes"`
	TotalTxBytes       uint64                  `json:"total_tx_bytes"`
	WANTotalRxBytes    uint64                  `json:"wan_total_rx_bytes,omitempty"`
	WANTotalTxBytes    uint64                  `json:"wan_total_tx_bytes,omitempty"`
	WANTotalComplete   bool                    `json:"wan_total_complete,omitempty"`
	PCDNRatioThreshold float64                 `json:"pcdn_ratio_threshold"`
	PCDNMinUploadMiB   uint64                  `json:"pcdn_min_upload_mib"`
	LastExportedAt     string                  `json:"last_exported_at,omitempty"`
	ExportOverdue      bool                    `json:"export_overdue"`
	DaysSinceExport    int                     `json:"days_since_export,omitempty"`
	WANBreakdown       *WANBreakdownStatus     `json:"wan_breakdown,omitempty"`
	Devices            []DeviceTrafficItem     `json:"devices"`
	Daily              []DeviceTrafficDailyRow `json:"daily,omitempty"`
}

type deviceCounterBaseline struct {
	rx uint64
	tx uint64
	at time.Time
}

type deviceTrafficSnapshot struct {
	Version        int                                     `json:"version"`
	SavedAt        string                                  `json:"saved_at,omitempty"`
	LastExportedAt string                                  `json:"last_exported_at,omitempty"`
	Days           map[string]map[string]*DeviceDayTraffic `json:"days"`
}

// DeviceTrafficLedger accumulates per-MAC client upload/download bytes across
// Wi-Fi reconnects and counter resets, keeping a bounded rolling daily window
// in memory with low-frequency gzipped snapshot persistence.
type DeviceTrafficLedger struct {
	mu              sync.Mutex
	now             func() time.Time
	clockSuspect    func() bool
	maxDays         int
	maxMACsPerDay   int
	days            map[string]map[string]*DeviceDayTraffic
	lastDirect      map[string]time.Time
	lastCounter     map[string]deviceCounterBaseline
	pendingWAN      map[string]wanPendingDelta
	lastExportedAt  time.Time
	currentDay      string
	lastObservedDay string
	dirty           bool
	gen             uint64
}

// NewDeviceTrafficLedger creates an empty rolling per-MAC traffic ledger.
func NewDeviceTrafficLedger(now func() time.Time, maxDays int) *DeviceTrafficLedger {
	if now == nil {
		now = time.Now
	}
	if maxDays <= 0 {
		maxDays = defaultDeviceTrafficRetentionDays
	} else if maxDays > defaultDeviceTrafficRetentionDays {
		maxDays = defaultDeviceTrafficRetentionDays
	}
	day := now().Format("2006-01-02")
	return &DeviceTrafficLedger{
		now:             now,
		maxDays:         maxDays,
		maxMACsPerDay:   defaultDeviceTrafficMaxMACsPerDay,
		days:            make(map[string]map[string]*DeviceDayTraffic),
		lastDirect:      make(map[string]time.Time),
		lastCounter:     make(map[string]deviceCounterBaseline),
		currentDay:      day,
		lastObservedDay: day,
	}
}

// SetClockSuspect registers an optional predicate reporting whether the system
// wall clock is currently unsynchronized (e.g. cold boot before NTP). While
// suspect, dated buckets are not created, pruned, or persisted, and day
// rollovers do not trigger flash writes.
func (l *DeviceTrafficLedger) SetClockSuspect(fn func() bool) {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.clockSuspect = fn
	if fn != nil && fn() && !l.dirty {
		l.currentDay = ""
		l.lastObservedDay = ""
	}
	l.mu.Unlock()
}

func (l *DeviceTrafficLedger) isClockSuspectLocked() bool {
	return l.clockSuspect != nil && l.clockSuspect()
}

// RecordDelta adds a monotonic per-MAC byte delta from a direct counter source
// ("wifi" or "port"). Returns true if the calendar day rolled over so callers
// can trigger a low-frequency daily snapshot save outside the lock.
func (l *DeviceTrafficLedger) RecordDelta(mac string, rxDelta, txDelta uint64, source string, at time.Time) bool {
	if l == nil {
		return false
	}
	norm, err := util.NormalizeMAC(mac)
	if err != nil {
		return false
	}
	if at.IsZero() {
		at = l.now()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.isClockSuspectLocked() {
		return false
	}
	if source == "wifi" || source == "port" {
		l.lastDirect[norm] = at
	}
	if rxDelta == 0 && txDelta == 0 {
		return false
	}
	return l.recordDeltaLocked(norm, rxDelta, txDelta, source, at)
}

// RecordWANDelta adds a per-MAC internet-only byte delta measured by the
// conntrack accountant. It shares the same daily buckets as RecordDelta but
// keeps the WAN subset in separate fields so the console can show both scopes.
// Returns true if the calendar day rolled over.
func (l *DeviceTrafficLedger) RecordWANDelta(mac string, rxDelta, txDelta uint64, at time.Time) bool {
	if l == nil {
		return false
	}
	norm, err := util.NormalizeMAC(mac)
	if err != nil {
		return false
	}
	if at.IsZero() {
		at = l.now()
	}
	if rxDelta == 0 && txDelta == 0 {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.isClockSuspectLocked() {
		return false
	}
	return l.recordWANDeltaLocked(norm, rxDelta, txDelta, at)
}

func (l *DeviceTrafficLedger) recordWANDeltaLocked(mac string, rxDelta, txDelta uint64, at time.Time) bool {
	dayKey := at.Format("2006-01-02")
	rolled := l.lastObservedDay != "" && dayKey != l.lastObservedDay
	l.currentDay = dayKey
	l.lastObservedDay = dayKey
	if rolled {
		l.pendingWAN = nil
	}

	bucket := l.days[dayKey]
	if bucket == nil {
		bucket = make(map[string]*DeviceDayTraffic)
		l.days[dayKey] = bucket
	}
	entry := bucket[mac]
	if entry == nil {
		entry = &DeviceDayTraffic{}
		bucket[mac] = entry
	}
	entry.WANRxBytes += rxDelta
	entry.WANTxBytes += txDelta
	entry.LastSeen = at.Unix()
	l.dirty = true
	l.gen++

	l.pruneLocked(at)
	if len(bucket) > l.maxMACsPerDay {
		trimDayBucket(bucket, l.maxMACsPerDay)
	}
	return rolled
}

const (
	// wanClampSlackBytes is the per-device in-flight allowance: cumulative
	// per-day WAN credit may lead the device's cumulative total ledger by at
	// most this many bytes, because the total ledger (laninfo/wifi/port
	// counters) can lag WAN ticks by up to a few sampling intervals.
	wanClampSlackBytes uint64 = 8 << 20 // 8 MiB
	// wanPendingTTL drops parked WAN deltas older than this. A real backlog
	// older than the TTL is indistinguishable from garbage (FFE teardown
	// writeback amplification can credit hundreds of MiB per tick) and is
	// discarded instead of being credited later.
	wanPendingTTL = time.Hour
	// wanPendingCapBytes bounds the parked backlog per MAC per direction.
	// Holding this value costs only two uint64 fields (no buffer allocation),
	// and when nobody is viewing the console deviceLoop polls total counters
	// every 20 s (LaninfoDev up to 60 s), so a legitimate 1-2.5 Gbps download
	// can legitimately accumulate several GiB before total counters catch up.
	wanPendingCapBytes uint64 = 4 << 30 // 4 GiB
)

type wanPendingDelta struct {
	rx uint64
	tx uint64
	at time.Time
}

// wanHeadroom returns the remaining bytes a device may be credited for one
// direction before reaching total + wanClampSlackBytes. Saturates instead of
// overflowing.
func wanHeadroom(total, credited uint64) uint64 {
	limit := total + wanClampSlackBytes
	if limit < total {
		limit = ^uint64(0)
	}
	if credited >= limit {
		return 0
	}
	return limit - credited
}

func minUint64(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return b
}

func addUint64Sat(a, b uint64) uint64 {
	if b > ^uint64(0)-a {
		return ^uint64(0)
	}
	return a + b
}

// drainPendingWANLocked credits any non-expired parked WAN backlog for mac
// once the device's total ledger has grown enough headroom. Expired entries
// are discarded.
func (l *DeviceTrafficLedger) drainPendingWANLocked(mac string, entry *DeviceDayTraffic, at time.Time) {
	if len(l.pendingWAN) == 0 {
		return
	}
	p, ok := l.pendingWAN[mac]
	if !ok {
		return
	}
	if at.Sub(p.at) > wanPendingTTL {
		delete(l.pendingWAN, mac)
		return
	}
	creditRx := minUint64(p.rx, wanHeadroom(entry.RxBytes, entry.WANRxBytes))
	creditTx := minUint64(p.tx, wanHeadroom(entry.TxBytes, entry.WANTxBytes))
	if creditRx == 0 && creditTx == 0 {
		return
	}
	entry.WANRxBytes += creditRx
	entry.WANTxBytes += creditTx
	entry.LastSeen = at.Unix()
	l.dirty = true
	l.gen++
	p.rx -= creditRx
	p.tx -= creditTx
	if p.rx == 0 && p.tx == 0 {
		delete(l.pendingWAN, mac)
	} else {
		l.pendingWAN[mac] = p
	}
}

// ClampWANDelta credits a conntrack-derived WAN delta while enforcing the
// physical invariant that a device's cumulative WAN bytes can never exceed its
// cumulative total bytes (LAN + WAN) for the same day plus the in-flight
// slack. On platforms where FFE teardown writeback amplifies conntrack
// counters, raw deltas can exceed everything that actually crossed the WAN
// port; clamping at ingestion bounds the error to the device's own total
// instead of inventing traffic. Excess is parked per MAC and credited once the
// total ledger catches up; parked deltas expire after wanPendingTTL. Returns
// the credited bytes and whether the calendar day rolled over.
func (l *DeviceTrafficLedger) ClampWANDelta(mac string, rxDelta, txDelta uint64, at time.Time) (uint64, uint64, bool) {
	if l == nil || (rxDelta == 0 && txDelta == 0) {
		return 0, 0, false
	}
	norm, err := util.NormalizeMAC(mac)
	if err != nil || norm == "" {
		return 0, 0, false
	}
	if at.IsZero() {
		at = l.now()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.isClockSuspectLocked() {
		return 0, 0, false
	}
	dayKey := at.Format("2006-01-02")
	rolled := l.lastObservedDay != "" && dayKey != l.lastObservedDay
	l.currentDay = dayKey
	l.lastObservedDay = dayKey
	if rolled {
		// Day buckets reset, so parked deltas belong to the old day.
		l.pendingWAN = nil
	}
	for k, p := range l.pendingWAN {
		if at.Sub(p.at) > wanPendingTTL {
			delete(l.pendingWAN, k)
		}
	}
	bucket := l.days[dayKey]
	if bucket == nil {
		bucket = make(map[string]*DeviceDayTraffic)
		l.days[dayKey] = bucket
	}
	entry := bucket[norm]
	if entry == nil {
		entry = &DeviceDayTraffic{}
		bucket[norm] = entry
	}
	p := l.pendingWAN[norm]
	availRx := addUint64Sat(p.rx, rxDelta)
	availTx := addUint64Sat(p.tx, txDelta)
	// Credit against available headroom BEFORE capping leftover parked backlog,
	// so legitimate multi-gigabit bursts (>64 MiB per 5s tick) are never truncated
	// when the total ledger already covers them.
	creditRx := minUint64(availRx, wanHeadroom(entry.RxBytes, entry.WANRxBytes))
	creditTx := minUint64(availTx, wanHeadroom(entry.TxBytes, entry.WANTxBytes))
	if creditRx > 0 || creditTx > 0 {
		entry.WANRxBytes += creditRx
		entry.WANTxBytes += creditTx
		entry.LastSeen = at.Unix()
		l.dirty = true
		l.gen++
	}
	remRx := availRx - creditRx
	remTx := availTx - creditTx
	if remRx > wanPendingCapBytes {
		remRx = wanPendingCapBytes
	}
	if remTx > wanPendingCapBytes {
		remTx = wanPendingCapBytes
	}
	if remRx == 0 && remTx == 0 {
		delete(l.pendingWAN, norm)
	} else {
		if l.pendingWAN == nil {
			l.pendingWAN = make(map[string]wanPendingDelta, 8)
		}
		if p.at.IsZero() {
			p.at = at
		}
		p.rx, p.tx = remRx, remTx
		l.pendingWAN[norm] = p
	}
	l.pruneLocked(at)
	if len(bucket) > l.maxMACsPerDay {
		trimDayBucket(bucket, l.maxMACsPerDay)
	}
	return creditRx, creditTx, rolled
}

// RecordCounter tracks an absolute per-MAC byte counter (such as stock ZTE
// LaninfoDev BytesReceived/BytesSend) and accumulates positive deltas only when
// no direct LinkMeter reading has covered this MAC recently.
func (l *DeviceTrafficLedger) RecordCounter(mac string, rxTotal, txTotal uint64, source string, at time.Time) bool {
	if l == nil {
		return false
	}
	norm, err := util.NormalizeMAC(mac)
	if err != nil {
		return false
	}
	if at.IsZero() {
		at = l.now()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.isClockSuspectLocked() {
		return false
	}

	prev, hasPrev := l.lastCounter[norm]
	l.lastCounter[norm] = deviceCounterBaseline{rx: rxTotal, tx: txTotal, at: at}
	if !hasPrev {
		return false
	}
	// Never double-count clients already covered by direct LinkMeter deltas.
	if source == "laninfo" {
		if lastDir, ok := l.lastDirect[norm]; ok && at.Sub(lastDir) < deviceTrafficDirectGraceWindow {
			return false
		}
	}
	gap := at.Sub(prev.at)
	if gap <= 0 || gap > deviceTrafficCounterMaxGap {
		return false
	}
	if rxTotal < prev.rx || txTotal < prev.tx {
		// Counter reset (e.g. reconnect): baseline was updated above; wait for next positive delta.
		return false
	}
	rxDelta := rxTotal - prev.rx
	txDelta := txTotal - prev.tx
	if rxDelta == 0 && txDelta == 0 {
		return false
	}
	return l.recordDeltaLocked(norm, rxDelta, txDelta, source, at)
}

func mergeTrafficSource(prev, next string) string {
	if prev == "" {
		return next
	}
	if next == "" || prev == next {
		return prev
	}
	return "mixed"
}

func (l *DeviceTrafficLedger) recordDeltaLocked(mac string, rxDelta, txDelta uint64, source string, at time.Time) bool {
	if l.isClockSuspectLocked() {
		return false
	}
	dayKey := at.Format("2006-01-02")
	rolled := l.lastObservedDay != "" && dayKey != l.lastObservedDay
	l.currentDay = dayKey
	l.lastObservedDay = dayKey
	if rolled {
		l.pendingWAN = nil
	}

	bucket := l.days[dayKey]
	if bucket == nil {
		bucket = make(map[string]*DeviceDayTraffic)
		l.days[dayKey] = bucket
	}
	entry := bucket[mac]
	if entry == nil {
		entry = &DeviceDayTraffic{}
		bucket[mac] = entry
	}
	entry.RxBytes += rxDelta
	entry.TxBytes += txDelta
	entry.Source = mergeTrafficSource(entry.Source, source)
	entry.LastSeen = at.Unix()
	l.dirty = true
	l.gen++
	l.drainPendingWANLocked(mac, entry, at)

	l.pruneLocked(at)
	if len(bucket) > l.maxMACsPerDay {
		trimDayBucket(bucket, l.maxMACsPerDay)
	}
	return rolled
}

func trimDayBucket(bucket map[string]*DeviceDayTraffic, maxEntries int) {
	if len(bucket) <= maxEntries {
		return
	}
	type pair struct {
		mac   string
		total uint64
	}
	items := make([]pair, 0, len(bucket))
	for mac, d := range bucket {
		items = append(items, pair{mac: mac, total: max(d.RxBytes+d.TxBytes, d.WANRxBytes+d.WANTxBytes)})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].total != items[j].total {
			return items[i].total < items[j].total
		}
		return items[i].mac > items[j].mac
	})
	drop := len(bucket) - maxEntries
	for i := 0; i < drop; i++ {
		delete(bucket, items[i].mac)
	}
}

func (l *DeviceTrafficLedger) pruneLocked(now time.Time) {
	cutoff := util.DayFloor(now).AddDate(0, 0, -(l.maxDays - 1)).Format("2006-01-02")
	for dayKey := range l.days {
		if dayKey < cutoff {
			delete(l.days, dayKey)
			l.dirty = true
			l.gen++
		}
	}
	// Trim stale tracking baselines so departed guest MACs do not accumulate.
	for mac, ts := range l.lastDirect {
		if now.Sub(ts) > 24*time.Hour {
			delete(l.lastDirect, mac)
		}
	}
	for mac, b := range l.lastCounter {
		if now.Sub(b.at) > 24*time.Hour {
			delete(l.lastCounter, mac)
		}
	}
}

// MarkExported records a user export timestamp so the 7-day reminder resets.
func (l *DeviceTrafficLedger) MarkExported(at time.Time) {
	if l == nil {
		return
	}
	if at.IsZero() {
		at = l.now()
	}
	l.mu.Lock()
	l.lastExportedAt = at.UTC()
	l.dirty = true
	l.gen++
	l.mu.Unlock()
}

// ClearTraffic manually clears accumulated ledger data on user request, for
// example after counter anomalies poisoned the ledger (hardware-acceleration
// writeback amplification) or after a benchmark the numbers should not keep
// showing for the whole retention window. scope "wan" zeroes only the
// WANRxBytes/WANTxBytes split on matching day entries and keeps the totals;
// scope "all" removes the matching day entries entirely. days 0 clears the
// whole rolling window; days n>0 restricts clearing to the last n calendar
// days including today. Parked WAN deltas are dropped either way. Returns the
// number of per-MAC entries cleared (or zeroed).
func (l *DeviceTrafficLedger) ClearTraffic(scope string, days int) int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := ""
	if days > 0 {
		cutoff = util.DayFloor(l.now()).AddDate(0, 0, -(days - 1)).Format("2006-01-02")
	}
	cleared := 0
	for dayKey, bucket := range l.days {
		if cutoff != "" && dayKey < cutoff {
			continue
		}
		if scope == "wan" {
			for _, e := range bucket {
				if e == nil || (e.WANRxBytes == 0 && e.WANTxBytes == 0) {
					continue
				}
				e.WANRxBytes, e.WANTxBytes = 0, 0
				cleared++
			}
			continue
		}
		cleared += len(bucket)
		delete(l.days, dayKey)
	}
	l.pendingWAN = nil
	if cleared > 0 {
		l.dirty = true
		l.gen++
	}
	return cleared
}

// Dirty reports whether the ledger has unsaved updates.
func (l *DeviceTrafficLedger) Dirty() bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.dirty
}

// Load restores a gzipped snapshot from path. Missing files return nil.
func (l *DeviceTrafficLedger) Load(path string) error {
	if l == nil || strings.TrimSpace(path) == "" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()

	raw, err := io.ReadAll(io.LimitReader(gz, deviceTrafficSnapshotMaxBytes+1))
	if err != nil {
		return err
	}
	if len(raw) > deviceTrafficSnapshotMaxBytes {
		return errors.New("device traffic snapshot exceeds safety size limit")
	}
	var snap deviceTrafficSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return err
	}

	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.days = make(map[string]map[string]*DeviceDayTraffic, len(snap.Days))
	for dayKey, macs := range snap.Days {
		if _, err := time.Parse("2006-01-02", dayKey); err != nil {
			continue
		}
		bucket := make(map[string]*DeviceDayTraffic, len(macs))
		for mac, entry := range macs {
			if entry == nil || (entry.RxBytes == 0 && entry.TxBytes == 0 && entry.WANRxBytes == 0 && entry.WANTxBytes == 0) {
				continue
			}
			norm, err := util.NormalizeMAC(mac)
			if err != nil {
				continue
			}
			cp := *entry
			bucket[norm] = &cp
		}
		if len(bucket) > 0 {
			trimDayBucket(bucket, l.maxMACsPerDay)
			l.days[dayKey] = bucket
		}
	}
	if snap.LastExportedAt != "" {
		if ts, err := time.Parse(time.RFC3339, snap.LastExportedAt); err == nil {
			l.lastExportedAt = ts.UTC()
		}
	}
	if l.isClockSuspectLocked() {
		l.currentDay = ""
		l.lastObservedDay = ""
	} else {
		l.currentDay = now.Format("2006-01-02")
		l.lastObservedDay = l.currentDay
		l.pruneLocked(now)
	}
	l.dirty = false
	return nil
}

// Save writes a compact gzipped snapshot atomically to flash if disk free space
// stays above minFreeBytes + compressed payload + 64 KiB safety headroom.
func (l *DeviceTrafficLedger) Save(path string, minFreeBytes int64, freeSpace func(string) (int64, error), force bool) error {
	if l == nil || strings.TrimSpace(path) == "" {
		return nil
	}
	now := l.now()
	l.mu.Lock()
	if l.isClockSuspectLocked() || (!force && !l.dirty) {
		l.mu.Unlock()
		return nil
	}
	l.pruneLocked(now)
	snap := deviceTrafficSnapshot{
		Version: 1,
		SavedAt: now.UTC().Format(time.RFC3339),
		Days:    make(map[string]map[string]*DeviceDayTraffic, len(l.days)),
	}
	if !l.lastExportedAt.IsZero() {
		snap.LastExportedAt = l.lastExportedAt.UTC().Format(time.RFC3339)
	}
	for dayKey, bucket := range l.days {
		if len(bucket) == 0 {
			continue
		}
		cpBucket := make(map[string]*DeviceDayTraffic, len(bucket))
		for mac, entry := range bucket {
			cp := *entry
			cpBucket[mac] = &cp
		}
		snap.Days[dayKey] = cpBucket
	}
	snapGen := l.gen
	l.mu.Unlock()

	raw, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if len(raw) > deviceTrafficSnapshotMaxBytes {
		return errors.New("device traffic snapshot exceeds safety size limit")
	}
	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return err
	}
	if _, err := gz.Write(raw); err != nil {
		_ = gz.Close()
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	payload := buf.Bytes()

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if freeSpace != nil && minFreeBytes > 0 {
		free, err := freeSpace(dir)
		if err != nil {
			return fmt.Errorf("device traffic snapshot skipped: free space check failed: %w", err)
		}
		needed := minFreeBytes + int64(len(payload)) + deviceTrafficSaveHeadroomBytes
		if free < needed {
			return fmt.Errorf("device traffic snapshot skipped: free space %d below required %d (floor %d + payload %d)", free, needed, minFreeBytes, len(payload))
		}
	}

	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}

	l.mu.Lock()
	if l.gen == snapGen {
		l.dirty = false
	}
	l.mu.Unlock()
	return nil
}

func resolveDeviceDisplayName(d model.Device, mac string) string {
	for _, s := range []string{d.Alias, d.StockAlias, d.MeshName, d.Hostname, d.Vendor, d.IP} {
		if v := strings.TrimSpace(s); v != "" {
			return v
		}
	}
	return mac
}

// Report aggregates per-MAC cumulative upload/download traffic over the last
// `days` calendar days (inclusive of today) and evaluates PCDN suspect flags
// and the 7-day export reminder.
func (l *DeviceTrafficLedger) Report(days int, devices []model.Device, ratioThreshold float64, minUploadMiB uint64, includeDaily bool) DeviceTrafficReport {
	return l.ReportWithWAN(days, devices, ratioThreshold, minUploadMiB, includeDaily, 0, 0)
}

// ReportWithWAN aggregates per-MAC cumulative upload/download traffic like
// Report and additionally cross-checks link-layer sources ("wifi", "port",
// "mixed", which include LAN-to-LAN transfers) against whole-router WAN byte
// totals (assuming complete window coverage).
func (l *DeviceTrafficLedger) ReportWithWAN(days int, devices []model.Device, ratioThreshold float64, minUploadMiB uint64, includeDaily bool, wanRx, wanTx uint64) DeviceTrafficReport {
	return l.ReportWithWANCoverage(days, devices, ratioThreshold, minUploadMiB, includeDaily, wanRx, wanTx, true)
}

// ReportWithWANCoverage behaves like ReportWithWAN, clearing PCDNSuspect for
// PossibleLocalTransfer only when wanComplete is true (confirming WAN telemetry
// actually spans the requested calendar-day window).
func (l *DeviceTrafficLedger) ReportWithWANCoverage(days int, devices []model.Device, ratioThreshold float64, minUploadMiB uint64, includeDaily bool, wanRx, wanTx uint64, wanComplete bool) DeviceTrafficReport {
	if days <= 0 {
		days = defaultDeviceTrafficExportDays
	}
	now := time.Now()
	maxDays := defaultDeviceTrafficRetentionDays
	if l != nil {
		now = l.now()
		l.mu.Lock()
		maxDays = l.maxDays
		l.mu.Unlock()
	}
	if days > maxDays {
		days = maxDays
	}
	if ratioThreshold <= 0 {
		ratioThreshold = 0.80
	}
	if minUploadMiB == 0 {
		minUploadMiB = 512
	}

	today := util.DayFloor(now)
	since := today.AddDate(0, 0, -(days - 1))
	sinceKey := since.Format("2006-01-02")
	untilKey := today.Format("2006-01-02")

	devByMAC := make(map[string]model.Device, len(devices))
	for _, d := range devices {
		if d.Internal || d.MAC == "" {
			continue
		}
		devByMAC[d.MAC] = d
	}

	rep := DeviceTrafficReport{
		Days:               days,
		SinceDate:          sinceKey,
		UntilDate:          untilKey,
		RetentionDays:      maxDays,
		WANTotalRxBytes:    wanRx,
		WANTotalTxBytes:    wanTx,
		WANTotalComplete:   wanComplete,
		PCDNRatioThreshold: ratioThreshold,
		PCDNMinUploadMiB:   minUploadMiB,
		Devices:            []DeviceTrafficItem{},
	}
	if l == nil {
		return rep
	}

	type agg struct {
		rx, tx     uint64
		wanRx      uint64
		wanTx      uint64
		daysActive int
		source     string
	}
	byMAC := make(map[string]*agg)
	var allKeys []string
	var windowKeys []string
	var totalStoredBytes uint64

	l.mu.Lock()
	if !l.isClockSuspectLocked() {
		l.pruneLocked(now)
	}
	lastExported := l.lastExportedAt
	for dayKey, bucket := range l.days {
		if len(bucket) == 0 {
			continue
		}
		allKeys = append(allKeys, dayKey)
		inWindow := dayKey >= sinceKey && dayKey <= untilKey
		if inWindow {
			windowKeys = append(windowKeys, dayKey)
		}
		for mac, entry := range bucket {
			totalStoredBytes += max(entry.RxBytes+entry.TxBytes, entry.WANRxBytes+entry.WANTxBytes)
			if !inWindow {
				continue
			}
			a := byMAC[mac]
			if a == nil {
				a = &agg{}
				byMAC[mac] = a
			}
			a.rx += entry.RxBytes
			a.tx += entry.TxBytes
			a.wanRx += entry.WANRxBytes
			a.wanTx += entry.WANTxBytes
			a.daysActive++
			a.source = mergeTrafficSource(a.source, entry.Source)
		}
	}
	sort.Strings(allKeys)
	sort.Strings(windowKeys)
	if includeDaily && len(windowKeys) > 0 {
		for _, dayKey := range windowKeys {
			bucket := l.days[dayKey]
			macs := make([]string, 0, len(bucket))
			for mac := range bucket {
				macs = append(macs, mac)
			}
			sort.Strings(macs)
			for _, mac := range macs {
				e := bucket[mac]
				if e == nil || (e.RxBytes == 0 && e.TxBytes == 0 && e.WANRxBytes == 0 && e.WANTxBytes == 0) {
					continue
				}
				d := devByMAC[mac]
				rep.Daily = append(rep.Daily, DeviceTrafficDailyRow{
					Date:       dayKey,
					MAC:        mac,
					Name:       resolveDeviceDisplayName(d, mac),
					RxBytes:    e.RxBytes,
					TxBytes:    e.TxBytes,
					TotalBytes: e.RxBytes + e.TxBytes,
					WANRxBytes: e.WANRxBytes,
					WANTxBytes: e.WANTxBytes,
					Source:     e.Source,
				})
			}
		}
	}
	l.mu.Unlock()

	rep.TrackedDays = len(allKeys)
	minUpBytes := minUploadMiB << 20
	items := make([]DeviceTrafficItem, 0, len(byMAC))
	for mac, a := range byMAC {
		d := devByMAC[mac]
		total := a.rx + a.tx
		rep.TotalRxBytes += a.rx
		rep.TotalTxBytes += a.tx
		var ratio float64
		ratioInf := false
		if a.rx > 0 {
			ratio = math.Round((float64(a.tx)/float64(a.rx))*1000) / 1000
		} else if a.tx > 0 {
			ratioInf = true
		}
		suspect := a.tx >= minUpBytes && (ratioInf || ratio >= ratioThreshold)
		includesLAN := a.source == "wifi" || a.source == "port" || a.source == "mixed"
		trafficScope := ""
		if includesLAN {
			trafficScope = "lan_and_wan"
		}
		wanLimit := wanTx
		if wanTx > 0 {
			q := wanTx / 5
			if math.MaxUint64-wanTx < q {
				wanLimit = math.MaxUint64
			} else {
				wanLimit = wanTx + q
			}
		}
		possibleLocal := includesLAN && wanTx > 0 && a.tx > wanLimit
		if wanComplete && possibleLocal && wanTx < minUpBytes {
			suspect = false
		}
		if d.IgnoreHighUpload {
			suspect = false
		}
		items = append(items, DeviceTrafficItem{
			MAC:                   mac,
			Name:                  resolveDeviceDisplayName(d, mac),
			IP:                    d.IP,
			Vendor:                d.Vendor,
			Online:                d.Online,
			RxBytes:               a.rx,
			TxBytes:               a.tx,
			TotalBytes:            total,
			UploadRatio:           ratio,
			UploadRatioInf:        ratioInf,
			PCDNSuspect:           suspect,
			IgnoreHighUpload:      d.IgnoreHighUpload,
			PossibleLocalTransfer: possibleLocal,
			TrafficScope:          trafficScope,
			WANRxBytes:            a.wanRx,
			WANTxBytes:            a.wanTx,
			DaysActive:            a.daysActive,
			Source:                a.source,
		})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].TotalBytes != items[j].TotalBytes {
			return items[i].TotalBytes > items[j].TotalBytes
		}
		return items[i].MAC < items[j].MAC
	})
	rep.Devices = items

	if !lastExported.IsZero() {
		rep.LastExportedAt = lastExported.UTC().Format(time.RFC3339)
	}
	if len(allKeys) > 0 && totalStoredBytes > 0 {
		if !lastExported.IsZero() {
			elapsed := now.Sub(lastExported)
			if elapsed >= 0 {
				rep.DaysSinceExport = int(elapsed / (24 * time.Hour))
				rep.ExportOverdue = elapsed >= defaultDeviceTrafficExportDays*24*time.Hour
			}
		} else if oldest, err := time.ParseInLocation("2006-01-02", allKeys[0], today.Location()); err == nil {
			ageDays := int(today.Sub(oldest)/(24*time.Hour)) + 1
			if ageDays < len(allKeys) {
				ageDays = len(allKeys)
			}
			rep.DaysSinceExport = ageDays
			rep.ExportOverdue = ageDays >= defaultDeviceTrafficExportDays
		}
	}
	return rep
}

func csvSafeCell(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	if s == "" {
		return ""
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t':
		return "'" + s
	}
	return s
}

func bytesToMiBString(v uint64) string {
	return strconv.FormatFloat(float64(v)/(1024*1024), 'f', 2, 64)
}

// FormatDeviceTrafficCSV renders a UTF-8 BOM CSV with formula-injection safety.
func FormatDeviceTrafficCSV(rep DeviceTrafficReport) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0xEF, 0xBB, 0xBF})
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{
		"统计范围", "MAC", "设备名称", "IP", "厂商", "当前在线",
		"下载(字节)", "下载(MiB)", "上传(字节)", "上传(MiB)", "总流量(MiB)",
		"上下行比", "疑似PCDN", "活跃天数", "统计来源",
		"外网下载(字节)", "外网上传(字节)",
	})
	scope := fmt.Sprintf("%s ~ %s (%d天)", rep.SinceDate, rep.UntilDate, rep.Days)
	for _, item := range rep.Devices {
		online := "离线"
		if item.Online {
			online = "在线"
		}
		ratio := "0"
		if item.UploadRatioInf {
			ratio = "∞"
		} else if item.RxBytes > 0 {
			ratio = strconv.FormatFloat(item.UploadRatio, 'f', 3, 64)
		}
		suspect := "否"
		if item.PCDNSuspect {
			suspect = "是"
		}
		_ = w.Write([]string{
			scope,
			item.MAC,
			csvSafeCell(item.Name),
			csvSafeCell(item.IP),
			csvSafeCell(item.Vendor),
			online,
			strconv.FormatUint(item.RxBytes, 10),
			bytesToMiBString(item.RxBytes),
			strconv.FormatUint(item.TxBytes, 10),
			bytesToMiBString(item.TxBytes),
			bytesToMiBString(item.TotalBytes),
			ratio,
			suspect,
			strconv.Itoa(item.DaysActive),
			item.Source,
			strconv.FormatUint(item.WANRxBytes, 10),
			strconv.FormatUint(item.WANTxBytes, 10),
		})
	}
	w.Flush()
	return buf.Bytes()
}
