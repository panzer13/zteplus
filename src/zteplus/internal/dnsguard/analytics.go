package dnsguard

import (
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"zteplus/internal/util"
)

const (
	analyticsMaxDomains    = 256
	analyticsMaxDevices    = 128
	analyticsMaxUpstreams  = 32
	analyticsMaxPendingObs = 128
	analyticsLatencyWindow = 64
	analyticsDefaultLimit  = 10
	analyticsMaxLimit      = 50
	analyticsPendingTTL    = 60 * time.Second
	analyticsMaxDomainLen  = 253
	analyticsAllFailedName = "upstream_failed"
)

// DomainCount holds one aggregated domain counter.
type DomainCount struct {
	Domain string    `json:"domain"`
	Count  int64     `json:"count"`
	Last   time.Time `json:"last,omitzero"`
}

// DeviceDNSCount holds per-MAC DNS counters without exposing queried domains.
type DeviceDNSCount struct {
	MAC     string `json:"mac"`
	Queries int64  `json:"queries"`
	Blocked int64  `json:"blocked"`
	Failed  int64  `json:"failed"`
}

// UpstreamAnalytics holds rolling outcome and latency percentiles for one upstream.
type UpstreamAnalytics struct {
	Upstream string `json:"upstream"`
	Queries  int64  `json:"queries"`
	Wins     int64  `json:"wins"`
	Failures int64  `json:"failures"`
	P50MS    int64  `json:"p50_ms"`
	P95MS    int64  `json:"p95_ms"`
	Samples  int    `json:"samples"`
}

// DNSAnalytics is the read-only admin/MCP analytics view.
// Do NOT expose this struct to RPKG plugins; use DNSPublicStats instead.
type DNSAnalytics struct {
	Day            string              `json:"day"`
	QueriesToday   int64               `json:"queries_today"`
	BlockedToday   int64               `json:"blocked_today"`
	FailedToday    int64               `json:"failed_today"`
	QueriesTotal   int64               `json:"queries_total"`
	BlockedTotal   int64               `json:"blocked_total"`
	FailedTotal    int64               `json:"failed_total"`
	BlockRate      float64             `json:"block_rate"`
	TopBlocked     []DomainCount       `json:"top_blocked"`
	TopFailing     []DomainCount       `json:"top_failing"`
	TopQueried     []DomainCount       `json:"top_queried"`
	TopDevices     []DeviceDNSCount    `json:"top_devices"`
	Upstreams      []UpstreamAnalytics `json:"upstreams"`
	TrackedDomains int                 `json:"tracked_domains"`
	TrackedDevices int                 `json:"tracked_devices"`
}

// DNSPublicStats is the privacy-safe aggregate returned to RPKG dns:read plugins.
// It deliberately omits ALL domain names (no TopBlocked, TopQueried, or TopFailing).
type DNSPublicStats struct {
	Day          string              `json:"day"`
	QueriesToday int64               `json:"queries_today"`
	BlockedToday int64               `json:"blocked_today"`
	FailedToday  int64               `json:"failed_today"`
	QueriesTotal int64               `json:"queries_total"`
	BlockedTotal int64               `json:"blocked_total"`
	FailedTotal  int64               `json:"failed_total"`
	BlockRate    float64             `json:"block_rate"`
	TopDevices   []DeviceDNSCount    `json:"top_devices"`
	Upstreams    []UpstreamAnalytics `json:"upstreams"`
}

type domainCounter struct {
	count   int64
	lastSeq uint64
	last    time.Time
}

type deviceCounter struct {
	queries int64
	blocked int64
	failed  int64
	lastSeq uint64
}

type pendingDeviceCounter struct {
	queries   int64
	blocked   int64
	failed    int64
	firstSeen time.Time
	lastTime  time.Time
	lastSeq   uint64
}

type upstreamCounter struct {
	queries   int64
	wins      int64
	failures  int64
	lastSeq   uint64
	latencies [analyticsLatencyWindow]int64
	latHead   int
	latCount  int
}

func (u *upstreamCounter) addLatency(ms int64) {
	if ms < 0 {
		ms = 0
	}
	u.latencies[u.latHead] = ms
	u.latHead = (u.latHead + 1) % analyticsLatencyWindow
	if u.latCount < analyticsLatencyWindow {
		u.latCount++
	}
}

func (u *upstreamCounter) percentiles() (p50, p95 int64, samples int) {
	n := u.latCount
	if n == 0 {
		return 0, 0, 0
	}
	var buf [analyticsLatencyWindow]int64
	start := (u.latHead - n + analyticsLatencyWindow) % analyticsLatencyWindow
	copied := copy(buf[:n], u.latencies[start:])
	if copied < n {
		copy(buf[copied:n], u.latencies[:n-copied])
	}
	slices.Sort(buf[:n])
	p50Idx := (50*n+99)/100 - 1
	p95Idx := (95*n+99)/100 - 1
	if p50Idx < 0 {
		p50Idx = 0
	} else if p50Idx >= n {
		p50Idx = n - 1
	}
	if p95Idx < 0 {
		p95Idx = 0
	} else if p95Idx >= n {
		p95Idx = n - 1
	}
	return buf[p50Idx], buf[p95Idx], n
}

type dnsAnalytics struct {
	mu           sync.Mutex
	now          func() time.Time
	day          time.Time
	seq          uint64
	queriesToday int64
	blockedToday int64
	failedToday  int64
	queriesTotal int64
	blockedTotal int64
	failedTotal  int64
	latSumMs     uint64
	latCount     uint64
	blockedDom   map[string]*domainCounter
	failingDom   map[string]*domainCounter
	queriedDom   map[string]*domainCounter
	devices      map[string]*deviceCounter
	pending      map[*clientObservation]*pendingDeviceCounter
	upstreams    map[string]*upstreamCounter
}

func newDNSAnalytics(now func() time.Time) *dnsAnalytics {
	if now == nil {
		now = time.Now
	}
	return &dnsAnalytics{
		now:        now,
		day:        util.DayFloor(now()),
		blockedDom: make(map[string]*domainCounter),
		failingDom: make(map[string]*domainCounter),
		queriedDom: make(map[string]*domainCounter),
		devices:    make(map[string]*deviceCounter),
		pending:    make(map[*clientObservation]*pendingDeviceCounter),
		upstreams:  make(map[string]*upstreamCounter),
	}
}

func (a *dnsAnalytics) rollDayLocked(now time.Time) {
	day := util.DayFloor(now)
	if !day.Equal(a.day) {
		a.day = day
		a.queriesToday = 0
		a.blockedToday = 0
		a.failedToday = 0
	}
}

func (a *dnsAnalytics) record(e LogEntry) {
	now := e.Time
	if now.IsZero() {
		now = a.now()
	}
	domain := normalizeAnalyticsDomain(e.Domain)
	blocked := e.Action == "blocked" || e.Action == "blacklisted"
	// Do not double-count ad-blocked NXDOMAIN answers as query failures.
	failed := !blocked && (e.Action == "error" || e.RCode == rcodeNXDomain || e.RCode == rcodeServFail)
	upstreamErr := e.Action == "error"
	upKey := strings.TrimSpace(e.Upstream)
	if blocked || e.Cached || upKey == "cache" || upKey == "lan-host" || strings.HasSuffix(upKey, ":cache") {
		upKey = ""
	} else if upstreamErr && upKey == "" {
		upKey = analyticsAllFailedName
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	a.rollDayLocked(now)
	a.seq++
	seq := a.seq

	a.queriesToday++
	a.queriesTotal++
	if blocked {
		a.blockedToday++
		a.blockedTotal++
	} else if failed {
		a.failedToday++
		a.failedTotal++
	}

	if domain != "" {
		bumpDomainLocked(a.queriedDom, domain, seq, now, analyticsMaxDomains)
		if blocked {
			bumpDomainLocked(a.blockedDom, domain, seq, now, analyticsMaxDomains)
		} else if failed {
			bumpDomainLocked(a.failingDom, domain, seq, now, analyticsMaxDomains)
		}
	}

	a.drainPendingLocked(now)
	if e.client != nil && e.client.mac != "" {
		if until := e.client.confirmed.Load(); until != nil {
			if e.Time.Before(*until) {
				a.bumpDeviceLocked(e.client.mac, 1, boolInt64(blocked), boolInt64(failed), seq)
			}
		} else {
			p, ok := a.pending[e.client]
			if !ok {
				if len(a.pending) >= analyticsMaxPendingObs {
					a.evictPendingLocked()
				}
				p = &pendingDeviceCounter{firstSeen: now}
				a.pending[e.client] = p
			}
			p.queries++
			if blocked {
				p.blocked++
			} else if failed {
				p.failed++
			}
			if e.Time.After(p.lastTime) {
				p.lastTime = e.Time
			}
			p.lastSeq = seq
		}
	}

	if upKey != "" {
		u, ok := a.upstreams[upKey]
		if !ok {
			if len(a.upstreams) >= analyticsMaxUpstreams {
				evictUpstreamLocked(a.upstreams)
			}
			u = &upstreamCounter{}
			a.upstreams[upKey] = u
		}
		u.queries++
		u.lastSeq = seq
		if upstreamErr {
			u.failures++
		} else {
			u.wins++
			u.addLatency(e.ElapsedMS)
			if e.ElapsedMS > 0 {
				a.latSumMs += uint64(e.ElapsedMS)
			}
			a.latCount++
		}
	}
}

func (a *dnsAnalytics) drainPendingLocked(now time.Time) {
	for obs, p := range a.pending {
		if until := obs.confirmed.Load(); until != nil {
			if p.lastTime.Before(*until) {
				a.bumpDeviceLocked(obs.mac, p.queries, p.blocked, p.failed, p.lastSeq)
			}
			delete(a.pending, obs)
			continue
		}
		if now.Sub(p.firstSeen) > analyticsPendingTTL || p.firstSeen.Sub(now) > analyticsPendingTTL {
			delete(a.pending, obs)
		}
	}
}

func (a *dnsAnalytics) evictPendingLocked() {
	var oldestKey *clientObservation
	var oldestSeq uint64
	for obs, p := range a.pending {
		if oldestKey == nil || p.lastSeq < oldestSeq {
			oldestKey = obs
			oldestSeq = p.lastSeq
		}
	}
	if oldestKey != nil {
		delete(a.pending, oldestKey)
	}
}

func (a *dnsAnalytics) bumpDeviceLocked(mac string, queries, blocked, failed int64, seq uint64) {
	d, ok := a.devices[mac]
	if !ok {
		if len(a.devices) >= analyticsMaxDevices {
			evictDeviceLocked(a.devices)
		}
		d = &deviceCounter{}
		a.devices[mac] = d
	}
	d.queries += queries
	d.blocked += blocked
	d.failed += failed
	d.lastSeq = seq
}

func bumpDomainLocked(m map[string]*domainCounter, domain string, seq uint64, now time.Time, maxEntries int) {
	if c, ok := m[domain]; ok {
		c.count++
		c.lastSeq = seq
		c.last = now
		return
	}
	if len(m) >= maxEntries {
		var victimKey string
		var victim *domainCounter
		for k, v := range m {
			if victim == nil || v.count < victim.count || (v.count == victim.count && v.lastSeq < victim.lastSeq) {
				victimKey = k
				victim = v
			}
		}
		if victim != nil {
			delete(m, victimKey)
		}
	}
	m[domain] = &domainCounter{count: 1, lastSeq: seq, last: now}
}

func evictDeviceLocked(m map[string]*deviceCounter) {
	var victimKey string
	var victim *deviceCounter
	for k, v := range m {
		if victim == nil || v.queries < victim.queries || (v.queries == victim.queries && v.lastSeq < victim.lastSeq) {
			victimKey = k
			victim = v
		}
	}
	if victim != nil {
		delete(m, victimKey)
	}
}

func evictUpstreamLocked(m map[string]*upstreamCounter) {
	var victimKey string
	var victim *upstreamCounter
	for k, v := range m {
		if victim == nil || v.queries < victim.queries || (v.queries == victim.queries && v.lastSeq < victim.lastSeq) {
			victimKey = k
			victim = v
		}
	}
	if victim != nil {
		delete(m, victimKey)
	}
}

func topDomainsLocked(m map[string]*domainCounter, limit int) []DomainCount {
	if len(m) == 0 || limit <= 0 {
		return nil
	}
	out := make([]DomainCount, 0, len(m))
	for d, c := range m {
		out = append(out, DomainCount{Domain: d, Count: c.count, Last: c.last})
	}
	slices.SortFunc(out, func(a, b DomainCount) int {
		if a.Count != b.Count {
			if a.Count > b.Count {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Domain, b.Domain)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func topDevicesLocked(m map[string]*deviceCounter, limit int) []DeviceDNSCount {
	if len(m) == 0 || limit <= 0 {
		return nil
	}
	out := make([]DeviceDNSCount, 0, len(m))
	for mac, d := range m {
		out = append(out, DeviceDNSCount{
			MAC:     mac,
			Queries: d.queries,
			Blocked: d.blocked,
			Failed:  d.failed,
		})
	}
	slices.SortFunc(out, func(a, b DeviceDNSCount) int {
		if a.Queries != b.Queries {
			if a.Queries > b.Queries {
				return -1
			}
			return 1
		}
		if a.Blocked != b.Blocked {
			if a.Blocked > b.Blocked {
				return -1
			}
			return 1
		}
		if a.Failed != b.Failed {
			if a.Failed > b.Failed {
				return -1
			}
			return 1
		}
		return strings.Compare(a.MAC, b.MAC)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func snapshotUpstreamsLocked(m map[string]*upstreamCounter) []UpstreamAnalytics {
	if len(m) == 0 {
		return nil
	}
	out := make([]UpstreamAnalytics, 0, len(m))
	for name, u := range m {
		p50, p95, samples := u.percentiles()
		out = append(out, UpstreamAnalytics{
			Upstream: name,
			Queries:  u.queries,
			Wins:     u.wins,
			Failures: u.failures,
			P50MS:    p50,
			P95MS:    p95,
			Samples:  samples,
		})
	}
	slices.SortFunc(out, func(a, b UpstreamAnalytics) int {
		if a.Queries != b.Queries {
			if a.Queries > b.Queries {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Upstream, b.Upstream)
	})
	return out
}

func clampAnalyticsLimit(limit int) int {
	if limit <= 0 {
		return analyticsDefaultLimit
	}
	if limit > analyticsMaxLimit {
		return analyticsMaxLimit
	}
	return limit
}

func normalizeAnalyticsDomain(raw string) string {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if len(d) > analyticsMaxDomainLen {
		d = d[:analyticsMaxDomainLen]
	}
	return d
}

func boolInt64(v bool) int64 {
	if v {
		return 1
	}
	return 0
}

func (a *dnsAnalytics) snapshot(limit int) DNSAnalytics {
	limit = clampAnalyticsLimit(limit)
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	a.rollDayLocked(now)
	a.drainPendingLocked(now)
	blockRate := 0.0
	if a.queriesTotal > 0 {
		blockRate = math.Round(util.ClampRatio(uint64(a.blockedTotal), uint64(a.queriesTotal))*10000) / 10000
	}
	return DNSAnalytics{
		Day:            a.day.Format("2006-01-02"),
		QueriesToday:   a.queriesToday,
		BlockedToday:   a.blockedToday,
		FailedToday:    a.failedToday,
		QueriesTotal:   a.queriesTotal,
		BlockedTotal:   a.blockedTotal,
		FailedTotal:    a.failedTotal,
		BlockRate:      blockRate,
		TopBlocked:     topDomainsLocked(a.blockedDom, limit),
		TopFailing:     topDomainsLocked(a.failingDom, limit),
		TopQueried:     topDomainsLocked(a.queriedDom, limit),
		TopDevices:     topDevicesLocked(a.devices, limit),
		Upstreams:      snapshotUpstreamsLocked(a.upstreams),
		TrackedDomains: len(a.queriedDom),
		TrackedDevices: len(a.devices),
	}
}

func (a *dnsAnalytics) publicSnapshot(limit int) DNSPublicStats {
	limit = clampAnalyticsLimit(limit)
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	a.rollDayLocked(now)
	a.drainPendingLocked(now)
	blockRate := 0.0
	if a.queriesTotal > 0 {
		blockRate = math.Round(util.ClampRatio(uint64(a.blockedTotal), uint64(a.queriesTotal))*10000) / 10000
	}
	return DNSPublicStats{
		Day:          a.day.Format("2006-01-02"),
		QueriesToday: a.queriesToday,
		BlockedToday: a.blockedToday,
		FailedToday:  a.failedToday,
		QueriesTotal: a.queriesTotal,
		BlockedTotal: a.blockedTotal,
		FailedTotal:  a.failedTotal,
		BlockRate:    blockRate,
		TopDevices:   topDevicesLocked(a.devices, limit),
		Upstreams:    snapshotUpstreamsLocked(a.upstreams),
	}
}

func (a *dnsAnalytics) latencyTotals() (sumMs, count uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.latSumMs, a.latCount
}

func (a *dnsAnalytics) reset() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.day = util.DayFloor(a.now())
	a.seq = 0
	a.queriesToday = 0
	a.blockedToday = 0
	a.failedToday = 0
	a.queriesTotal = 0
	a.blockedTotal = 0
	a.failedTotal = 0
	a.latSumMs = 0
	a.latCount = 0
	clear(a.blockedDom)
	clear(a.failingDom)
	clear(a.queriedDom)
	clear(a.devices)
	clear(a.pending)
	clear(a.upstreams)
}

// Analytics returns the full bounded read-only DNS analytics view for admin/MCP.
func (s *Server) Analytics(limit int) DNSAnalytics {
	if s.policy != nil {
		return s.policy.Analytics(limit)
	}
	if s.analytics == nil {
		return DNSAnalytics{}
	}
	return s.analytics.snapshot(limit)
}

// PublicStats returns the strictly privacy-safe DNS aggregate for RPKG dns:read
// plugins (zero queried, failing, or blocked domain names).
func (s *Server) PublicStats(limit int) DNSPublicStats {
	if s.policy != nil {
		return s.policy.PublicStats(limit)
	}
	if s.analytics == nil {
		return DNSPublicStats{}
	}
	return s.analytics.publicSnapshot(limit)
}

// LatencyTotals returns cumulative uncached upstream latency sum (ms) and
// sample count so telemetry buckets can compute exact weighted average latency.
func (s *Server) LatencyTotals() (sumMs, count uint64) {
	if s.policy != nil {
		return s.policy.LatencyTotals()
	}
	if s.analytics == nil {
		return 0, 0
	}
	return s.analytics.latencyTotals()
}

// TelemetryAnalytics returns minute counters and the five most frequent failures.
func (s *Server) TelemetryAnalytics() DNSAnalytics {
	if s.policy != nil {
		return s.policy.TelemetryAnalytics()
	}
	a := s.analytics
	if a == nil {
		return DNSAnalytics{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	a.rollDayLocked(now)
	a.drainPendingLocked(now)
	out := DNSAnalytics{QueriesTotal: a.queriesTotal, BlockedTotal: a.blockedTotal, FailedTotal: a.failedTotal}
	if len(a.failingDom) > 0 {
		top := make([]DomainCount, 0, 5)
		for name, c := range a.failingDom {
			i := len(top)
			for i > 0 && (top[i-1].Count < c.count || top[i-1].Count == c.count && top[i-1].Domain > name) {
				i--
			}
			if i >= 5 {
				continue
			}
			if len(top) < 5 {
				top = append(top, DomainCount{})
			}
			copy(top[i+1:], top[i:])
			top[i] = DomainCount{Domain: name, Count: c.count, Last: c.last}
		}
		out.TopFailing = top
	}
	return out
}
