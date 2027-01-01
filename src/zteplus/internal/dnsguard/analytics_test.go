package dnsguard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"zteplus/internal/model"
)

func TestDNSAnalyticsBoundedPrivacyAndDayRoll(t *testing.T) {
	now := time.Date(2026, 12, 28, 23, 55, 0, 0, time.UTC)
	a := newDNSAnalytics(func() time.Time { return now })

	// Seed hot domains that must survive low-count eviction.
	for i := 0; i < 20; i++ {
		a.record(LogEntry{Time: now, Domain: "hot.example.", Action: "allowed", RCode: rcodeNoError, Upstream: "ali", ElapsedMS: int64(i + 1)})
	}
	for i := 0; i < 10; i++ {
		a.record(LogEntry{Time: now, Domain: "ads.example", Action: "blocked", RCode: rcodeNXDomain})
	}
	for i := 0; i < 5; i++ {
		a.record(LogEntry{Time: now, Domain: "bad.example", Action: "allowed", RCode: rcodeNXDomain, Upstream: "ali", ElapsedMS: 50})
	}
	a.record(LogEntry{Time: now, Domain: "timeout.example", Action: "error", RCode: rcodeServFail, Upstream: "cf", ElapsedMS: 2500})
	// Cache (including wan2:cache) and lan-host must not appear in upstream stats or latency totals.
	a.record(LogEntry{Time: now, Domain: "cached.example", Action: "allowed", RCode: rcodeNoError, Upstream: "cache", Cached: true, ElapsedMS: 999})
	a.record(LogEntry{Time: now, Domain: "cached-wan2.example", Action: "allowed", RCode: rcodeNoError, Upstream: "wan2:cache", Cached: true, ElapsedMS: 888})
	a.record(LogEntry{Time: now, Domain: "nas.lan", Action: "allowed", RCode: rcodeNoError, Upstream: "lan-host", ElapsedMS: 777})
	// Error without winning upstream records under upstream_failed.
	a.record(LogEntry{Time: now, Domain: "err.example", Action: "error", RCode: rcodeServFail})

	// Flood 400 unique one-off domains to confirm bounded map cap (256) and hot retention.
	for i := 0; i < 400; i++ {
		a.record(LogEntry{Time: now, Domain: fmt.Sprintf("rand-%d.example", i), Action: "allowed", RCode: rcodeNoError})
	}

	full := a.snapshot(5)
	if full.TrackedDomains != analyticsMaxDomains {
		t.Fatalf("tracked domains = %d, want cap %d", full.TrackedDomains, analyticsMaxDomains)
	}
	if len(full.TopQueried) == 0 || full.TopQueried[0].Domain != "hot.example" || full.TopQueried[0].Count != 20 {
		t.Fatalf("hot domain evicted or misranked: %+v", full.TopQueried)
	}
	if len(full.TopBlocked) != 1 || full.TopBlocked[0].Domain != "ads.example" || full.TopBlocked[0].Count != 10 || !full.TopBlocked[0].Last.Equal(now) {
		t.Fatalf("unexpected top blocked: %+v", full.TopBlocked)
	}
	// Blocked NXDOMAIN must NOT be counted as failing!
	if full.FailedToday != 7 || full.FailedTotal != 7 {
		t.Fatalf("failed counters = (%d, %d), want (7, 7)", full.FailedToday, full.FailedTotal)
	}
	if len(full.TopFailing) == 0 || full.TopFailing[0].Domain != "bad.example" || full.TopFailing[0].Count != 5 {
		t.Fatalf("unexpected top failing: %+v", full.TopFailing)
	}
	for _, d := range full.TopFailing {
		if d.Domain == "ads.example" {
			t.Fatalf("ad-blocked NXDOMAIN leaked into TopFailing: %+v", full.TopFailing)
		}
	}

	// Upstream stats exclude cache, wan2:cache, and lan-host.
	var foundAli, foundCF, foundAllFailed bool
	for _, u := range full.Upstreams {
		switch u.Upstream {
		case "cache", "wan2:cache", "lan-host":
			t.Fatalf("unexpected local pseudo-upstream %q in stats", u.Upstream)
		case "ali":
			foundAli = true
			if u.Queries != 25 || u.Wins != 25 || u.Failures != 0 || u.Samples != 25 {
				t.Fatalf("unexpected ali stats: %+v", u)
			}
			// Samples are 1..20 and five 50s -> P50 is 13th element = 13, P95 is 24th element = 50.
			if u.P50MS != 13 || u.P95MS != 50 {
				t.Fatalf("unexpected ali percentiles: p50=%d p95=%d", u.P50MS, u.P95MS)
			}
		case "cf":
			foundCF = true
			if u.Queries != 1 || u.Failures != 1 || u.Wins != 0 || u.Samples != 0 {
				t.Fatalf("unexpected cf stats: %+v", u)
			}
		case analyticsAllFailedName:
			foundAllFailed = true
			if u.Failures != 1 {
				t.Fatalf("unexpected upstream_failed stats: %+v", u)
			}
		}
	}
	if !foundAli || !foundCF || !foundAllFailed {
		t.Fatalf("missing expected upstream entries: %+v", full.Upstreams)
	}

	// Privacy boundary: PublicStats JSON must NEVER expose ANY domain names.
	pub := a.publicSnapshot(5)
	raw, err := json.Marshal(pub)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"top_blocked", "top_queried", "top_failing", "ads.example", "hot.example", "bad.example", "timeout.example", "cached.example", "cached-wan2.example", "rand-"} {
		if bytes.Contains(raw, []byte(forbidden)) {
			t.Fatalf("PublicStats leaked forbidden token %q: %s", forbidden, string(raw))
		}
	}
	if pub.QueriesTotal != full.QueriesTotal || pub.BlockedTotal != full.BlockedTotal || pub.FailedTotal != full.FailedTotal {
		t.Fatalf("PublicStats aggregate mismatch: pub=%+v full=%+v", pub, full)
	}
	// Cumulative latency totals exclude cache, wan2:cache, lan-host, blocked, and errors:
	// 20 queries (1..20 -> sum 210) + 5 queries (50 -> sum 250) = 460 ms across 25 samples.
	if sumMs, cnt := a.latencyTotals(); sumMs != 460 || cnt != 25 {
		t.Fatalf("latencyTotals = (%d, %d), want (460, 25)", sumMs, cnt)
	}

	// Day rollover resets *Today while preserving rolling totals and top lists.
	now = now.Add(15 * time.Minute) // 2026-12-29 00:10:00Z
	rolled := a.snapshot(5)
	if rolled.Day != "2026-12-29" {
		t.Fatalf("rolled day = %q, want 2026-12-29", rolled.Day)
	}
	if rolled.QueriesToday != 0 || rolled.BlockedToday != 0 || rolled.FailedToday != 0 {
		t.Fatalf("today counters did not reset: %+v", rolled)
	}
	if rolled.QueriesTotal != full.QueriesTotal || rolled.BlockedTotal != full.BlockedTotal || rolled.FailedTotal != full.FailedTotal {
		t.Fatalf("rolling totals lost across day boundary: before=%+v after=%+v", full, rolled)
	}
}

func TestDNSAnalyticsUpstreamLatencyWindowCapAndPercentiles(t *testing.T) {
	u := &upstreamCounter{}
	for ms := int64(1); ms <= 100; ms++ {
		u.addLatency(ms)
	}
	// Ring retains newest 64 samples: 37..100.
	p50, p95, samples := u.percentiles()
	if samples != analyticsLatencyWindow {
		t.Fatalf("samples = %d, want %d", samples, analyticsLatencyWindow)
	}
	// Nearest-rank on 64 sorted elements [37..100]:
	// P50 idx = (50*64+99)/100 - 1 = 31 -> 37+31 = 68
	// P95 idx = (95*64+99)/100 - 1 = 60 -> 37+60 = 97
	if p50 != 68 || p95 != 97 {
		t.Fatalf("got p50=%d p95=%d, want p50=68 p95=97", p50, p95)
	}
}

func TestDNSAnalyticsDeviceBoundsAndServerIntegration(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	s := New(Config{
		Now:       func() time.Time { return now },
		Blacklist: []string{"ads.example"},
		Upstream:  "127.0.0.1:1",
	})
	one := model.Device{MAC: "02:00:00:00:00:01", IP: "192.0.2.10", Online: true}
	two := model.Device{MAC: "02:00:00:00:00:02", IP: "192.0.2.10", Online: true}
	scan := func(devs ...model.Device) {
		now = now.Add(20 * time.Second)
		s.ObserveDevices(devs, now.Add(-time.Second))
	}

	// Bracketed queries for device one are attributed to one.MAC.
	scan(one)
	now = now.Add(time.Second)
	s.Process(makeQuery("ads.example", typeA, 1), one.IP, "udp")
	now = now.Add(time.Second)
	s.Process(makeQuery("ads.example", typeA, 2), one.IP, "udp")
	scan(one)

	// Lease handoff gap query MUST NOT be misattributed to one or two.
	now = now.Add(time.Second)
	s.Process(makeQuery("ads.example", typeA, 3), one.IP, "udp")
	scan(two)

	// Smart listener delegates analytics to policy parent.
	smart := s.Smart("127.0.0.1:0", "127.0.0.1:1")
	full := smart.Analytics(10)
	if full.BlockedTotal != 3 {
		t.Fatalf("blocked total = %d, want 3", full.BlockedTotal)
	}
	if len(full.TopDevices) != 1 || full.TopDevices[0].MAC != one.MAC || full.TopDevices[0].Blocked != 2 {
		t.Fatalf("unexpected device attribution: %+v", full.TopDevices)
	}
	pub := smart.PublicStats(10)
	if pub.BlockedTotal != 3 || len(pub.TopDevices) != 1 || pub.TopDevices[0].MAC != one.MAC {
		t.Fatalf("unexpected public stats: %+v", pub)
	}

	// Confirm tracked device cap (128).
	for i := 0; i < 200; i++ {
		mac := fmt.Sprintf("02:00:00:00:%02x:%02x", i/256, i%256)
		until := now.Add(time.Minute)
		obs := &clientObservation{mac: mac}
		obs.confirmed.Store(&until)
		s.analytics.record(LogEntry{Time: now, Domain: "x.example", Action: "allowed", client: obs})
	}
	if got := s.Analytics(50).TrackedDevices; got != analyticsMaxDevices {
		t.Fatalf("tracked devices = %d, want cap %d", got, analyticsMaxDevices)
	}
}

func TestDNSAnalyticsConcurrentSafety(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	a := newDNSAnalytics(func() time.Time { return now })
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				action := "allowed"
				rcode := rcodeNoError
				if i%3 == 0 {
					action = "blocked"
					rcode = rcodeNXDomain
				} else if i%7 == 0 {
					action = "error"
					rcode = rcodeServFail
				}
				a.record(LogEntry{
					Time:      now,
					Domain:    fmt.Sprintf("d-%d.example", i%20),
					Action:    action,
					RCode:     rcode,
					Upstream:  fmt.Sprintf("up-%d", id%2),
					ElapsedMS: int64(i % 50),
				})
				if i%25 == 0 {
					_ = a.snapshot(10)
					_ = a.publicSnapshot(10)
				}
			}
		}(g)
	}
	wg.Wait()
	if snap := a.snapshot(10); snap.QueriesTotal != 800 {
		t.Fatalf("queries total = %d, want 800", snap.QueriesTotal)
	}
}

func TestClearLogsResetsAnalyticsDomainHistory(t *testing.T) {
	srv := New(Config{Listen: "127.0.0.1:0", Upstream: "127.0.0.1:53"})
	now := time.Now()
	srv.ring.Add(LogEntry{Time: now, Domain: "secret-visited.example", Action: "allowed", RCode: rcodeNoError})
	srv.analytics.record(LogEntry{Time: now, Domain: "secret-visited.example", Action: "allowed", RCode: rcodeNoError, Upstream: "ali", ElapsedMS: 12})
	srv.analytics.record(LogEntry{Time: now, Domain: "ads.example", Action: "blocked", RCode: rcodeNXDomain})
	srv.analytics.record(LogEntry{Time: now, Domain: "broken.example", Action: "error", RCode: rcodeServFail})

	if len(srv.Analytics(10).TopQueried) == 0 {
		t.Fatal("expected seeded analytics domains before ClearLogs")
	}
	srv.ClearLogs()
	if logs := srv.Entries(10); len(logs) != 0 {
		t.Fatalf("expected empty ring after ClearLogs, got %d", len(logs))
	}
	an := srv.Analytics(10)
	if an.QueriesTotal != 0 || an.BlockedTotal != 0 || an.FailedTotal != 0 ||
		len(an.TopQueried) != 0 || len(an.TopBlocked) != 0 || len(an.TopFailing) != 0 ||
		len(an.Upstreams) != 0 || len(an.TopDevices) != 0 {
		t.Fatalf("ClearLogs left analytics state behind: %+v", an)
	}
	if sum, cnt := srv.LatencyTotals(); sum != 0 || cnt != 0 {
		t.Fatalf("ClearLogs left latency totals behind: sum=%d cnt=%d", sum, cnt)
	}
}

func TestTelemetryAnalyticsMatchesFullSummary(t *testing.T) {
	s := &Server{analytics: newDNSAnalytics(time.Now)}
	for i := 9; i >= 0; i-- {
		for range i%3 + 1 {
			s.analytics.record(LogEntry{Time: time.Now(), Domain: fmt.Sprintf("d%d.example", i), Action: "error", RCode: rcodeServFail})
		}
	}
	s.analytics.record(LogEntry{Time: time.Now(), Domain: "ads.example", Action: "blocked", RCode: rcodeNXDomain})
	got, want := s.TelemetryAnalytics(), s.Analytics(5)
	if len(got.TopFailing) != 5 || !slices.Equal(got.TopFailing, want.TopFailing) || got.QueriesTotal != want.QueriesTotal || got.FailedTotal != want.FailedTotal || got.BlockedTotal != want.BlockedTotal {
		t.Fatalf("summary=%+v full=%+v", got, want)
	}
}
