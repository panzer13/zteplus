package devmock

import (
	"context"
	"slices"
	"strings"
	"time"

	"zteplus/internal/dnsguard"
	"zteplus/internal/netcap"
	"zteplus/internal/server"
	"zteplus/internal/stewards"
)

// ReadKernelLogs implements the optional server kernelLogsBackend interface.
func (b *Backend) ReadKernelLogs(_ context.Context, opts netcap.LogTailOpts) (netcap.LogTailReport, error) {
	ts := b.now().UTC().Format("2006-01-02T15:04:05Z")
	lines := []string{
		ts + " [10.120000] br0: port 1(eth1) entered forwarding state",
		ts + " [42.500000] warn: nf_conntrack: table approaching soft threshold",
	}
	return filterMockLogLines("kernel", "dmesg", lines, []string{"warn: nf_conntrack: table approaching soft threshold"}, opts), nil
}

// ReadBootLogs implements the optional server bootLogsBackend interface.
func (b *Backend) ReadBootLogs(opts netcap.LogTailOpts) (netcap.LogTailReport, error) {
	ts := b.now().UTC().Format("2006-01-02T15:04:05Z")
	lines := []string{
		ts + " [ssh-boot.log] dropbear started on :22",
		ts + " [zteplus-boot.log] error: transient ntp timeout during cold boot",
	}
	return filterMockLogLines("boot", "/var/log/ssh-boot.log,/var/log/zteplus-boot.log", lines, nil, opts), nil
}

func filterMockLogLines(source, file string, lines, highlights []string, opts netcap.LogTailOpts) netcap.LogTailReport {
	needle := strings.ToLower(strings.TrimSpace(opts.Contains))
	warnOnly := strings.EqualFold(strings.TrimSpace(opts.Level), "warn_error")
	out := make([]string, 0, len(lines))
	for _, raw := range lines {
		line := netcap.ScrubSecrets(raw)
		if warnOnly {
			low := strings.ToLower(line)
			if !strings.Contains(low, "warn") && !strings.Contains(low, "err") && !strings.Contains(low, "fail") {
				continue
			}
		}
		if needle != "" && !strings.Contains(strings.ToLower(line), needle) {
			continue
		}
		out = append(out, line)
	}
	limit := opts.Lines
	if limit <= 0 {
		limit = 100
	}
	if len(out) > limit {
		out = out[len(out)-limit:]
	}
	return netcap.LogTailReport{
		Source:     source,
		File:       file,
		Exists:     true,
		SizeBytes:  int64(len(strings.Join(lines, "\n"))),
		Lines:      out,
		Highlights: highlights,
	}
}

// ConntrackSummary implements the optional server conntrackSummaryBackend interface.
func (b *Backend) ConntrackSummary(opts netcap.ConntrackSummaryOpts) (server.ConntrackSummaryView, error) {
	topN := opts.TopN
	if topN <= 0 {
		topN = 10
	}
	if topN > 20 {
		topN = 20
	}
	raw := netcap.ConntrackSummary{
		Total:          428,
		Max:            20000,
		Percent:        2.14,
		UnrepliedCount: 12,
		ByProto:        map[string]int{"tcp": 310, "udp": 112, "icmp": 6},
		ByState:        map[string]int{"ESTABLISHED": 268, "TIME_WAIT": 34, "NONE": 118},
		TopClients: []netcap.ConntrackClientRank{
			{IP: "192.168.5.12", Total: 180, TCP: 140, UDP: 40, WAN: 165, Unreplied: 3},
			{IP: "192.168.5.11", Total: 92, TCP: 70, UDP: 22, WAN: 80, Unreplied: 1},
		},
		TopDstPorts: []netcap.ConntrackPortRank{
			{Proto: "tcp", Port: 443, Count: 220},
			{Proto: "udp", Port: 443, Count: 48},
		},
	}
	if len(raw.TopClients) > topN {
		raw.TopClients = raw.TopClients[:topN]
	}
	if len(raw.TopDstPorts) > topN {
		raw.TopDstPorts = raw.TopDstPorts[:topN]
	}
	return server.EnrichConntrackSummary(raw, b.Devices()), nil
}

// ReadTelemetryBuckets implements the optional server telemetryBackend interface.
func (b *Backend) ReadTelemetryBuckets(window time.Duration, limit int) []stewards.TelemetryBucket {
	now := b.now().UTC().Truncate(stewards.TelemetryBucketInterval)
	items := []stewards.TelemetryBucket{
		{
			Time:              now.Add(-stewards.TelemetryBucketInterval).Format(time.RFC3339),
			DurationSec:       900,
			WanRxBytes:        45 << 20,
			WanTxBytes:        8 << 20,
			PeakRxBps:         12_000_000,
			PeakTxBps:         2_400_000,
			UploadRatio:       0.178,
			CPUAverage:        14.2,
			CPUPeak:           28.5,
			MinMemAvailBytes:  180 << 20,
			ConntrackPeak:     490,
			MaxTempC:          51.5,
			DNSQueries:        320,
			DNSBlocked:        48,
			DNSFailures:       2,
			DNSAvgLatencyMs:   18.4,
			OnlineDevicesPeak: 8,
		},
		{
			Time:              now.Format(time.RFC3339),
			DurationSec:       450,
			WanRxBytes:        22 << 20,
			WanTxBytes:        5 << 20,
			PeakRxBps:         9_500_000,
			PeakTxBps:         1_800_000,
			UploadRatio:       0.227,
			CPUAverage:        11.8,
			CPUPeak:           21.0,
			MinMemAvailBytes:  186 << 20,
			ConntrackPeak:     428,
			MaxTempC:          50.0,
			DNSQueries:        160,
			DNSBlocked:        24,
			DNSFailures:       1,
			DNSAvgLatencyMs:   16.2,
			OnlineDevicesPeak: 7,
		},
	}
	if limit > 0 && len(items) > limit {
		items = items[len(items)-limit:]
	}
	return items
}

// TelemetrySummary implements the optional server telemetryBackend interface.
func (b *Backend) TelemetrySummary(window time.Duration) stewards.TelemetrySummary {
	return stewards.TelemetrySummary{
		Tier:              "standard",
		WindowSec:         int64(window.Seconds()),
		BucketIntervalSec: int(stewards.TelemetryBucketInterval.Seconds()),
		BucketCount:       2,
		BucketCapacity:    288,
		IncidentCount:     1,
		IncidentCapacity:  32,
		TotalWanRxBytes:   67 << 20,
		TotalWanTxBytes:   13 << 20,
		UploadRatio:       0.194,
		PeakRxBps:         12_000_000,
		PeakTxBps:         2_400_000,
		CPUAverage:        13.0,
		CPUPeak:           28.5,
		MinMemAvailBytes:  180 << 20,
		ConntrackPeak:     490,
		MaxTempC:          51.5,
		OnlineDevicesPeak: 8,
		DNSQueries:        480,
		DNSBlocked:        72,
		DNSFailures:       3,
		DNSBlockRate:      0.15,
		DNSAvgLatencyMs:   17.3,
		IncidentsByKind:   map[string]int{stewards.IncidentKindDeviceNew: 1},
	}
}

// ReadIncidents implements the optional server telemetryBackend interface.
func (b *Backend) ReadIncidents(kind string, since time.Time, limit int) []stewards.IncidentSnapshot {
	at := b.now().UTC().Add(-10 * time.Minute)
	if !since.IsZero() && at.Before(since) {
		return []stewards.IncidentSnapshot{}
	}
	items := []stewards.IncidentSnapshot{
		{
			ID:       1,
			Time:     at.Format(time.RFC3339),
			Kind:     stewards.IncidentKindDeviceNew,
			Severity: stewards.IncidentSeverityInfo,
			Summary:  "新设备上线 02:11:22:33:44:99",
			WanRxBps: 4_000_000,
			WanTxBps: 600_000,
		},
	}
	if kind != "" && !strings.EqualFold(kind, stewards.IncidentKindDeviceNew) {
		return []stewards.IncidentSnapshot{}
	}
	if limit > 0 && len(items) > limit {
		items = items[:limit]
	}
	return items
}

// DNSAnalytics implements the optional server dnsAnalyticsBackend interface.
func (b *Backend) DNSAnalytics(limit int) dnsguard.DNSAnalytics {
	if limit <= 0 {
		limit = 10
	}
	if limit > 25 {
		limit = 25
	}
	trimD := func(in []dnsguard.DomainCount) []dnsguard.DomainCount {
		if len(in) > limit {
			return in[:limit]
		}
		return slices.Clone(in)
	}
	return dnsguard.DNSAnalytics{
		Day:            b.now().UTC().Format("2006-01-02"),
		QueriesToday:   480,
		BlockedToday:   72,
		FailedToday:    3,
		QueriesTotal:   1920,
		BlockedTotal:   288,
		FailedTotal:    9,
		BlockRate:      0.15,
		TopBlocked:     trimD([]dnsguard.DomainCount{{Domain: "ads.example", Count: 42, Last: b.now()}}),
		TopFailing:     trimD([]dnsguard.DomainCount{{Domain: "fail.example", Count: 3}}),
		TopQueried:     trimD([]dnsguard.DomainCount{{Domain: "api.example", Count: 110}}),
		TopDevices:     []dnsguard.DeviceDNSCount{{MAC: "02:11:22:33:44:02", Queries: 200, Blocked: 30, Failed: 1}},
		Upstreams:      []dnsguard.UpstreamAnalytics{{Upstream: "alidns-doh", Queries: 400, Wins: 397, Failures: 3, P50MS: 14, P95MS: 32, Samples: 64}},
		TrackedDomains: 3,
		TrackedDevices: 1,
	}
}

// ProcessTop implements the optional server processTopBackend interface.
func (b *Backend) ProcessTop(_ netcap.ProcessTopOpts) (netcap.ProcessTopReport, error) {
	entry := netcap.ProcessEntry{PID: 1001, Comm: "zteplus", State: "S", RSSBytes: 24 << 20, Threads: 8, CPUTicks: 4200}
	return netcap.ProcessTopReport{
		TotalProcesses: 42,
		TopByRSS:       []netcap.ProcessEntry{entry},
		TopByCPU:       []netcap.ProcessEntry{entry},
	}, nil
}

// NetworkInspect implements the optional server networkInspectBackend interface.
func (b *Backend) NetworkInspect(_ context.Context) (netcap.NetworkInspectReport, error) {
	return netcap.NetworkInspectReport{
		IPv4Routes:     []string{"default via 100.64.0.1 dev ppp0", "192.168.5.0/24 dev br0 proto kernel scope link"},
		IPv6Routes:     []string{"default via fe80::1 dev ppp0"},
		IPv4Rules:      []string{"0: from all lookup local", "32766: from all lookup main"},
		Table90Present: false,
		IPv6Neighbors:  []netcap.IPv6NeighborGroup{{MAC: "02:11:22:33:44:02", Addrs: []string{"2001:db8::12"}}},
	}, nil
}
