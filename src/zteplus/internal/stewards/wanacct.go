package stewards

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultConntrackProcPath = "/proc/net/nf_conntrack"
	defaultConntrackAcctPath = "/proc/sys/net/netfilter/nf_conntrack_acct"
	defaultWANFlowLimit      = 16384
	// wanFlowMissGrace keeps a flow's byte baseline for this many consecutive
	// scans where the flow is absent before dropping it. Transient absences
	// (seq_file hiccups, teardown rows excluded from parsing, FFE counter
	// writeback windows) must not reset the baseline, or the flow's whole
	// cumulative counter is re-credited in full on re-appearance.
	wanFlowMissGrace = 3
)

// ErrWANAccountingUnsupported reports that the kernel has no writable
// nf_conntrack_acct switch, so per-connection WAN accounting cannot start.
var ErrWANAccountingUnsupported = errors.New("nf_conntrack_acct is not available")

// WANAccountingOptions overrides kernel proc paths (tests).
type WANAccountingOptions struct {
	ProcPath   string // default /proc/net/nf_conntrack
	AcctPath   string // default /proc/sys/net/netfilter/nf_conntrack_acct
	MarkerPath string // optional tmpfs marker file for watchdog crash cleanup
	MaxFlows   int    // default 16384
	// IsLANClient reports whether an address belongs to a LAN client. When
	// nil, a private/ULA address heuristic is used instead. With it, inbound
	// DNAT flows (remote -> public dst, LAN-side reply source) are attributed
	// to the reply-side client, including IPv6 clients with global addresses.
	IsLANClient func(netip.Addr) bool
}

// WANFlowDelta is one source IP's newly accounted WAN bytes since the last
// scan. TxBytes is the original direction (LAN client upload), RxBytes is the
// reply direction (download to the client).
type WANFlowDelta struct {
	IP      string
	RxBytes uint64
	TxBytes uint64
}

// WANBreakdownStatus is the public state of the optional WAN/LAN split. The
// attributed/unattributed byte fields are diagnostics from the most recent
// 5 s scan: the part credited to devices and the part from router-local or
// unknown sources.
type WANBreakdownStatus struct {
	Enabled     bool   `json:"enabled"`
	Supported   bool   `json:"supported"`
	Source      string `json:"source,omitempty"`
	ActiveFlows int    `json:"active_flows,omitempty"`

	AttributedRxBytes   uint64 `json:"attributed_rx_bytes,omitempty"`
	AttributedTxBytes   uint64 `json:"attributed_tx_bytes,omitempty"`
	UnattributedRxBytes uint64 `json:"unattributed_rx_bytes,omitempty"`
	UnattributedTxBytes uint64 `json:"unattributed_tx_bytes,omitempty"`
}

type wanFlowState struct {
	rx     uint64
	tx     uint64
	seen   uint32
	misses uint8 // consecutive scans where the flow was absent
}

// WANAccounting tracks per-connection byte counters from /proc/net/nf_conntrack
// while nf_conntrack_acct is enabled, accumulating WAN-only deltas per source
// IP. The flow map uses pointer-free keys/values to keep GC scanning low on
// 256 MB routers; a flow's baseline survives up to wanFlowMissGrace missed
// scans so a re-appearing flow is credited incrementally instead of having its
// whole counter re-credited in full.
type WANAccounting struct {
	mu         sync.Mutex
	procPath   string
	acctPath   string
	markerPath string
	maxFlows   int
	flows4     map[ctTuple4Key]wanFlowState
	flows6     map[ctTuple6Key]wanFlowState
	gen        uint32
	overflowed bool
	enabled    bool
	supported  bool
	origValue  string
	wroteAcct  bool
	active     int
	lastErr    string
	lastScanAt time.Time

	isLANClient func(netip.Addr) bool
}

// NewWANAccounting creates an idle accountant. Call Probe or Enable before use.
func NewWANAccounting(opts WANAccountingOptions) *WANAccounting {
	w := &WANAccounting{
		procPath:   strings.TrimSpace(opts.ProcPath),
		acctPath:   strings.TrimSpace(opts.AcctPath),
		markerPath: strings.TrimSpace(opts.MarkerPath),
		maxFlows:   opts.MaxFlows,
	}
	if w.procPath == "" {
		w.procPath = defaultConntrackProcPath
	}
	if w.acctPath == "" {
		w.acctPath = defaultConntrackAcctPath
	}
	if w.maxFlows <= 0 {
		w.maxFlows = defaultWANFlowLimit
	}
	w.isLANClient = opts.IsLANClient
	return w
}

// Probe checks whether the kernel exposes nf_conntrack_acct.
func (w *WANAccounting) Probe() bool {
	if w == nil {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.probeLocked()
	return w.supported
}

func (w *WANAccounting) probeLocked() {
	if _, err := os.ReadFile(w.acctPath); err != nil {
		if !w.enabled {
			w.supported = false
		}
		return
	}
	f, err := os.Open(w.procPath)
	if err != nil {
		if !w.enabled {
			w.supported = false
		}
		return
	}
	_ = f.Close()
	w.supported = true
}

// Enabled reports whether accounting is currently active.
func (w *WANAccounting) Enabled() bool {
	if w == nil {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.enabled
}

// Status returns the current toggle state for the console.
func (w *WANAccounting) Status() WANBreakdownStatus {
	if w == nil {
		return WANBreakdownStatus{}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.enabled {
		w.probeLocked()
	}
	st := WANBreakdownStatus{
		Enabled:     w.enabled,
		Supported:   w.supported,
		ActiveFlows: w.active,
	}
	if w.enabled {
		st.Source = "conntrack-acct"
	}
	return st
}

// Enable turns on nf_conntrack_acct (memory-only sysctl, restored by Disable
// or reboot) and seeds the flow map from currently active connections so
// pre-existing long-lived flows are never double-counted across toggles or
// daemon restarts.
func (w *WANAccounting) Enable() error {
	if w == nil {
		return ErrWANAccountingUnsupported
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.enabled {
		return nil
	}
	raw, err := os.ReadFile(w.acctPath)
	if err != nil {
		w.supported = false
		w.lastErr = err.Error()
		return fmt.Errorf("%w: %v", ErrWANAccountingUnsupported, err)
	}
	pf, err := os.Open(w.procPath)
	if err != nil {
		w.supported = false
		w.lastErr = err.Error()
		return fmt.Errorf("%w: %v", ErrWANAccountingUnsupported, err)
	}
	_ = pf.Close()
	w.supported = true
	orig := strings.TrimSpace(string(raw))
	wroteMarker := false
	if w.markerPath != "" {
		// Write the tmpfs ownership marker BEFORE flipping the sysctl so a crash
		// mid-enable or during baseline seeding still triggers watchdog cleanup.
		if err := os.WriteFile(w.markerPath, []byte("1\n"), 0o600); err != nil {
			w.lastErr = err.Error()
			return fmt.Errorf("write nf_conntrack_acct ownership marker: %w", err)
		}
		wroteMarker = true
	}
	rollbackEnable := func() {
		if orig != "1" {
			_ = os.WriteFile(w.acctPath, []byte(orig+"\n"), 0)
		}
		if wroteMarker {
			_ = os.Remove(w.markerPath)
		}
	}
	if orig != "1" {
		if err := os.WriteFile(w.acctPath, []byte("1\n"), 0); err != nil {
			rollbackEnable()
			w.lastErr = err.Error()
			return fmt.Errorf("enable nf_conntrack_acct: %w", err)
		}
		// Verify the kernel actually accepted the value (sysctl writes can be
		// silently clamped or rejected by modules that do not expose acct).
		check, err := os.ReadFile(w.acctPath)
		if err != nil || strings.TrimSpace(string(check)) != "1" {
			rollbackEnable()
			if err == nil {
				err = fmt.Errorf("nf_conntrack_acct stayed at %q", strings.TrimSpace(string(check)))
			}
			w.lastErr = err.Error()
			return fmt.Errorf("%w: %v", ErrWANAccountingUnsupported, err)
		}
	}
	w.resetLocked()
	if err := w.seedBaselineLocked(); err != nil {
		rollbackEnable()
		w.resetLocked()
		w.lastErr = err.Error()
		return fmt.Errorf("%w: %v", ErrWANAccountingUnsupported, err)
	}
	// Disable always restores "0": the kernel default is 0, and if acct was
	// already 1 it is almost certainly a leftover from a previous daemon run
	// (the sysctl is memory-only and survives process restarts, not reboots).
	w.origValue = "0"
	w.wroteAcct = true
	w.enabled = true
	return nil
}

// Disable stops accounting and restores the sysctl value observed before
// Enable. If restoring the sysctl fails, runtime state and flow baselines stay
// intact so a subsequent Disable or Close call retries the restore cleanly.
// Already accumulated ledger bytes are intentionally left untouched.
func (w *WANAccounting) Disable() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.enabled && !w.wroteAcct {
		return nil
	}
	if w.wroteAcct {
		val := w.origValue
		if val == "" {
			val = "0"
		}
		if err := os.WriteFile(w.acctPath, []byte(val+"\n"), 0); err != nil {
			w.lastErr = err.Error()
			return fmt.Errorf("restore nf_conntrack_acct: %w", err)
		}
		w.wroteAcct = false
		if w.markerPath != "" {
			_ = os.Remove(w.markerPath)
		}
	}
	w.enabled = false
	w.resetLocked()
	return nil
}

func (w *WANAccounting) seedBaselineLocked() error {
	f, err := os.Open(w.procPath)
	if err != nil {
		return err
	}
	defer f.Close()
	w.gen = 1
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 8192), 1<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		parsed, ok := parseWANConntrackLine(line)
		if !ok || parsed.closing {
			// Closing rows hold stale baselines from before Enable; skipping
			// them here avoids crediting historical bytes at startup.
			continue
		}
		_, _, ok = w.classifyFlow(parsed)
		if !ok || (parsed.origBytes == 0 && parsed.replyBytes == 0) {
			continue
		}
		evictedGrace := true
		_, _, overflow := w.accountFlowLocked(parsed, w.gen, true, &evictedGrace)
		if overflow {
			w.overflowed = true
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	w.active = len(w.flows4) + len(w.flows6)
	return nil
}

func (w *WANAccounting) resetLocked() {
	w.flows4 = nil
	w.flows6 = nil
	w.gen = 0
	w.overflowed = false
	w.active = 0
}

type wanParsedFlow struct {
	src        netip.Addr
	replySrc   netip.Addr
	dst        netip.Addr
	srcOK      bool
	replySrcOK bool
	dstOK      bool
	key4       ctTuple4Key
	key6       ctTuple6Key
	is4        bool
	origBytes  uint64 // original direction bytes
	replyBytes uint64 // reply direction bytes
	closing    bool   // TIME_WAIT/CLOSE/timeout=0 row carrying final counters
	unreplied  bool
}

// classifyFlow maps one parsed conntrack row to the client-facing IP and
// whether the client sits on the reply side (inbound DNAT/IPv6 flow). Outbound
// flows keep the original direction as upload (swapped=false); inbound flows
// attribute replyBytes as upload and origBytes as download (swapped=true).
// Sources that are neither the original client nor a LAN client (router-local
// or unknown) are returned with swapped=false for the unattributed bucket.
// Hairpin NAT / LAN-to-LAN rows via the public address are rejected: that
// traffic never crosses the WAN interface.
func (w *WANAccounting) classifyFlow(p wanParsedFlow) (ip netip.Addr, swapped bool, ok bool) {
	if !p.dstOK || !isWANConntrackDst(p.dst) || p.unreplied || !p.srcOK {
		return netip.Addr{}, false, false
	}
	srcLAN := w.isLANAddr(p.src)
	replyLAN := p.replySrcOK && w.isLANAddr(p.replySrc)
	switch {
	case srcLAN && replyLAN:
		return netip.Addr{}, false, false
	case srcLAN:
		return p.src, false, true
	case replyLAN:
		return p.replySrc, true, true
	default:
		return p.src, false, true
	}
}

func (w *WANAccounting) isLANAddr(addr netip.Addr) bool {
	if w.isLANClient != nil {
		return w.isLANClient(addr)
	}
	// Without device knowledge, treat private/ULA sources as LAN-side.
	return !isWANConntrackDst(addr)
}

// Scan reads the conntrack table once, updates per-flow byte deltas and
// returns the WAN-only bytes newly accounted for each client IP since the
// previous scan. Stale flows are pruned after every scan. Closing rows
// (TIME_WAIT/CLOSE/timeout=0) are skipped: on FFE/NPU platforms their
// teardown-synced counters are inflated relative to the WAN port.
func (w *WANAccounting) Scan() ([]WANFlowDelta, error) {
	if w == nil {
		return nil, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.enabled {
		return nil, nil
	}
	f, err := os.Open(w.procPath)
	if err != nil {
		w.lastErr = err.Error()
		return nil, err
	}
	defer f.Close()

	w.gen++
	if w.gen == 0 {
		// Generation wrap: clear seen markers without dropping flow baselines.
		for k, st := range w.flows4 {
			st.seen = 0
			w.flows4[k] = st
		}
		for k, st := range w.flows6 {
			st.seen = 0
			w.flows6[k] = st
		}
		w.gen = 1
	}
	gen := w.gen
	baselineOnly := w.overflowed
	scanOverflow := false
	evictedGrace := false
	deltas := make(map[netip.Addr]wanIPBytes, 32)

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 8192), 1<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		parsed, ok := parseWANConntrackLine(line)
		if !ok || parsed.closing {
			// Closing rows (TIME_WAIT/CLOSE/timeout=0) are skipped, matching
			// the pre-acct scanner. On FFE/NPU platforms the teardown sync
			// writes inflated counters (real-device measurement: credited
			// bytes 3-4x the WAN port traffic), so they must not be credited
			// until a calibrated source exists.
			continue
		}
		ip, swapped, ok := w.classifyFlow(parsed)
		if !ok || (parsed.origBytes == 0 && parsed.replyBytes == 0) {
			continue
		}
		dOrig, dReply, overflow := w.accountFlowLocked(parsed, gen, baselineOnly, &evictedGrace)
		if overflow {
			scanOverflow = true
		}
		dtx, drx := dOrig, dReply
		if swapped {
			dtx, drx = dReply, dOrig
		}
		if dtx == 0 && drx == 0 {
			continue
		}
		agg := deltas[ip]
		agg.Rx += drx
		agg.Tx += dtx
		deltas[ip] = agg
	}
	if err := sc.Err(); err != nil {
		w.lastErr = err.Error()
		return nil, err
	}

	// Grace-period pruning: a flow missing from this scan keeps its baseline
	// for wanFlowMissGrace consecutive misses before it is dropped, so a
	// re-appearing flow is accounted incrementally from its last baseline.
	// active reports only flows actually present in this scan.
	active := 0
	for k, st := range w.flows4 {
		if st.seen != gen {
			st.misses++
			if st.misses >= wanFlowMissGrace {
				delete(w.flows4, k)
				continue
			}
			w.flows4[k] = st
			continue
		}
		active++
	}
	for k, st := range w.flows6 {
		if st.seen != gen {
			st.misses++
			if st.misses >= wanFlowMissGrace {
				delete(w.flows6, k)
				continue
			}
			w.flows6[k] = st
			continue
		}
		active++
	}
	w.overflowed = scanOverflow
	w.active = active
	w.lastScanAt = time.Now()
	w.lastErr = ""

	out := make([]WANFlowDelta, 0, len(deltas))
	for addr, b := range deltas {
		out = append(out, WANFlowDelta{IP: addr.Unmap().String(), RxBytes: b.Rx, TxBytes: b.Tx})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out, nil
}

type wanIPBytes struct {
	Rx uint64
	Tx uint64
}

func (w *WANAccounting) accountFlowLocked(p wanParsedFlow, gen uint32, baselineOnly bool, evictedGrace *bool) (dOrig, dReply uint64, overflow bool) {
	orig, reply := p.origBytes, p.replyBytes
	if p.is4 {
		if w.flows4 == nil {
			w.flows4 = make(map[ctTuple4Key]wanFlowState, 256)
		}
		st, ok := w.flows4[p.key4]
		if !ok {
			if len(w.flows4)+len(w.flows6) >= w.maxFlows {
				// Capacity pressure: evict grace-period baselines (misses > 0)
				// at most once per scan so sustained overflow never turns into
				// an O(N^2) table scan under the mutex.
				if !*evictedGrace {
					*evictedGrace = true
					w.evictGraceLocked(gen)
				}
				if len(w.flows4)+len(w.flows6) >= w.maxFlows {
					return 0, 0, true
				}
			}
			w.flows4[p.key4] = wanFlowState{rx: reply, tx: orig, seen: gen}
			if baselineOnly {
				return 0, 0, false
			}
			return orig, reply, false
		}
		dOrig, dReply = byteGrowth(st.tx, orig), byteGrowth(st.rx, reply)
		st.tx, st.rx, st.seen, st.misses = orig, reply, gen, 0
		w.flows4[p.key4] = st
		return dOrig, dReply, false
	}
	if w.flows6 == nil {
		w.flows6 = make(map[ctTuple6Key]wanFlowState, 64)
	}
	st, ok := w.flows6[p.key6]
	if !ok {
		if len(w.flows4)+len(w.flows6) >= w.maxFlows {
			if !*evictedGrace {
				*evictedGrace = true
				w.evictGraceLocked(gen)
			}
			if len(w.flows4)+len(w.flows6) >= w.maxFlows {
				return 0, 0, true
			}
		}
		w.flows6[p.key6] = wanFlowState{rx: reply, tx: orig, seen: gen}
		if baselineOnly {
			return 0, 0, false
		}
		return orig, reply, false
	}
	dOrig, dReply = byteGrowth(st.tx, orig), byteGrowth(st.rx, reply)
	st.tx, st.rx, st.seen, st.misses = orig, reply, gen, 0
	w.flows6[p.key6] = st
	return dOrig, dReply, false
}

func byteGrowth(prev, cur uint64) uint64 {
	if cur > prev {
		return cur - prev
	}
	return 0
}

// evictGraceLocked drops baselines of grace-period flows (missed at least one
// previous scan) under flow-table capacity pressure without touching active
// flows that simply appear later in the current scan pass.
func (w *WANAccounting) evictGraceLocked(gen uint32) {
	for k, st := range w.flows4 {
		if st.seen != gen && st.misses > 0 {
			delete(w.flows4, k)
		}
	}
	for k, st := range w.flows6 {
		if st.seen != gen && st.misses > 0 {
			delete(w.flows6, k)
		}
	}
}

// parseWANConntrackLine parses one /proc/net/nf_conntrack row with acct
// enabled. It mirrors the existing scanner's header rules and additionally
// extracts the per-direction bytes= counters (original vs reply) plus the
// closing flag; WAN/LAN classification happens in classifyFlow.
func parseWANConntrackLine(line []byte) (wanParsedFlow, bool) {
	var hdr [6][]byte
	hdrLen := 0
	var srcRaw, dstRaw, replySrcRaw []byte
	var sport, dport uint16
	var icmpType, icmpCode uint8
	var icmpID uint16
	hasICMP := false
	var origBytes, replyBytes uint64
	unreplied := false

	const (
		phaseHeader = iota
		phaseOrig
		phaseReply
	)
	phase := phaseHeader
	for f, rest := nextASCIIField(line); len(f) > 0; f, rest = nextASCIIField(rest) {
		switch phase {
		case phaseHeader:
			if v, ok := bytes.CutPrefix(f, []byte("src=")); ok {
				srcRaw = v
				phase = phaseOrig
				continue
			}
			if hdrLen < len(hdr) {
				hdr[hdrLen] = f
				hdrLen++
			}
		case phaseOrig:
			if bytes.Equal(f, []byte("[UNREPLIED]")) {
				unreplied = true
				continue
			}
			if v, ok := bytes.CutPrefix(f, []byte("src=")); ok {
				replySrcRaw = v
				phase = phaseReply
				continue
			}
			switch {
			case bytes.HasPrefix(f, []byte("dst=")) && len(dstRaw) == 0:
				dstRaw = f[len("dst="):]
			case bytes.HasPrefix(f, []byte("sport=")):
				sport, _ = parseUint16Bytes(f[len("sport="):])
			case bytes.HasPrefix(f, []byte("dport=")):
				dport, _ = parseUint16Bytes(f[len("dport="):])
			case bytes.HasPrefix(f, []byte("type=")):
				if n, ok := parseUint16Bytes(f[len("type="):]); ok && n <= 255 {
					icmpType = uint8(n)
					hasICMP = true
				}
			case bytes.HasPrefix(f, []byte("code=")):
				if n, ok := parseUint16Bytes(f[len("code="):]); ok && n <= 255 {
					icmpCode = uint8(n)
					hasICMP = true
				}
			case bytes.HasPrefix(f, []byte("id=")):
				icmpID, _ = parseUint16Bytes(f[len("id="):])
				hasICMP = true
			case bytes.HasPrefix(f, []byte("bytes=")):
				if n, ok := parseUint64Bytes(f[len("bytes="):]); ok {
					origBytes = n
				}
			}
		case phaseReply:
			if bytes.HasPrefix(f, []byte("bytes=")) {
				if n, ok := parseUint64Bytes(f[len("bytes="):]); ok {
					replyBytes = n
				}
			}
		}
	}

	if len(srcRaw) == 0 {
		return wanParsedFlow{}, false
	}

	var proto uint8
	var timeoutRaw, stateRaw []byte
	if hdrLen >= 5 && (bytes.Equal(hdr[0], []byte("ipv4")) || bytes.Equal(hdr[0], []byte("ipv6"))) && isAllDigits(hdr[1]) && isAllDigits(hdr[4]) {
		proto = parseConntrackProto(hdr[3])
		if proto == 0 {
			proto = parseConntrackProto(hdr[2])
		}
		timeoutRaw = hdr[4]
		if hdrLen >= 6 {
			stateRaw = hdr[5]
		}
	} else if hdrLen >= 3 && isAllDigits(hdr[1]) && isAllDigits(hdr[2]) {
		proto = parseConntrackProto(hdr[1])
		if proto == 0 {
			proto = parseConntrackProto(hdr[0])
		}
		timeoutRaw = hdr[2]
		if hdrLen >= 4 {
			stateRaw = hdr[3]
		}
	} else if hdrLen > 0 {
		proto = parseConntrackProto(hdr[hdrLen-1])
	}

	// Closing rows (TIME_WAIT/CLOSE/timeout=0) carry the connection's final
	// counters and are flagged so the scan can skip them entirely (their
	// teardown-synced values are inflated on FFE/NPU platforms).
	closing := bytes.Equal(timeoutRaw, []byte("0")) ||
		bytes.Equal(stateRaw, []byte("CLOSE")) ||
		bytes.Equal(stateRaw, []byte("TIME_WAIT"))

	srcAddr, srcOK := parseAddrBytes(srcRaw)
	dstAddr, dstOK := parseAddrBytes(dstRaw)
	replySrcAddr, replySrcOK := parseAddrBytes(replySrcRaw)
	if !srcOK {
		return wanParsedFlow{}, false
	}

	sp, dp := sport, dport
	if hasICMP && sport == 0 && dport == 0 {
		sp = icmpID
		dp = uint16(icmpType)<<8 | uint16(icmpCode)
	}
	out := wanParsedFlow{
		src:        srcAddr,
		replySrc:   replySrcAddr,
		dst:        dstAddr,
		srcOK:      srcOK,
		replySrcOK: replySrcOK,
		dstOK:      dstOK,
		origBytes:  origBytes,
		replyBytes: replyBytes,
		closing:    closing,
		unreplied:  unreplied,
	}
	if srcAddr.Is4() && (!dstOK || dstAddr.Is4()) {
		out.is4 = true
		out.key4 = ctTuple4Key{src: srcAddr.As4(), sport: sp, dport: dp, proto: proto, hasD: dstOK}
		if dstOK {
			out.key4.dst = dstAddr.As4()
		}
	} else {
		out.key6 = ctTuple6Key{src: srcAddr.As16(), sport: sp, dport: dp, proto: proto, hasD: dstOK}
		if dstOK {
			out.key6.dst = dstAddr.As16()
		}
	}
	return out, true
}

func parseUint64Bytes(b []byte) (uint64, bool) {
	if len(b) == 0 || len(b) > 20 {
		return 0, false
	}
	var n uint64
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		d := uint64(c - '0')
		if n > (^uint64(0)-d)/10 {
			return 0, false
		}
		n = n*10 + d
	}
	return n, true
}
