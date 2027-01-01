package stewards

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"

	"zteplus/internal/config"
)

// IPv6Chain is the only ip6tables chain zteplus owns.  It is attached to
// FORWARD: the guard allows inbound traffic towards suffix-only hosts.
const IPv6Chain = "ZTEPLUS_IPV6_ALLOW"

// CmdRunner abstracts ip6tables execution (dataplane.ExecRunner satisfies it).
type CmdRunner interface {
	Run(ctx context.Context, name string, args ...string) (stdout, stderr []byte, err error)
}

// IPv6Guard manages dynamic-prefix suffix allow rules.  The prefix changes on
// every PPPoE reconnect, so only the low 64 bits are matched.
type IPv6Guard struct {
	mu      sync.Mutex
	r       CmdRunner
	last    []config.IPv6Rule
	active  bool
	lastErr string
}

// NewIPv6Guard creates the guard (runner must not be nil for real use).
func NewIPv6Guard(r CmdRunner) *IPv6Guard { return &IPv6Guard{r: r} }

// ValidateIPv6Rule normalises and validates one rule.
func ValidateIPv6Rule(r config.IPv6Rule) (config.IPv6Rule, error) {
	if r.ID == "" {
		return r, fmt.Errorf("ipv6: rule id required")
	}
	if len(r.Name) > 64 {
		return r, fmt.Errorf("ipv6: name too long")
	}
	ip := net.ParseIP(strings.TrimSpace(r.Suffix))
	if ip == nil || ip.To4() != nil {
		return r, fmt.Errorf("ipv6: invalid suffix %q", r.Suffix)
	}
	v6 := ip.To16()
	zeroPrefix := true
	for _, b := range v6[:8] {
		if b != 0 {
			zeroPrefix = false
		}
	}
	if !zeroPrefix {
		return r, fmt.Errorf("ipv6: %q is a full address, not a low-64 suffix", r.Suffix)
	}
	nonzero := false
	for _, b := range v6[8:] {
		if b != 0 {
			nonzero = true
		}
	}
	if !nonzero {
		return r, fmt.Errorf("ipv6: suffix must not be all zero")
	}
	if r.Proto != "tcp" && r.Proto != "udp" && r.Proto != "both" {
		return r, fmt.Errorf("ipv6: proto must be tcp, udp or both")
	}
	if len(r.Ports) == 0 {
		return r, fmt.Errorf("ipv6: at least one port required")
	}
	if len(r.Ports) > 15 {
		return r, fmt.Errorf("ipv6: multiport supports at most 15 ports")
	}
	seen := map[int]bool{}
	var ports []int
	for _, p := range r.Ports {
		if p < 1 || p > 65535 {
			return r, fmt.Errorf("ipv6: invalid port %d", p)
		}
		if !seen[p] {
			seen[p] = true
			ports = append(ports, p)
		}
	}
	sort.Ints(ports)
	r.Ports = ports
	r.Suffix = v6.String()
	return r, nil
}

// Apply rebuilds the allow chain from the enabled rule set.
func (g *IPv6Guard) Apply(ctx context.Context, rules []config.IPv6Rule) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	enabled, err := normalizeEnabledIPv6Rules(rules)
	if err != nil {
		return err
	}
	return g.applyLocked(ctx, enabled)
}

func normalizeEnabledIPv6Rules(rules []config.IPv6Rule) ([]config.IPv6Rule, error) {
	enabled := make([]config.IPv6Rule, 0, len(rules))
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		n, err := ValidateIPv6Rule(r)
		if err != nil {
			return nil, err
		}
		enabled = append(enabled, n)
	}
	return enabled, nil
}

func (g *IPv6Guard) applyLocked(ctx context.Context, enabled []config.IPv6Rule) error {
	if err := g.ensureChainLocked(ctx); err != nil {
		g.active = false
		g.lastErr = err.Error()
		return err
	}
	if err := g.ensureJumpLocked(ctx); err != nil {
		g.active = false
		g.lastErr = err.Error()
		return err
	}
	if err := g.flushLocked(ctx, IPv6Chain); err != nil {
		g.active = false
		g.lastErr = err.Error()
		return err
	}
	for _, r := range enabled {
		protos := []string{r.Proto}
		if r.Proto == "both" {
			protos = []string{"tcp", "udp"}
		}
		ports := make([]string, len(r.Ports))
		for i, p := range r.Ports {
			ports[i] = strconv.Itoa(p)
		}
		for _, proto := range protos {
			spec := []string{
				"-d", r.Suffix + "/::ffff:ffff:ffff:ffff",
				"-p", proto, "-m", "multiport", "--dports", strings.Join(ports, ","),
				"-j", "ACCEPT",
			}
			if err := g.addLocked(ctx, IPv6Chain, spec); err != nil {
				g.active = false
				g.lastErr = err.Error()
				return err
			}
		}
	}
	g.last = enabled
	g.active = true
	g.lastErr = ""
	return nil
}

// Reconcile checks whether enabled IPv6 allow rules are still intact in
// ip6tables (chain present, single FORWARD jump before stock drop chains, and
// all suffix/proto/port rules present). If anything was wiped or reordered
// (e.g. after PPPoE redial or late ip6tables boot), it re-applies them.
func (g *IPv6Guard) Reconcile(ctx context.Context, rules []config.IPv6Rule) (repaired bool, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	enabled, err := normalizeEnabledIPv6Rules(rules)
	if err != nil {
		g.lastErr = err.Error()
		return false, err
	}
	if len(enabled) == 0 {
		if g.active || len(g.last) > 0 || g.lastErr != "" {
			if err := g.flushLocked(ctx, IPv6Chain); err != nil {
				g.lastErr = err.Error()
				return false, err
			}
			g.last = nil
			g.active = false
			g.lastErr = ""
			return true, nil
		}
		g.last = nil
		g.lastErr = ""
		return false, nil
	}
	if g.intactLocked(ctx, enabled) {
		g.last = enabled
		g.active = true
		g.lastErr = ""
		return false, nil
	}
	if err := g.applyLocked(ctx, enabled); err != nil {
		return false, err
	}
	return true, nil
}

func (g *IPv6Guard) intactLocked(ctx context.Context, enabled []config.IPv6Rule) bool {
	fwdOut, err := g.ip6(ctx, "-S", "FORWARD")
	if err != nil || !forwardJumpIntact(fwdOut) {
		return false
	}
	chainOut, err := g.ip6(ctx, "-S", IPv6Chain)
	if err != nil {
		return false
	}
	type ruleKey struct {
		suffix string
		proto  string
		ports  string
	}
	want := make(map[ruleKey]int, len(enabled)*2)
	wantCount := 0
	for _, r := range enabled {
		protos := []string{r.Proto}
		if r.Proto == "both" {
			protos = []string{"tcp", "udp"}
		}
		ports := make([]string, len(r.Ports))
		for i, p := range r.Ports {
			ports[i] = strconv.Itoa(p)
		}
		pStr := strings.Join(ports, ",")
		for _, proto := range protos {
			want[ruleKey{suffix: r.Suffix, proto: proto, ports: pStr}]++
			wantCount++
		}
	}
	gotCount := 0
	for _, line := range splitLines(chainOut) {
		toks := strings.Fields(line)
		if len(toks) < 3 || toks[0] != "-A" || toks[1] != IPv6Chain {
			continue
		}
		gotCount++
		if jumpTo(toks) != "ACCEPT" {
			return false
		}
		k, ok := parseAllowRuleKey(toks[2:])
		if !ok {
			return false
		}
		if want[k] <= 0 {
			return false
		}
		want[k]--
	}
	return gotCount == wantCount
}

func parseAllowRuleKey(toks []string) (struct {
	suffix string
	proto  string
	ports  string
}, bool) {
	var out struct {
		suffix string
		proto  string
		ports  string
	}
	for i := 0; i < len(toks)-1; i++ {
		switch toks[i] {
		case "-d", "--destination":
			addr, mask, ok := strings.Cut(toks[i+1], "/")
			if !ok {
				return out, false
			}
			ip := net.ParseIP(addr)
			maskIP := net.ParseIP(mask)
			if ip == nil || ip.To4() != nil || maskIP == nil || maskIP.String() != "::ffff:ffff:ffff:ffff" {
				return out, false
			}
			out.suffix = ip.To16().String()
			i++
		case "-p", "--protocol":
			out.proto = strings.ToLower(toks[i+1])
			i++
		case "--dports", "--destination-ports":
			out.ports = toks[i+1]
			i++
		}
	}
	if out.suffix == "" || out.proto == "" || out.ports == "" {
		return out, false
	}
	return out, true
}

func forwardJumpIntact(out string) bool {
	fwIdx := -1
	jumpIdx := -1
	jumpCount := 0
	ruleIdx := 0
	for _, line := range splitLines(out) {
		toks := strings.Fields(line)
		if len(toks) < 3 || toks[0] != "-A" || toks[1] != "FORWARD" {
			continue
		}
		target := jumpTo(toks)
		if (target == "fwforward" || target == "zone_wan_forward" || target == "zone_lan_forward" || target == "reject") && fwIdx == -1 {
			fwIdx = ruleIdx
		}
		if target == IPv6Chain {
			jumpCount++
			jumpIdx = ruleIdx
		}
		ruleIdx++
	}
	return jumpCount == 1 && (fwIdx == -1 || jumpIdx < fwIdx)
}

// Remove tears the chain down (uninstall only).
func (g *IPv6Guard) Remove(ctx context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.r == nil {
		return nil
	}
	// Clean FORWARD, plus any legacy INPUT jump from older releases.
	for _, parent := range []string{"FORWARD", "INPUT"} {
		out, err := g.ip6(ctx, "-S", parent)
		if err != nil {
			continue
		}
		for _, line := range splitLines(out) {
			toks := strings.Fields(line)
			if len(toks) > 3 && toks[0] == "-A" && toks[1] == parent && jumpTo(toks) == IPv6Chain {
				if _, err := g.ip6(ctx, append([]string{"-D", parent}, toks[2:]...)...); err != nil {
					return err
				}
			}
		}
	}
	if err := g.flushLocked(ctx, IPv6Chain); err != nil {
		return err
	}
	if _, err := g.ip6(ctx, "-X", IPv6Chain); err != nil {
		return err
	}
	g.active = false
	g.lastErr = ""
	return nil
}

// ActiveRules returns a copy.
func (g *IPv6Guard) ActiveRules() []config.IPv6Rule {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]config.IPv6Rule(nil), g.last...)
}

// Installed reports the last Apply/Reconcile result.
func (g *IPv6Guard) Installed() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.active
}

// LastError returns the most recent ip6tables apply/reconcile error, if any.
func (g *IPv6Guard) LastError() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.lastErr
}

func (g *IPv6Guard) ensureChainLocked(ctx context.Context) error {
	if _, err := g.ip6(ctx, "-S", IPv6Chain); err == nil {
		return nil
	}
	_, err := g.ip6(ctx, "-N", IPv6Chain)
	return err
}

func (g *IPv6Guard) ensureJumpLocked(ctx context.Context) error {
	out, err := g.ip6(ctx, "-S", "FORWARD")
	if err != nil {
		return err
	}
	// On BE5100 4B8, stock FORWARD ends with "-A FORWARD -j fwforward", and
	// fwforward drops all new inbound WAN IPv6 packets ("-m devwl -j DROP").
	// Our allow jump must precede fwforward, so we insert with -I FORWARD and
	// relocate any legacy trailing jump installed after fwforward.
	fwIdx := -1
	type jumpRule struct {
		idx  int
		spec []string
	}
	var jumps []jumpRule
	ruleIdx := 0
	for _, line := range splitLines(out) {
		toks := strings.Fields(line)
		if len(toks) < 3 || toks[0] != "-A" || toks[1] != "FORWARD" {
			continue
		}
		target := jumpTo(toks)
		if (target == "fwforward" || target == "zone_wan_forward" || target == "zone_lan_forward" || target == "reject") && fwIdx == -1 {
			fwIdx = ruleIdx
		}
		if target == IPv6Chain {
			jumps = append(jumps, jumpRule{idx: ruleIdx, spec: append([]string(nil), toks[2:]...)})
		}
		ruleIdx++
	}
	if len(jumps) == 1 && (fwIdx == -1 || jumps[0].idx < fwIdx) {
		return nil
	}
	// Delete any misplaced (post-fwforward) or duplicate jumps BEFORE inserting
	// at the head, because `ip6tables -D` deletes the first matching spec.
	for _, j := range jumps {
		if _, err := g.ip6(ctx, append([]string{"-D", "FORWARD"}, j.spec...)...); err != nil {
			return err
		}
	}
	_, err = g.ip6(ctx, "-I", "FORWARD", "-j", IPv6Chain)
	return err
}

func (g *IPv6Guard) flushLocked(ctx context.Context, chain string) error {
	out, err := g.ip6(ctx, "-S", chain)
	if err != nil {
		msg := strings.ToLower(err.Error())
		if strings.Contains(msg, "no chain/target/match") || strings.Contains(msg, "no such chain") || strings.Contains(msg, "does not exist") {
			return nil
		}
		return err
	}
	for _, line := range splitLines(out) {
		toks := strings.Fields(line)
		if len(toks) < 3 || toks[0] != "-A" || toks[1] != chain {
			continue
		}
		if _, err := g.ip6(ctx, append([]string{"-D", chain}, toks[2:]...)...); err != nil {
			return err
		}
	}
	return nil
}

func (g *IPv6Guard) addLocked(ctx context.Context, chain string, spec []string) error {
	_, err := g.ip6(ctx, append([]string{"-A", chain}, spec...)...)
	return err
}

func (g *IPv6Guard) ip6(ctx context.Context, args ...string) (string, error) {
	if g.r == nil {
		return "", fmt.Errorf("ipv6: no runner")
	}
	out, errb, err := g.r.Run(ctx, "ip6tables", args...)
	if err != nil {
		return strings.TrimSpace(string(out)), fmt.Errorf("ip6tables %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(errb)))
	}
	return strings.TrimSpace(string(out)), nil
}

func splitLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func jumpTo(toks []string) string {
	for i := 0; i < len(toks)-1; i++ {
		if toks[i] == "-j" || toks[i] == "--jump" {
			return toks[i+1]
		}
	}
	return ""
}
