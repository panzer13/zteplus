package localui

import (
	"errors"
	"fmt"
	"regexp"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"zteplus-companion/core/sshclient"
	"zteplus-companion/core/workflow"
	"zteplus-companion/core/ztecfg"
)

// DiagnosticInspectSummary is a redacted view of the most recent router probe.
type DiagnosticInspectSummary struct {
	ProfileID        string   `json:"profile_id,omitempty"`
	SupportTier      string   `json:"support_tier,omitempty"`
	Unregistered     bool     `json:"unregistered,omitempty"`
	Model            string   `json:"model,omitempty"`
	RawModel         string   `json:"raw_model,omitempty"`
	BoardType        string   `json:"board_type,omitempty"`
	Firmware         string   `json:"firmware,omitempty"`
	WebOK            bool     `json:"web_ok"`
	WebErrorSummary  string   `json:"web_error_summary,omitempty"`
	TelnetPortOpen   bool     `json:"telnet_port_open"`
	SSHOpen          bool     `json:"ssh_open"`
	SSHAuthOK        bool     `json:"ssh_auth_ok"`
	SSHHostKeyPinned bool     `json:"ssh_host_key_pinned"`
	ZTEPlusInstalled bool     `json:"zteplus_installed"`
	ZTEPlusConsole   bool     `json:"zteplus_console_open"`
	ZTEPlusVersion   string   `json:"zteplus_version,omitempty"`
	PluginFreeBytes  int64    `json:"plugin_free_bytes,omitempty"`
	NANDBadBlocks    int      `json:"nand_bad_blocks,omitempty"`
	EnvironmentFlags []string `json:"environment_flags,omitempty"`
}

// DiagnosticConfigSummary exposes only safe operational toggles (never hosts,
// paths, passwords, or backup contents).
type DiagnosticConfigSummary struct {
	MirrorMode     string `json:"mirror_mode,omitempty"`
	ProfilePinned  bool   `json:"profile_pinned,omitempty"`
	BackupRecorded bool   `json:"backup_recorded,omitempty"`
	SSHKeyReady    bool   `json:"ssh_key_ready,omitempty"`
}

// DiagnosticOperationSummary is a strictly redacted summary of a workflow run.
type DiagnosticOperationSummary struct {
	Action       string   `json:"action"`
	Outcome      string   `json:"outcome"` // running | ok | error
	StartedAt    string   `json:"started_at,omitempty"`
	FinishedAt   string   `json:"finished_at,omitempty"`
	DurationMS   int64    `json:"duration_ms,omitempty"`
	LastStep     string   `json:"last_step,omitempty"`
	ErrorCode    string   `json:"error_code,omitempty"`
	ErrorSummary string   `json:"error_summary,omitempty"`
	Trail        []string `json:"trail,omitempty"`
}

// DiagnosticReport is a strictly redacted troubleshooting snapshot suitable for
// pasting into GitHub Issues or device-adaptation reports.
type DiagnosticReport struct {
	GeneratedAt   string                      `json:"generated_at"`
	ToolVersion   string                      `json:"tool_version"`
	OS            string                      `json:"os"`
	Arch          string                      `json:"arch"`
	Platform      string                      `json:"platform"`
	StorageMode   string                      `json:"storage_mode"`
	AutoTriage    string                      `json:"auto_triage,omitempty"`
	Config        *DiagnosticConfigSummary    `json:"config,omitempty"`
	Inspect       *DiagnosticInspectSummary   `json:"inspect,omitempty"`
	LastOperation *DiagnosticOperationSummary `json:"last_operation,omitempty"`
	LastFailure   *DiagnosticOperationSummary `json:"last_failure,omitempty"`
	Markdown      string                      `json:"markdown"`
}

// Public reports never open a backup or include raw network/gateway/path strings.
// The display model comes from the built-in profile, not a free-form name from the network.
var (
	diagnosticFirmware = regexp.MustCompile(`^V[0-9]{1,3}(\.[0-9]{1,6}){2,5}(B[0-9]{1,5})?(\.[0-9]{1,6})?$`)
	diagnosticVersion  = regexp.MustCompile(`^v?[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(-(rc|beta|alpha)(\.[0-9]{1,4})?)?$`)
	diagnosticModelTok = regexp.MustCompile(`^(?i)(?:(?:ZXSLC|ZXHN|ZTE) )?(?:SR|E|BE|AX|F|G|H)[0-9]{3,4}[A-Z0-9+]{0,5}(?:_[A-Z0-9]{1,4})?(?: (?:Pro\+?|Max|Lite|Plus|PoE|Youth|SE|V[0-9]{1,2}[A-Z]?)){0,2}$`)
	diagnosticHasDigit = regexp.MustCompile(`[0-9]`)
	diagnosticLongNums = regexp.MustCompile(`[0-9]{8,}|[0-9A-Fa-f]{12,}`)

	diagURLCredRe         = regexp.MustCompile(`(?i)(https?://)[^/\s@]+@`)
	diagURLQueryFragRe    = regexp.MustCompile(`(?i)(https?://[^\s"'` + "`" + `?#]+)([?#][^\s"'` + "`" + `]*?)([,;)\]]*(?:[\s"'` + "`" + `]|$))`)
	diagAuthHdrRe         = regexp.MustCompile(`(?i)\b(authorization)\s*:\s*(?:(?:Bearer|Basic|Token)\s+[^\s,;)\]|]+|Digest\s+(?:[a-zA-Z0-9_.-]+\s*=\s*(?:"(?:\\.|[^"\\])*"|[^,\s;|]+)(?:\s*,\s*)?)+|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;)\]|]+)`)
	diagDigestRe          = regexp.MustCompile(`(?i)\b(Digest)\s+(?:[a-zA-Z0-9_.-]+\s*=\s*(?:"(?:\\.|[^"\\])*"|[^,\s;|]+)(?:\s*,\s*)?)+`)
	diagBearerRe          = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+`)
	diagCookieHdrRe       = regexp.MustCompile(`(?i)\b(cookie|set-cookie)\s*:\s*(?:[a-zA-Z0-9_.-]+=(?:"(?:\\.|[^"\\])*"|[^;\s,]*)(?:\s*;\s*)?)+`)
	diagIPv4CoreRe        = regexp.MustCompile(`(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}`)
	diagIPv4Re            = regexp.MustCompile(`(^|[^0-9A-Za-z.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?:/\d{1,2})?(:\d{1,5})?($|[^0-9A-Za-z.])`)
	diagIPv6Re            = regexp.MustCompile(`(?i)\[?(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}\]?(?:/\d{1,3})?`)
	diagMACRe             = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b`)
	diagSHA256FPRe        = regexp.MustCompile(`SHA256:[A-Za-z0-9+/=_-]{12,}`)
	diagDropbearFPRe      = regexp.MustCompile(`(?i)\b(?:sha1!!|md5)\s+[0-9a-f:]{16,}`)
	diagSSHPubKeyRe       = regexp.MustCompile(`\b(?:ssh-(?:ed25519|rsa|dss)|ecdsa-sha2-nistp(?:256|384|521)|sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)\s+[A-Za-z0-9+/=]{16,}(?:…|\.\.\.)?`)
	diagLongHexRe         = regexp.MustCompile(`(?i)\b[0-9a-f]{32,}\b`)
	diagQuotedWinPathRe   = regexp.MustCompile(`"[A-Za-z]:\\[^"]*"|'[A-Za-z]:\\[^']*'|` + "`" + `[A-Za-z]:\\[^` + "`" + `]*` + "`")
	diagQuotedLocalPathRe = regexp.MustCompile(`"/(?:Users|home|var/folders|var/mobile|private/var|data/user|data/data|storage/emulated|sdcard|mnt|tmp/Test)[^"]*"|'/(?:Users|home|var/folders|var/mobile|private/var|data/user|data/data|storage/emulated|sdcard|mnt|tmp/Test)[^']*'|` + "`" + `/(?:Users|home|var/folders|var/mobile|private/var|data/user|data/data|storage/emulated|sdcard|mnt|tmp/Test)[^` + "`" + `]*` + "`")
	diagWinPathRe         = regexp.MustCompile(`[A-Za-z]:\\[^\s"'` + "`" + `,;)\]]+`)
	diagLocalPathRe       = regexp.MustCompile(`/(?:Users|home|var/folders|var/mobile|private/var|data/user|data/data|storage/emulated|sdcard|mnt|tmp/Test)(?:Application Support/|[^\s"'` + "`" + `,;)\]])*`)
	diagSpacesRe          = regexp.MustCompile(`\s+`)
)

const (
	maxDiagnosticSummaryRunes = 480
	maxDiagnosticTrailItems   = 14
	maxDiagnosticTrailRunes   = 260
)

// diagIPRedactor replaces IPv4 addresses with deterministic, non-identifying
// relational tags (<loopback>, <any>, <ip-1>, <ip-2>, ...) within a single
// diagnostic export so equality mismatches (e.g. target IP vs br0 listener)
// stay immediately visible without ever revealing real addresses.
type diagIPRedactor struct {
	seen map[string]string
	next int
}

func (r *diagIPRedactor) alias(ip string) string {
	switch ip {
	case "127.0.0.1":
		return "<loopback>"
	case "0.0.0.0":
		return "<any>"
	}
	if r == nil {
		return "<ip>"
	}
	if r.seen == nil {
		r.seen = map[string]string{}
	}
	if tag, ok := r.seen[ip]; ok {
		return tag
	}
	r.next++
	tag := fmt.Sprintf("<ip-%d>", r.next)
	r.seen[ip] = tag
	return tag
}

type diagnosticBuildInput struct {
	ToolVersion, Platform string
	Config                *DiagnosticConfigSummary
	LastInspect           *workflow.InspectResult
	LastOperation         *DiagnosticOperationSummary
	LastFailure           *DiagnosticOperationSummary
}

func cloneDiagnosticOp(op *DiagnosticOperationSummary) *DiagnosticOperationSummary {
	if op == nil {
		return nil
	}
	cp := *op
	if len(op.Trail) > 0 {
		cp.Trail = append([]string(nil), op.Trail...)
	}
	return &cp
}

func normalizeDiagnosticAction(action string) string {
	switch strings.TrimSpace(action) {
	case "connect", "inspect", "backup", "telnet-on", "telnet-off",
		"ssh", "install", "restore-standard", "restore-full",
		"upgrade-lock", "panel-password", "plugin-rescue",
		"stock-authorize", "stock-rollback", "tool-update":
		return strings.TrimSpace(action)
	default:
		return "unknown"
	}
}

func normalizeDiagnosticMirrorMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "auto", "mirror", "direct":
		return strings.ToLower(strings.TrimSpace(mode))
	default:
		return "auto"
	}
}

// sanitizeDiagnosticText strips secrets, IPs, MACs, fingerprints, long hex
// tokens, and local host filesystem paths so troubleshooting text can be pasted
// publicly without exposing sensitive personal or router data.
func sanitizeDiagnosticText(raw string) string {
	return sanitizeDiagnosticTextWithIPs(raw, &diagIPRedactor{})
}

func isIPv4BoundaryChar(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '.'
}

// replaceIPv4Tokens replaces every standalone IPv4 address (preserving optional
// :port while dropping any /cidr mask) without consuming adjacent delimiters
// such as commas in "192.168.5.1:22,127.0.0.1:22".
func replaceIPv4Tokens(s string, ipMap *diagIPRedactor) string {
	idxs := diagIPv4CoreRe.FindAllStringIndex(s, -1)
	if len(idxs) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	last := 0
	for _, span := range idxs {
		start, end := span[0], span[1]
		if start < last {
			continue
		}
		if start > 0 && isIPv4BoundaryChar(s[start-1]) {
			continue
		}
		// Optional /cidr suffix (stripped, matching previous behavior) and :port (kept).
		after := end
		portStart, portEnd := -1, -1
		if after < len(s) && s[after] == '/' {
			j := after + 1
			for j < len(s) && s[j] >= '0' && s[j] <= '9' && j-(after+1) < 2 {
				j++
			}
			if j > after+1 {
				after = j
			}
		}
		if after < len(s) && s[after] == ':' {
			j := after + 1
			for j < len(s) && s[j] >= '0' && s[j] <= '9' && j-(after+1) < 5 {
				j++
			}
			if j > after+1 {
				portStart, portEnd = after, j
				after = j
			}
		}
		if after < len(s) && isIPv4BoundaryChar(s[after]) {
			continue
		}
		b.WriteString(s[last:start])
		b.WriteString(ipMap.alias(s[start:end]))
		if portStart >= 0 {
			b.WriteString(s[portStart:portEnd])
		}
		last = after
	}
	b.WriteString(s[last:])
	return b.String()
}

func sanitizeDiagnosticTextWithIPs(raw string, ipMap *diagIPRedactor) string {
	s := strings.TrimSpace(workflow.Redact(raw))
	if s == "" {
		return ""
	}
	s = diagURLCredRe.ReplaceAllString(s, "${1}<cred>@")
	s = diagAuthHdrRe.ReplaceAllString(s, "${1}: <redacted>")
	s = diagDigestRe.ReplaceAllString(s, "${1} <redacted>")
	s = diagBearerRe.ReplaceAllString(s, "${1} <redacted>")
	s = diagCookieHdrRe.ReplaceAllString(s, "${1}: <redacted>")
	s = diagURLQueryFragRe.ReplaceAllStringFunc(s, func(match string) string {
		sub := diagURLQueryFragRe.FindStringSubmatch(match)
		if len(sub) < 4 {
			return match
		}
		sep := "?"
		if strings.HasPrefix(sub[2], "#") {
			sep = "#"
		}
		return sub[1] + sep + "<redacted>" + sub[3]
	})
	s = diagSHA256FPRe.ReplaceAllString(s, "<fingerprint>")
	s = diagDropbearFPRe.ReplaceAllString(s, "<fingerprint>")
	s = diagSSHPubKeyRe.ReplaceAllString(s, "<ssh-pubkey>")
	s = diagMACRe.ReplaceAllString(s, "<mac>")
	replaceQuotedPath := func(match string) string {
		if len(match) < 2 {
			return "<path>"
		}
		q := match[:1]
		return q + "<path>" + q
	}
	s = diagQuotedWinPathRe.ReplaceAllStringFunc(s, replaceQuotedPath)
	s = diagQuotedLocalPathRe.ReplaceAllStringFunc(s, replaceQuotedPath)
	s = diagWinPathRe.ReplaceAllString(s, "<path>")
	s = diagLocalPathRe.ReplaceAllString(s, "<path>")
	s = replaceIPv4Tokens(s, ipMap)
	s = diagIPv6Re.ReplaceAllStringFunc(s, func(match string) string {
		// Require at least one "::" or 3 colons so timestamps like 12:34:56 stay intact.
		if !strings.Contains(match, "::") && strings.Count(match, ":") < 3 {
			return match
		}
		return "<ipv6>"
	})
	s = diagLongHexRe.ReplaceAllString(s, "<hex>")
	s = diagSpacesRe.ReplaceAllString(s, " ")
	s = strings.TrimSpace(s)
	return truncateRunes(s, maxDiagnosticSummaryRunes)
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	return string(runes[:maxRunes-1]) + "…"
}

func classifyDiagnosticError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, sshclient.ErrHostKeyChanged) {
		return "host_key_changed"
	}
	if errors.Is(err, workflow.ErrStockUUConflict) {
		return "stock_uu_conflict"
	}
	if errors.Is(err, workflow.ErrBackupRequired) {
		return "backup_required"
	}
	if errors.Is(err, workflow.ErrFlashFloor) {
		return "flash_or_ram_space_low"
	}
	if isCloudDownloadErr(err) {
		return "cloud_download_failed"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "坏块"):
		return "nand_bad_blocks"
	case strings.Contains(msg, "空间不足") || strings.Contains(msg, "enospc") || strings.Contains(msg, "no space left on device") || strings.Contains(msg, "底线") || strings.Contains(msg, "tmpfs"):
		return "flash_or_ram_space_low"
	case strings.Contains(msg, "只读挂载") || strings.Contains(msg, "read-only file system") ||
		strings.Contains(msg, "i/o error") || strings.Contains(msg, "input/output error") ||
		strings.Contains(msg, "cannot create") || strings.Contains(msg, "write failed (rc=") ||
		(strings.Contains(msg, "permission denied") && !strings.Contains(msg, "publickey") && !strings.Contains(msg, "password") && !strings.Contains(msg, "authentication")):
		return "remote_command_failed"
	case strings.Contains(msg, "下载") || strings.Contains(msg, "manifest") || strings.Contains(msg, "镜像") || strings.Contains(msg, "release"):
		return "cloud_download_failed"
	case strings.Contains(msg, "target_match=no") || strings.Contains(msg, "不在路由器 lan(br0) 监听列表"):
		return "ssh_target_mismatch"
	case strings.Contains(msg, "ssh") && (strings.Contains(msg, "dropbear 未监听 :22") || strings.Contains(msg, "dropbear 启动脚本失败")):
		return "ssh_dropbear_not_listening"
	case strings.Contains(msg, "software caused connection abort") || strings.Contains(msg, "connection reset by peer") || strings.Contains(msg, "broken pipe"):
		if strings.Contains(msg, "telnet") {
			return "telnet_connection_aborted"
		}
		if strings.Contains(msg, "ssh") {
			return "ssh_connection_aborted"
		}
		return "connection_aborted"
	case strings.Contains(msg, "context canceled") || strings.Contains(msg, "context deadline exceeded") || strings.Contains(msg, "i/o timeout") || strings.Contains(msg, "超时"):
		if strings.Contains(msg, "telnet") {
			return "telnet_unreachable"
		}
		if strings.Contains(msg, "ssh") {
			return "ssh_unreachable"
		}
		if strings.Contains(msg, "重启") || strings.Contains(msg, "reboot") {
			return "reboot_wait_timeout"
		}
		return "canceled_or_timeout"
	case strings.Contains(msg, "ssh") && strings.Contains(msg, "connection refused"):
		return "ssh_connection_refused"
	case strings.Contains(msg, "telnet"):
		if strings.Contains(msg, "password") || strings.Contains(msg, "login") || strings.Contains(msg, "密码") || strings.Contains(msg, "登录") || strings.Contains(msg, "incorrect") || strings.Contains(msg, "auth") {
			return "telnet_auth_failed"
		}
		return "telnet_unreachable"
	case strings.Contains(msg, "ssh") && (strings.Contains(msg, "auth") || strings.Contains(msg, "unable to authenticate") || strings.Contains(msg, "公钥") || strings.Contains(msg, "登录") || strings.Contains(msg, "handshake")):
		return "ssh_auth_failed"
	case strings.Contains(msg, "原厂管理员密码") || strings.Contains(msg, "web 登录") || strings.Contains(msg, "密码错误") || strings.Contains(msg, "webclient: login"):
		return "web_auth_failed"
	case strings.Contains(msg, "原厂后台") || strings.Contains(msg, "设备暂未连通") || strings.Contains(msg, "connection refused") || strings.Contains(msg, "no route to host") || strings.Contains(msg, "network is unreachable"):
		return "web_unreachable"
	case strings.Contains(msg, "冷备") || strings.Contains(msg, "config.bin") || strings.Contains(msg, "往返校验"):
		return "backup_failed"
	case strings.Contains(msg, "桥接") || strings.Contains(msg, "slave") || strings.Contains(msg, "ap 模式"):
		return "bridge_or_slave_mode"
	case strings.Contains(msg, "机型档案") || strings.Contains(msg, "不符") || strings.Contains(msg, "unsupported"):
		return "profile_or_firmware_mismatch"
	case strings.Contains(msg, "rc=") || strings.Contains(msg, "exit"):
		return "remote_command_failed"
	default:
		return "other"
	}
}

// classifyEnvironmentFlags extracts strictly whitelisted diagnostic flag enums
// from InspectResult without ever copying raw network hints or warning text.
func classifyEnvironmentFlags(ins *workflow.InspectResult) []string {
	if ins == nil {
		return nil
	}
	seen := map[string]bool{}
	var flags []string
	add := func(flag string) {
		if !seen[flag] {
			seen[flag] = true
			flags = append(flags, flag)
		}
	}
	for _, h := range ins.NetworkHints {
		low := strings.ToLower(h)
		switch {
		case strings.Contains(low, "代理变量") || strings.Contains(low, "http_proxy"):
			add("proxy_env_detected")
		case strings.Contains(low, "vpn/tun") || strings.Contains(low, "虚拟网卡"):
			add("vpn_tun_active")
		case strings.Contains(low, "不在同一局域网网段"):
			add("subnet_mismatch")
		case strings.Contains(low, "未检测到活跃的局域网 ipv4") || strings.Contains(low, "未连入局域网"):
			add("no_active_ipv4")
		}
	}
	for _, w := range ins.Warnings {
		low := strings.ToLower(w)
		switch {
		case strings.Contains(low, "桥接") || strings.Contains(low, "slave"):
			add("bridge_or_mesh_slave")
		case strings.Contains(low, "非 zteplus 的原厂") || strings.Contains(low, "uuplugin"):
			add("foreign_autostart_hook")
		case strings.Contains(low, "固件") && (strings.Contains(low, "过低") || strings.Contains(low, "不支持") || strings.Contains(low, "低于")):
			add("firmware_unsupported")
		case strings.Contains(low, "空间") && (strings.Contains(low, "不足") || strings.Contains(low, "低于")):
			add("flash_space_low")
		}
	}
	if ins.Telnet.Enabled && !ins.SSH.Open {
		add("telnet_open_without_ssh")
	}
	if ins.PluginFree > 0 && ins.PluginFree < workflow.FlashFloorBytes {
		add("flash_space_low")
	}
	if ins.BadBlocks > 0 {
		add("nand_bad_blocks_present")
	}
	if ins.LANIPMismatch {
		add("lan_ip_mismatch")
	}
	return flags
}

// sanitizeSafeModelToken preserves only short, allowlisted router model /
// board identifiers (e.g. "ZXSLC SR1010P", "SR1010P", "ZXHN E2631") so
// unrecognized or sibling SKUs can be diagnosed without ever leaking serial
// numbers, MAC addresses, IPs, or free-form hostnames.
func sanitizeSafeModelToken(raw string) string {
	if strings.ContainsAny(raw, "\r\n\t") {
		return ""
	}
	s := strings.TrimSpace(diagSpacesRe.ReplaceAllString(raw, " "))
	if s == "" || len(s) > 48 {
		return ""
	}
	if !diagnosticHasDigit.MatchString(s) || diagMACRe.MatchString(s) || diagIPv4Re.MatchString(s) || diagnosticLongNums.MatchString(s) {
		return ""
	}
	if !diagnosticModelTok.MatchString(s) {
		return ""
	}
	return s
}

func buildDiagnosticReport(in diagnosticBuildInput) DiagnosticReport {
	rep := DiagnosticReport{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		OS:          runtime.GOOS,
		Arch:        runtime.GOARCH,
		Platform:    runtime.GOOS,
		StorageMode: StorageMode(in.Platform),
	}
	if isMobilePlatform(in.Platform) {
		rep.Platform = strings.ToLower(strings.TrimSpace(in.Platform))
	}
	if diagnosticVersion.MatchString(in.ToolVersion) {
		rep.ToolVersion = in.ToolVersion
	} else {
		rep.ToolVersion = "dev"
	}
	if in.Config != nil {
		cp := *in.Config
		cp.MirrorMode = normalizeDiagnosticMirrorMode(cp.MirrorMode)
		rep.Config = &cp
	}
	reportIPMap := &diagIPRedactor{}
	if ins := in.LastInspect; ins != nil {
		out := &DiagnosticInspectSummary{
			Unregistered:     ins.Unregistered,
			WebOK:            ins.WebOK,
			TelnetPortOpen:   ins.Telnet.Enabled,
			SSHOpen:          ins.SSH.Open,
			SSHAuthOK:        ins.SSH.Authenticated,
			SSHHostKeyPinned: ins.SSH.HostKeyFingerprint != "",
			ZTEPlusInstalled: ins.ZTEPlus.Installed,
			ZTEPlusConsole:   ins.ZTEPlus.ConsoleOpen,
			PluginFreeBytes:  ins.PluginFree,
			NANDBadBlocks:    ins.BadBlocks,
			EnvironmentFlags: classifyEnvironmentFlags(ins),
		}
		if !ins.WebOK && strings.TrimSpace(ins.WebDetail) != "" {
			out.WebErrorSummary = sanitizeDiagnosticTextWithIPs(ins.WebDetail, reportIPMap)
		}
		if p, ok := ztecfg.ProfileByID(ins.ProfileID); ok {
			out.ProfileID = p.ID
			out.SupportTier = p.Capabilities().Tier
			out.Model = p.Model
		}
		if rawModel := sanitizeSafeModelToken(ins.Model); rawModel != "" && !strings.EqualFold(rawModel, strings.TrimSpace(ins.Serial)) {
			out.RawModel = rawModel
		}
		if bt := sanitizeSafeModelToken(boardTypeFromInspect(ins)); bt != "" && !strings.EqualFold(bt, strings.TrimSpace(ins.Serial)) {
			out.BoardType = bt
		}
		if diagnosticFirmware.MatchString(ins.Firmware) {
			out.Firmware = ins.Firmware
		}
		if diagnosticVersion.MatchString(ins.ZTEPlus.Version) {
			out.ZTEPlusVersion = ins.ZTEPlus.Version
		}
		rep.Inspect = out
	}
	if in.LastOperation != nil {
		rep.LastOperation = sanitizeDiagnosticOpWithIPs(in.LastOperation, reportIPMap)
	}
	if in.LastFailure != nil {
		rep.LastFailure = sanitizeDiagnosticOpWithIPs(in.LastFailure, reportIPMap)
	}
	rep.AutoTriage = buildDiagnosticTriage(rep)
	rep.Markdown = renderDiagnosticMarkdown(rep)
	return rep
}

func buildDiagnosticTriage(rep DiagnosticReport) string {
	code := ""
	if rep.LastFailure != nil && rep.LastFailure.ErrorCode != "" {
		code = rep.LastFailure.ErrorCode
	} else if rep.LastOperation != nil && rep.LastOperation.Outcome == "error" && rep.LastOperation.ErrorCode != "" {
		code = rep.LastOperation.ErrorCode
	}
	switch code {
	case "ssh_target_mismatch":
		return "目标管理地址与路由器 LAN(br0) 不一致，疑似从上级路由/WAN 侧访问（SSH 仅监听 LAN）；请直连中兴自身 Wi-Fi/LAN 并用内网管理地址重试"
	case "ssh_dropbear_not_listening":
		return "路由器端 Dropbear 未监听 :22，请查看下方 ssh-boot.log 摘要与分区剩余空间"
	case "ssh_connection_refused":
		return "本机连接路由器 :22 被拒绝，请核对是否处于桥接/多网段或 Dropbear 未监听当前访问地址"
	case "ssh_unreachable":
		return "连接路由器 :22 超时，疑似 VPN/代理、手机双网加速、访客 Wi-Fi 或路由器防火墙拦截（留意 ipt_drop 与环境标记）"
	case "ssh_auth_failed":
		return "SSH 密钥认证未通过，可能使用了不匹配的私钥或路由器尚未追加当前公钥"
	case "host_key_changed":
		return "路由器 SSH 主机指纹已变更（常见于重装或恢复原厂），确认是本机路由器后重置指纹即可"
	case "flash_or_ram_space_low":
		return "路由器闪存或内存余量低于安全底线，请先清理残留/插件或仅卸载面板释放空间"
	case "nand_bad_blocks":
		return "检测到闪存 NAND 坏块超出安全阈值，为防变砖已自动拦截写入"
	case "cloud_download_failed":
		return "在线下载清单或安装包失败，可切换下载线路或改用本地离线包"
	case "web_auth_failed":
		return "原厂后台登录未通过，请核对路由器原厂管理员密码"
	case "web_unreachable":
		return "无法连通路由器原厂后台，请确认已连入路由器局域网、地址正确且未开启全局 VPN/代理"
	case "telnet_auth_failed":
		return "原厂 Telnet 登录未通过，请核对机型档案或尝试先重启路由器后再试"
	case "telnet_unreachable":
		return "无法连通路由器 Telnet (:23)，请确认已开启临时 Telnet 且未跨网段/开 VPN"
	case "telnet_connection_aborted", "ssh_connection_aborted", "connection_aborted":
		return "执行过程中连接被中断（常见于手机切后台/锁屏、双网加速或 VPN 切换），请保持前台直连后重试"
	case "bridge_or_slave_mode":
		return "路由器当前处于桥接/有线 AP/Mesh 子节点模式，请确认访问的是当前设备的 LAN 管理地址"
	case "stock_uu_conflict":
		return "检测到原厂内置加速组件自启挂钩冲突，请勾选共存或先按提示处理原厂挂钩"
	case "backup_required":
		return "本机尚无已校验的原厂配置冷备，请先完成备份后再执行写入操作"
	case "profile_or_firmware_mismatch":
		return "检测到路由器机型档案或固件版本与当前支持范围不匹配，请核对原厂上报标识与固件版本"
	case "remote_command_failed":
		return "路由器端写入或命令执行失败（常见于分区只读挂载或权限异常），请重启路由器后重试"
	}
	if rep.Inspect != nil && !rep.Inspect.WebOK && rep.Inspect.WebErrorSummary != "" {
		return "原厂 Web 后台暂未连通，请确认已直连路由器局域网且管理地址与密码正确"
	}
	return ""
}

func sanitizeDiagnosticOp(in *DiagnosticOperationSummary) *DiagnosticOperationSummary {
	return sanitizeDiagnosticOpWithIPs(in, &diagIPRedactor{})
}

func sanitizeDiagnosticOpWithIPs(in *DiagnosticOperationSummary, ipMap *diagIPRedactor) *DiagnosticOperationSummary {
	if in == nil {
		return nil
	}
	out := &DiagnosticOperationSummary{
		Action:       normalizeDiagnosticAction(in.Action),
		Outcome:      in.Outcome,
		StartedAt:    in.StartedAt,
		FinishedAt:   in.FinishedAt,
		DurationMS:   max(0, in.DurationMS),
		LastStep:     truncateRunes(sanitizeDiagnosticTextWithIPs(in.LastStep, ipMap), maxDiagnosticTrailRunes),
		ErrorCode:    strings.TrimSpace(in.ErrorCode),
		ErrorSummary: sanitizeDiagnosticTextWithIPs(in.ErrorSummary, ipMap),
	}
	switch out.Outcome {
	case "running", "ok", "error":
	default:
		out.Outcome = "unknown"
	}
	if len(in.Trail) > 0 {
		start := 0
		if len(in.Trail) > maxDiagnosticTrailItems {
			start = len(in.Trail) - maxDiagnosticTrailItems
		}
		out.Trail = make([]string, 0, len(in.Trail)-start)
		for _, item := range in.Trail[start:] {
			clean := truncateRunes(sanitizeDiagnosticTextWithIPs(item, ipMap), maxDiagnosticTrailRunes)
			if clean != "" {
				out.Trail = append(out.Trail, clean)
			}
		}
	}
	return out
}

func formatDiagDuration(ms int64) string {
	if ms < 1000 {
		return fmt.Sprintf("%dms", ms)
	}
	return fmt.Sprintf("%.1fs", float64(ms)/1000.0)
}

func writeOpMarkdown(b *strings.Builder, heading string, op *DiagnosticOperationSummary) {
	if op == nil {
		return
	}
	b.WriteString("\n#### " + heading + "\n")
	fmt.Fprintf(b, "- **操作 / 结果**：`%s` / `%s`（耗时 `%s`）\n", op.Action, op.Outcome, formatDiagDuration(op.DurationMS))
	if op.LastStep != "" {
		fmt.Fprintf(b, "- **最后步骤**：`%s`\n", op.LastStep)
	}
	if op.ErrorCode != "" {
		fmt.Fprintf(b, "- **错误分类**：`%s`\n", op.ErrorCode)
	}
	if op.ErrorSummary != "" {
		fmt.Fprintf(b, "- **脱敏摘要**：`%s`\n", op.ErrorSummary)
	}
	if len(op.Trail) > 0 {
		b.WriteString("- **步骤轨迹**：\n")
		for _, line := range op.Trail {
			fmt.Fprintf(b, "  - `%s`\n", line)
		}
	}
}

func renderDiagnosticMarkdown(rep DiagnosticReport) string {
	var b strings.Builder
	b.WriteString("### ZTEPlus 工具箱脱敏排障报告\n\n")
	if rep.AutoTriage != "" {
		fmt.Fprintf(&b, "- **自动初判**：%s\n", rep.AutoTriage)
	}
	fmt.Fprintf(&b, "- **生成时间 (UTC)**：%s\n", rep.GeneratedAt)
	fmt.Fprintf(&b, "- **工具版本**：`zteplus-tool %s` (%s/%s, platform=%s, storage=%s)\n",
		rep.ToolVersion, rep.OS, rep.Arch, rep.Platform, rep.StorageMode)
	if cfg := rep.Config; cfg != nil {
		fmt.Fprintf(&b, "- **运行配置**：下载加速=`%s`, 锁定机型=%v, 本机冷备记录=%v, 本机 SSH 密钥=%v\n",
			cfg.MirrorMode, cfg.ProfilePinned, cfg.BackupRecorded, cfg.SSHKeyReady)
	}
	if rep.Inspect != nil {
		ins := rep.Inspect
		b.WriteString("\n#### 最近一次路由器检测\n")
		switch {
		case ins.Unregistered && ins.ProfileID == "":
			b.WriteString("- **档案**：`unregistered`（未登记机型）\n")
		case ins.Unregistered && ins.ProfileID != "":
			fmt.Fprintf(&b, "- **档案**：`%s`（未登记机型强行套用）\n", ins.ProfileID)
		default:
			fmt.Fprintf(&b, "- **档案**：`%s`\n", firstNonEmpty(ins.ProfileID, "auto"))
		}
		if ins.SupportTier != "" {
			fmt.Fprintf(&b, "- **支持层级**：`%s`\n", ins.SupportTier)
		}
		fmt.Fprintf(&b, "- **机型 / 固件**：%s / `%s`\n",
			firstNonEmpty(ins.Model, "未知"), firstNonEmpty(ins.Firmware, "未知"))
		if ins.RawModel != "" || ins.BoardType != "" {
			rawParts := make([]string, 0, 2)
			if ins.RawModel != "" && !strings.EqualFold(ins.RawModel, ins.Model) {
				rawParts = append(rawParts, "Model=`"+ins.RawModel+"`")
			}
			if ins.BoardType != "" && !strings.EqualFold(ins.BoardType, ins.RawModel) {
				rawParts = append(rawParts, "Board=`"+ins.BoardType+"`")
			}
			if len(rawParts) > 0 {
				fmt.Fprintf(&b, "- **原厂上报标识**：%s\n", strings.Join(rawParts, " · "))
			}
		}
		fmt.Fprintf(&b, "- **通道状态**：原厂 Web=%v, Telnet=%v, SSH 端口=%v (已登录=%v)\n",
			ins.WebOK, ins.TelnetPortOpen, ins.SSHOpen, ins.SSHAuthOK)
		if ins.WebErrorSummary != "" {
			fmt.Fprintf(&b, "- **原厂 Web 异常摘要**：`%s`\n", ins.WebErrorSummary)
		}
		fmt.Fprintf(&b, "- **ZTEPlus 状态**：已安装=%v, 控制台在线=%v, 版本=`%s`\n",
			ins.ZTEPlusInstalled, ins.ZTEPlusConsole, firstNonEmpty(ins.ZTEPlusVersion, "-"))
		if ins.PluginFreeBytes > 0 {
			fmt.Fprintf(&b, "- **/Plugin 剩余空间 / NAND 坏块**：%.2f MiB / %d\n",
				float64(ins.PluginFreeBytes)/(1024*1024), ins.NANDBadBlocks)
		}
		if len(ins.EnvironmentFlags) > 0 {
			fmt.Fprintf(&b, "- **环境标记**：`%s`\n", strings.Join(ins.EnvironmentFlags, "`, `"))
		}
	}
	sameAsFailure := rep.LastOperation != nil && rep.LastFailure != nil &&
		rep.LastOperation.Outcome == "error" && rep.LastOperation.StartedAt == rep.LastFailure.StartedAt &&
		rep.LastOperation.Action == rep.LastFailure.Action
	if rep.LastOperation != nil && !sameAsFailure {
		writeOpMarkdown(&b, "最近一次操作", rep.LastOperation)
	}
	if rep.LastFailure != nil {
		writeOpMarkdown(&b, "最近一次失败任务（脱敏）", rep.LastFailure)
	}
	b.WriteString("\n> 仅供人工预览与反馈；已自动抹除真实 IP（保留 `<ip-1>`/`<ip-2>`/`<loopback>` 关系代号）、MAC、主机指纹、本机路径、备份内容、密码与密钥；公开发送前仍建议人工复核。\n")
	return b.String()
}
