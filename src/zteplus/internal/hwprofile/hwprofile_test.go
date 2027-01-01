package hwprofile

import (
	"context"
	"io/fs"
	"os"
	"runtime"
	"testing"
	"time"
)

type fakeDirEntry struct{ name string }

func (d fakeDirEntry) Name() string               { return d.name }
func (d fakeDirEntry) IsDir() bool                { return false }
func (d fakeDirEntry) Type() fs.FileMode          { return 0 }
func (d fakeDirEntry) Info() (fs.FileInfo, error) { return fakeFileInfo{d.name}, nil }

type fakeFileInfo struct{ name string }

func (f fakeFileInfo) Name() string       { return f.name }
func (f fakeFileInfo) Size() int64        { return 0 }
func (f fakeFileInfo) Mode() fs.FileMode  { return 0o755 }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return false }
func (f fakeFileInfo) Sys() any           { return nil }

type fakeFS struct {
	files map[string]string
	stats map[string]bool
	dirs  map[string][]string
}

func (f *fakeFS) ReadFile(path string) ([]byte, error) {
	if v, ok := f.files[path]; ok {
		return []byte(v), nil
	}
	return nil, os.ErrNotExist
}

func (f *fakeFS) Stat(path string) (os.FileInfo, error) {
	if f.stats[path] {
		return fakeFileInfo{path}, nil
	}
	if _, ok := f.files[path]; ok {
		return fakeFileInfo{path}, nil
	}
	return nil, os.ErrNotExist
}

func (f *fakeFS) ReadDir(path string) ([]os.DirEntry, error) {
	names, ok := f.dirs[path]
	if !ok {
		return nil, os.ErrNotExist
	}
	out := make([]os.DirEntry, len(names))
	for i, n := range names {
		out[i] = fakeDirEntry{n}
	}
	return out, nil
}

type fakeCmd struct {
	out map[string]string
}

func (f fakeCmd) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	key := name
	for _, a := range args {
		key += " " + a
	}
	if v, ok := f.out[key]; ok {
		return []byte(v), nil, nil
	}
	return nil, nil, os.ErrNotExist
}

func TestProbeSR7011CompactTier(t *testing.T) {
	fs := &fakeFS{
		files: map[string]string{
			"/proc/capability/boardtype":               "type       : SR7011\ncpuname    : ZX279129\ncpuprocess : 2\ntotalram   : 256M\nflashsize  : 128M\n",
			"/proc/meminfo":                            "MemTotal:         215040 kB\nMemAvailable:     112000 kB\n",
			"/proc/sys/net/netfilter/nf_conntrack_max": "16384\n",
			"/proc/capability/portinfo":                "wan : 1\nlan : 3\nusb : 0\nwifi : 2\n",
			"/proc/capability/ethernetmac": "IfName Speed Duplex\n" +
				"eth0 2500Mbps full\neth1 1000Mbps full\neth2 1000Mbps full\neth3 1000Mbps full\nwan_lport: 0\n",
			"/proc/modules":               "mtk_hwifi 123456 1 mt7993, Live 0x00000000\nmt7993 654321 0 - Live 0x00000000\n",
			"/sys/class/net/eth0/carrier": "1\n",
			"/sys/class/net/eth1/carrier": "0\n",
			"/sys/class/net/eth2/carrier": "1\n",
			"/sys/class/net/eth3/carrier": "0\n",
		},
	}

	p := Probe(context.Background(), fs, nil)
	if p.BoardType != "SR7011" || p.CPUName != "ZX279129" || p.CPUCores != 2 || p.RAMMB != 256 {
		t.Fatalf("SR7011 identity mismatch: %+v", p)
	}
	if p.Tier != TierCompact {
		t.Fatalf("SR7011 tier = %q, want compact", p.Tier)
	}
	wantLimits := TierLimits{
		CoreMemoryLimitMB:  64,
		GoMemoryLimitMB:    24,
		PluginMemoryCapMB:  16,
		DNSCacheCeiling:    4096,
		DNSCacheMaxBytes:   2 << 20,
		MaxSnapshots:       3,
		MaxSnapshotsBytes:  384 << 10,
		AdblockMaxRules:    250_000,
		AdblockFlashBudget: 8 << 20,
	}
	if p.Limits != wantLimits {
		t.Fatalf("SR7011 limits = %+v, want %+v", p.Limits, wantLimits)
	}
	if p.EffectiveCoreMemoryMB(0) != 64 || p.EffectiveCoreMemoryMB(128) != 64 || p.EffectiveCoreMemoryMB(72) != 72 || p.EffectiveCoreMemoryMB(96) != 80 {
		t.Fatalf("unexpected effective core mem scaling on compact tier")
	}
	if p.EffectivePluginMemoryCapMB(0) != 16 || p.EffectivePluginMemoryCapMB(32) != 16 || p.EffectivePluginMemoryCapMB(20) != 20 || p.EffectivePluginMemoryCapMB(48) != 24 {
		t.Fatalf("unexpected effective plugin mem scaling on compact tier")
	}
	if p.WiFiVendor != "mediatek" || !p.HasCapability(CapWiFiMediaTek) {
		t.Fatalf("SR7011 should detect mediatek via mt7993/mtk_hwifi modules: vendor=%q caps=%v", p.WiFiVendor, p.Capabilities)
	}
	if !p.HasCapability(Cap25G) {
		t.Fatalf("SR7011 missing expected 25g cap: %v", p.Capabilities)
	}
	if p.HasCapability(CapProRAM) || p.HasCapability(CapUSB) {
		t.Fatalf("SR7011 should not advertise pro_ram/usb: %v", p.Capabilities)
	}

	// Fallback classification without boardtype.
	if got := ClassifyTier(0, 210<<20); got != TierCompact {
		t.Fatalf("210 MiB MemTotal = %q, want compact", got)
	}
	if got := ClassifyTier(0, 0); got != TierStandard {
		t.Fatalf("zero values = %q, want standard", got)
	}
	if got := ClassifyTier(320, 0); got != TierCompact {
		t.Fatalf("320 MiB board RAM = %q, want compact", got)
	}
	if got := ClassifyTier(321, 0); got != TierStandard {
		t.Fatalf("321 MiB board RAM = %q, want standard", got)
	}

	// Module detection via /sys/module/mt_wifi when /sbin/iw is absent.
	fsSysMod := &fakeFS{
		files: map[string]string{"/proc/meminfo": "MemTotal: 220000 kB\n"},
		stats: map[string]bool{"/sys/module/mt_wifi": true},
	}
	p2 := Probe(context.Background(), fsSysMod, nil)
	if p2.Tier != TierCompact || p2.WiFiVendor != "mediatek" || !p2.HasCapability(CapWiFiMediaTek) {
		t.Fatalf("mt_wifi compact fallback mismatch: %+v", p2)
	}
}

func TestProbeBE5100StandardTier(t *testing.T) {
	fs := &fakeFS{
		files: map[string]string{
			"/proc/capability/boardtype":               "type       : SR7100\ncpuname    : ZX279133\ncpuprocess : 2\ntotalram   : 512M\nflashsize  : 128M\n",
			"/proc/meminfo":                            "MemTotal:         422640 kB\nMemAvailable:     255000 kB\n",
			"/proc/sys/net/netfilter/nf_conntrack_max": "20000\n",
			"/proc/zte/sys/ffe/ffeinfo":                "version:3.6.6\nmax flow:40000\n",
			"/proc/capability/portinfo":                "wan : 1\nlan : 2\nusb : 0\nwifi : 2\n",
			"/proc/capability/ethernetmac": "IfName Speed Duplex\n" +
				"eth0 1000Mbps full\neth1 1000Mbps full\neth2 1000Mbps full\nwan_lport: 0\n",
			"/sys/class/net/eth0/carrier": "1\n",
			"/sys/class/net/eth1/carrier": "0\n",
			"/sys/class/net/eth2/carrier": "1\n",
		},
		stats: map[string]bool{
			"/sbin/iw": true,
		},
	}

	p := Probe(context.Background(), fs, nil)
	if p.Tier != TierStandard {
		t.Fatalf("BE5100 tier = %q, want standard", p.Tier)
	}
	if p.Limits.CoreMemoryLimitMB != 128 || p.Limits.GoMemoryLimitMB != 64 || p.Limits.PluginMemoryCapMB != 32 || p.Limits.MaxSnapshots != 5 || p.Limits.AdblockMaxRules != 800_000 || p.Limits.AdblockFlashBudget != 8<<20 {
		t.Fatalf("BE5100 limits drifted from baseline: %+v", p.Limits)
	}
	if p.EffectiveCoreMemoryMB(0) != 128 || p.EffectiveCoreMemoryMB(128) != 128 {
		t.Fatalf("unexpected effective core mem on standard tier")
	}
	if p.WiFiVendor != "mediatek" || p.HasMLO || p.USB.Present {
		t.Fatalf("unexpected BE5100 peripherals: wifi=%s mlo=%v usb=%+v", p.WiFiVendor, p.HasMLO, p.USB)
	}
	if p.HasCapability(Cap25G) || p.HasCapability(CapUSB) || p.HasCapability(CapProRAM) {
		t.Fatalf("BE5100 should not advertise pro/25g/usb caps: %v", p.Capabilities)
	}
	if !p.HasCapability(CapWiFiMediaTek) {
		t.Fatalf("BE5100 missing wifi_mediatek cap: %v", p.Capabilities)
	}
	if len(p.Ports) != 3 || p.Ports[0].Role != "wan" || !p.Ports[0].LinkUp || p.Ports[2].Role != "lan" || !p.Ports[2].LinkUp {
		t.Fatalf("BE5100 ports mismatch: %+v", p.Ports)
	}
}

func TestProbeSR7310StandardTier(t *testing.T) {
	fs := &fakeFS{
		files: map[string]string{
			"/proc/capability/boardtype":               "type       : SR7310\ncpuname    : ZX279133\ncpuprocess : 2\ntotalram   : 512M\nflashsize  : 128M\n",
			"/proc/meminfo":                            "MemTotal:         422640 kB\nMemAvailable:     255000 kB\n",
			"/proc/sys/net/netfilter/nf_conntrack_max": "20000\n",
			"/proc/zte/sys/ffe/ffeinfo":                "version:3.6.6\nmax flow:40000\n",
			"/proc/capability/portinfo":                "wan : 1\nlan : 4\nusb : 0\nwifi : 2\n",
			"/proc/capability/ethernetmac": "IfName Speed Duplex\n" +
				"eth0 2500Mbps full\neth1 2500Mbps full\neth2 1000Mbps full\neth3 1000Mbps full\neth4 1000Mbps full\nwan_lport: 0\n",
			"/sys/class/net/eth0/carrier": "1\n",
			"/sys/class/net/eth1/carrier": "0\n",
			"/sys/class/net/eth2/carrier": "1\n",
			"/sys/class/net/eth3/carrier": "0\n",
			"/sys/class/net/eth4/carrier": "0\n",
			"/proc/tempsensor":            "52\n",
		},
		stats: map[string]bool{
			"/sbin/iw": true,
		},
	}

	p := Probe(context.Background(), fs, nil)
	if p.BoardType != "SR7310" || p.CPUName != "ZX279133" || p.CPUCores != 2 || p.RAMMB != 512 || p.FlashMB != 128 {
		t.Fatalf("SR7310 identity mismatch: %+v", p)
	}
	if p.Tier != TierStandard {
		t.Fatalf("SR7310 tier = %q, want standard", p.Tier)
	}
	if p.Limits != LimitsForTier(TierStandard) {
		t.Fatalf("SR7310 limits = %+v, want %+v", p.Limits, LimitsForTier(TierStandard))
	}
	if p.ConntrackMax != 20000 || p.FFEMaxFlows != 40000 {
		t.Fatalf("SR7310 conntrack/ffe mismatch: %d / %d", p.ConntrackMax, p.FFEMaxFlows)
	}
	if p.WiFiVendor != "mediatek" || p.HasMLO || p.USB.Present {
		t.Fatalf("unexpected SR7310 peripherals: wifi=%s mlo=%v usb=%+v", p.WiFiVendor, p.HasMLO, p.USB)
	}
	if !p.HasCapability(Cap25G) || !p.HasCapability(CapWiFiMediaTek) {
		t.Fatalf("SR7310 missing expected 25g/wifi_mediatek caps: %v", p.Capabilities)
	}
	if p.HasCapability(CapUSB) || p.HasCapability(CapProRAM) || p.HasCapability(CapMLO) {
		t.Fatalf("SR7310 should not advertise usb/pro_ram/mlo caps: %v", p.Capabilities)
	}
	wantPorts := []EthPort{
		{Name: "eth0", MaxSpeedMbps: 2500, Role: "wan", LinkUp: true},
		{Name: "eth1", MaxSpeedMbps: 2500, Role: "lan", LinkUp: false},
		{Name: "eth2", MaxSpeedMbps: 1000, Role: "lan", LinkUp: true},
		{Name: "eth3", MaxSpeedMbps: 1000, Role: "lan", LinkUp: false},
		{Name: "eth4", MaxSpeedMbps: 1000, Role: "lan", LinkUp: false},
	}
	if len(p.Ports) != len(wantPorts) {
		t.Fatalf("SR7310 port count = %d, want %d: %+v", len(p.Ports), len(wantPorts), p.Ports)
	}
	for i, want := range wantPorts {
		if p.Ports[i] != want {
			t.Fatalf("SR7310 port[%d] = %+v, want %+v", i, p.Ports[i], want)
		}
	}
}

func TestProbeSR7110StandardTier(t *testing.T) {
	fs := &fakeFS{
		files: map[string]string{
			"/proc/capability/boardtype":               "type       : E3710P\ncpuname    : ZX279133\ncpuprocess : 2\ntotalram   : 512M\nflashsize  : 128M\n",
			"/proc/meminfo":                            "MemTotal:         422496 kB\nMemAvailable:     265596 kB\n",
			"/proc/sys/net/netfilter/nf_conntrack_max": "20000\n",
			"/proc/zte/sys/ffe/ffeinfo":                "version:3.6.6\nmax flow:40000\n",
			"/proc/capability/portinfo":                "wan : 16\nlan : 3\nusb : 0\nwifi : 2\n",
			"/proc/capability/ethernetmac": "IfName   Speed    Duplex   AutoNeg PhyMnf Port PhyType  PhyRateMsk\n" +
				"eth0     2500Mbps   full   1       ZTE     5       1    0\n" +
				"eth1     2500Mbps   full   1       ZTE     4       1    0\n" +
				"eth2     1000Mbps full     1       ZTE     1       0    0\n" +
				"eth3     1000Mbps full     1       ZTE     2       0    0\n" +
				"wan_lport: 0\n",
			"/sys/class/net/eth0/carrier": "0\n",
			"/sys/class/net/eth1/carrier": "1\n",
			"/sys/class/net/eth2/carrier": "0\n",
			"/sys/class/net/eth3/carrier": "0\n",
			"/proc/tempsensor":            "power:on\nvoltage:882 (mV)\ntemper value: 43\n",
		},
		stats: map[string]bool{
			"/sbin/iw": true,
		},
	}

	p := Probe(context.Background(), fs, nil)
	if p.BoardType != "E3710P" || p.CPUName != "ZX279133" || p.CPUCores != 2 || p.RAMMB != 512 || p.FlashMB != 128 {
		t.Fatalf("SR7110 identity mismatch: %+v", p)
	}
	if p.Tier != TierStandard {
		t.Fatalf("SR7110 tier = %q, want standard", p.Tier)
	}
	if p.Limits != LimitsForTier(TierStandard) {
		t.Fatalf("SR7110 limits = %+v, want %+v", p.Limits, LimitsForTier(TierStandard))
	}
	if p.ConntrackMax != 20000 || p.FFEMaxFlows != 40000 {
		t.Fatalf("SR7110 conntrack/ffe mismatch: %d / %d", p.ConntrackMax, p.FFEMaxFlows)
	}
	if p.WiFiVendor != "mediatek" || p.HasMLO || p.USB.Present {
		t.Fatalf("unexpected SR7110 peripherals: wifi=%s mlo=%v usb=%+v", p.WiFiVendor, p.HasMLO, p.USB)
	}
	if !p.HasCapability(Cap25G) || !p.HasCapability(CapWiFiMediaTek) {
		t.Fatalf("SR7110 missing expected 25g/wifi_mediatek caps: %v", p.Capabilities)
	}
	if p.HasCapability(CapUSB) || p.HasCapability(CapProRAM) || p.HasCapability(CapMLO) {
		t.Fatalf("SR7110 should not advertise usb/pro_ram/mlo caps: %v", p.Capabilities)
	}
	wantPorts := []EthPort{
		{Name: "eth0", MaxSpeedMbps: 2500, Role: "wan", LinkUp: false},
		{Name: "eth1", MaxSpeedMbps: 2500, Role: "lan", LinkUp: true},
		{Name: "eth2", MaxSpeedMbps: 1000, Role: "lan", LinkUp: false},
		{Name: "eth3", MaxSpeedMbps: 1000, Role: "lan", LinkUp: false},
	}
	if len(p.Ports) != len(wantPorts) {
		t.Fatalf("SR7110 port count = %d, want %d: %+v", len(p.Ports), len(wantPorts), p.Ports)
	}
	for i, want := range wantPorts {
		if p.Ports[i] != want {
			t.Fatalf("SR7110 port[%d] = %+v, want %+v", i, p.Ports[i], want)
		}
	}
}

func TestProbeSR7410ProTier(t *testing.T) {
	fs := &fakeFS{
		files: map[string]string{
			"/proc/capability/boardtype":               "type       : SR7410\ncpuname    : ZX279133\ncpuprocess : 2\ntotalram   : 1024M\nflashsize  : 256M\n",
			"/proc/meminfo":                            "MemTotal:         679284 kB\nMemAvailable:     398000 kB\n",
			"/proc/sys/net/netfilter/nf_conntrack_max": "60000\n",
			"/proc/zte/sys/ffe/ffeinfo":                "version:3.6.6\nmax flow:120000\n",
			"/proc/capability/portinfo":                "wan : 16\nlan : 3\nusb : 1\nwifi : 2\n",
			"/proc/capability/ethernetmac": "IfName Speed Duplex\n" +
				"eth0 2500Mbps full\neth1 2500Mbps full\neth2 1000Mbps full\neth3 1000Mbps full\neth4 1000Mbps full\nwan_lport: 0\n",
			"/sys/class/net/eth0/carrier": "1\n",
			"/sys/class/net/eth1/carrier": "0\n",
		},
		stats: map[string]bool{
			"/sbin/apstats":       true,
			"/sbin/wlanconfig":    true,
			"/sbin/iw":            true,
			"/sys/class/net/mld0": true,
		},
		dirs: map[string][]string{
			"/sys/bus/usb/devices": {"usb1", "usb2", "1-0:1.0", "2-0:1.0", "2-1", "2-1:1.0"},
		},
	}
	cmd := fakeCmd{out: map[string]string{
		"sendcmd 1 DB p SambaCfg": `<Tbl name="SambaCfg"><Row No="0"><DM name="EnableSmb" val="1"/><DM name="NetbiosName" val="Sambashare-ZTE"/></Row></Tbl>`,
	}}

	p := Probe(context.Background(), fs, cmd)
	if p.Tier != TierPro {
		t.Fatalf("SR7410 tier = %q, want pro", p.Tier)
	}
	if p.Limits.CoreMemoryLimitMB != 256 || p.Limits.GoMemoryLimitMB != 128 || p.Limits.PluginMemoryCapMB != 96 || p.Limits.DNSCacheCeiling != 24576 || p.Limits.MaxSnapshots != 10 || p.Limits.AdblockMaxRules != 1_500_000 || p.Limits.AdblockFlashBudget != 14<<20 {
		t.Fatalf("SR7410 limits mismatch: %+v", p.Limits)
	}
	// Auto & legacy 128/32 defaults scale up cleanly, while custom overrides stay respected.
	if p.EffectiveCoreMemoryMB(0) != 256 || p.EffectiveCoreMemoryMB(128) != 256 || p.EffectiveCoreMemoryMB(192) != 192 {
		t.Fatalf("unexpected effective core mem scaling")
	}
	if p.EffectivePluginMemoryCapMB(0) != 96 || p.EffectivePluginMemoryCapMB(32) != 96 || p.EffectivePluginMemoryCapMB(48) != 48 {
		t.Fatalf("unexpected effective plugin mem scaling")
	}
	if p.ConntrackMax != 60000 || p.FFEMaxFlows != 120000 {
		t.Fatalf("conntrack/ffe mismatch: %d / %d", p.ConntrackMax, p.FFEMaxFlows)
	}
	if p.WiFiVendor != "qualcomm" || !p.HasMLO {
		t.Fatalf("wifi mismatch: vendor=%s mlo=%v", p.WiFiVendor, p.HasMLO)
	}
	if !p.USB.Present || p.USB.Ports != 1 || p.USB.ConnectedDevices != 1 || !p.USB.SambaEnabled || p.USB.NetbiosName != "Sambashare-ZTE" {
		t.Fatalf("USB mismatch: %+v", p.USB)
	}
	for _, wantCap := range []string{CapProRAM, Cap25G, CapUSB, CapMLO, CapWiFiQualcomm} {
		if !p.HasCapability(wantCap) {
			t.Errorf("SR7410 missing expected capability %q (have %v)", wantCap, p.Capabilities)
		}
	}
	if len(p.Ports) != 5 || p.Ports[0].MaxSpeedMbps != 2500 || p.Ports[1].MaxSpeedMbps != 2500 || p.Ports[4].MaxSpeedMbps != 1000 {
		t.Fatalf("SR7410 ports mismatch: %+v", p.Ports)
	}
}

func TestSwitchWANRequiresUnambiguousRole(t *testing.T) {
	const rows = "eth0 2500Mbps full\neth1 2500Mbps full\n"
	for _, mapping := range []string{"", "wan_lport: invalid\n", "wan_lport: -1\n", "wan_lport: 3\n", "wan_lport: 1\nwan_lport: 0\n"} {
		if _, ok := parseEthernetMac([]byte(rows + mapping)); ok {
			t.Errorf("unexpected switch mapping for %q", mapping)
		}
	}
	if ports, ok := parseEthernetMac([]byte(rows + "wan_lport: 1\n")); !ok || ports[1].Role != "wan" || ports[0].Role != "lan" {
		t.Fatalf("remapped WAN: %+v", ports)
	}
}

func TestProbeSR7420ProPorts(t *testing.T) {
	fs := &fakeFS{
		files: map[string]string{
			"/proc/capability/boardtype": "type: SR7420\ncpuname: ZX279133\ncpuprocess: 2\ntotalram: 1024M\nflashsize: 256M\n",
			"/proc/meminfo":              "MemTotal: 679284 kB\n",
			"/proc/capability/ethernetmac": "IfName Speed Duplex\n" +
				"eth0 2500Mbps full\neth1 2500Mbps full\neth2 2500Mbps full\neth3 2500Mbps full\neth4 10000Mbps full\nwan_lport: 0\n",
			"/sys/class/net/eth4/carrier": "0\n",
		},
		stats: map[string]bool{"/sbin/apstats": true, "/sbin/wlanconfig": true, "/sys/class/net/mld0": true},
	}
	p := Probe(context.Background(), fs, nil)
	if !p.ExplicitWANPort || p.BoardType != "SR7420" || p.Tier != TierPro || p.WiFiVendor != "qualcomm" || !p.HasMLO {
		t.Fatalf("unexpected Max hardware profile: %+v", p)
	}
	if len(p.Ports) != 5 {
		t.Fatalf("Max ports: %+v", p.Ports)
	}
	for i, want := range []int{2500, 2500, 2500, 2500, 10000} {
		if p.Ports[i].MaxSpeedMbps != want {
			t.Errorf("Max port %d: got %d Mbps, want %d", i, p.Ports[i].MaxSpeedMbps, want)
		}
	}
	if p.Ports[4].LinkUp {
		t.Error("the 10 GbE port's maximum speed is not evidence of a live link")
	}
}

func TestRefreshSR7420WANRole(t *testing.T) {
	const brif = "/sys/class/net/br0/brif"
	const ports = "eth0 2500M\neth1 2500M\neth2 2500M\neth3 2500M\neth4 10G\n"
	f := &fakeFS{
		files: map[string]string{
			"/proc/capability/boardtype":   "type: SR7420\n",
			"/proc/capability/ethernetmac": ports + "wan_lport: 0\n",
		},
		dirs:  map[string][]string{brif: {"wlan0", "eth1", "eth2", "eth3", "eth4"}},
		stats: map[string]bool{"/sys/class/net/eth0": true, "/sys/class/net/eth4": true},
	}
	ctx := context.Background()
	p := Probe(ctx, f, nil)
	if !p.EnableLiveWAN(f, "br0", "") {
		t.Fatal("expected live port roles")
	}
	if len(p.Ports) != 5 || p.Ports[0].Role != "wan" || p.Ports[4].Role != "lan" {
		t.Fatalf("factory layout: %+v", p.Ports)
	}
	f.dirs[brif] = []string{"eth3", "wlan4", "eth0", "eth1", "eth2"}
	RefreshDynamic(ctx, &p, f, nil)
	if p.Ports[0].Role != "lan" || p.Ports[4].Role != "wan" || p.Ports[4].MaxSpeedMbps != 10000 || p.Ports[4].LinkUp {
		t.Fatalf("unplugged SFP+ WAN: %+v", p.Ports)
	}
	f.dirs[brif] = append(f.dirs[brif], "eth4")
	RefreshDynamic(ctx, &p, f, nil)
	for _, port := range p.Ports {
		if port.Role != "lan" {
			t.Fatalf("bridged port still marked as WAN in AP mode: %+v", p.Ports)
		}
	}
	f.dirs[brif] = []string{"eth1", "eth2", "eth3", "eth4"}
	RefreshDynamic(ctx, &p, f, nil)
	if p.Ports[0].Role != "wan" || p.Ports[4].Role != "lan" {
		t.Fatalf("return to routed mode: %+v", p.Ports)
	}
}

func TestBridgePortScope(t *testing.T) {
	const ports = "eth0 2500M\neth1 2500M\neth2 2500M\neth3 2500M\neth4 10G\n"
	for _, tc := range []struct{ board, rows string }{
		{"SR7100", ports + "wan_lport: 0\n"},
		{"SR7410", ports + "wan_lport: 0\n"},
		{"SR7420", ports},
		{"SR7420", ports + "wan_lport: 0\nwan_lport: 0\n"},
		{"SR7420", ports + "eth4 10G\nwan_lport: 0\n"},
		{"SR7420", "eth0 2500M\neth1 2500M\neth2 2500M\neth4 10G\nwan_lport: 0\n"},
	} {
		f := &fakeFS{
			files: map[string]string{"/proc/capability/boardtype": "type: " + tc.board, "/proc/capability/ethernetmac": tc.rows},
			dirs:  map[string][]string{"/sys/class/net/br0/brif": {"eth0", "eth1", "eth2", "eth3"}},
			stats: map[string]bool{"/sys/class/net/eth4": true},
		}
		if p := Probe(context.Background(), f, nil); p.EnableLiveWAN(f, "br0", "") || p.Ports[0].Role != "wan" {
			t.Fatalf("unverified inventory changed: %+v", p.Ports)
		}
	}
}

func TestProbeSR1010WiredOnly5x25GAndUSB3(t *testing.T) {
	fs := &fakeFS{
		files: map[string]string{
			"/proc/capability/boardtype": "type       : SR1010\n" +
				"flag       : 1\n" +
				"vid        : 23\n" +
				"cpuname    : ZX279133\n" +
				"cpumanu    : ZTE\n" +
				"cpuprocess : 2\n" +
				"cpufrequen : 1000MHZ\n" +
				"totalram   : 512M\n" +
				"rammanu    : Winbond\n" +
				"flashsize  : 128M\n",
			"/proc/meminfo": "MemTotal:         456972 kB\nMemAvailable:     290000 kB\n",
			"/proc/sys/net/netfilter/nf_conntrack_max": "20000\n",
			"/proc/zte/sys/ffe/ffeinfo":                "version:3.6.6\nenable:1\nmax flow:40000\nnpuinfo:\nenable:1\n",
			"/proc/capability/portinfo":                "wan : 1\nlan : 4\nusb : 1\nwifi : 2\n",
			"/proc/capability/ethernetmac": "IfName Speed Duplex\n" +
				"eth0 2500Mbps full\n" +
				"eth1 2500Mbps full\n" +
				"eth2 2500Mbps full\n" +
				"eth3 2500Mbps full\n" +
				"eth4 2500Mbps full\n" +
				"wan_lport: 0\n",
			"/proc/modules":               "usbcore 123456 1 xhci_hcd, Live 0x00000000\n",
			"/sys/class/net/eth0/carrier": "1\n",
			"/sys/class/net/eth1/carrier": "1\n",
			"/sys/class/net/eth2/carrier": "0\n",
			"/sys/class/net/eth3/carrier": "0\n",
			"/sys/class/net/eth4/carrier": "0\n",
		},
		dirs: map[string][]string{
			"/sys/class/ieee80211": {},
			"/sys/bus/usb/devices": {"usb1", "usb2", "1-0:1.0", "2-0:1.0"},
		},
	}

	p := Probe(context.Background(), fs, nil)
	if p.BoardType != "SR1010" || p.CPUName != "ZX279133" || p.CPUCores != 2 || p.RAMMB != 512 || p.FlashMB != 128 {
		t.Fatalf("SR1010 identity mismatch: %+v", p)
	}
	if p.Tier != TierStandard {
		t.Fatalf("SR1010 tier = %q, want standard", p.Tier)
	}
	if p.Limits != LimitsForTier(TierStandard) {
		t.Fatalf("SR1010 limits = %+v, want %+v", p.Limits, LimitsForTier(TierStandard))
	}
	if p.FFEMaxFlows != 40000 {
		t.Fatalf("SR1010 FFEMaxFlows = %d, want 40000", p.FFEMaxFlows)
	}
	if p.WiFiVendor != "generic" || p.HasMLO {
		t.Fatalf("SR1010 wired-only wifi mismatch: vendor=%q mlo=%v", p.WiFiVendor, p.HasMLO)
	}
	if !p.USB.Present || p.USB.Ports != 1 || p.USB.ConnectedDevices != 0 {
		t.Fatalf("SR1010 USB mismatch: %+v", p.USB)
	}
	wantPorts := []EthPort{
		{Name: "eth0", MaxSpeedMbps: 2500, Role: "wan", LinkUp: true},
		{Name: "eth1", MaxSpeedMbps: 2500, Role: "lan", LinkUp: true},
		{Name: "eth2", MaxSpeedMbps: 2500, Role: "lan", LinkUp: false},
		{Name: "eth3", MaxSpeedMbps: 2500, Role: "lan", LinkUp: false},
		{Name: "eth4", MaxSpeedMbps: 2500, Role: "lan", LinkUp: false},
	}
	if len(p.Ports) != len(wantPorts) {
		t.Fatalf("SR1010 port count = %d, want %d: %+v", len(p.Ports), len(wantPorts), p.Ports)
	}
	for i, want := range wantPorts {
		if p.Ports[i] != want {
			t.Fatalf("SR1010 port[%d] = %+v, want %+v", i, p.Ports[i], want)
		}
	}
	if !p.HasCapability(Cap25G) || !p.HasCapability(CapUSB) {
		t.Fatalf("SR1010 missing expected 25g/usb caps: %v", p.Capabilities)
	}
	for _, forbidden := range []string{CapWiFiQualcomm, CapWiFiMediaTek, CapMLO, CapProRAM} {
		if p.HasCapability(forbidden) {
			t.Fatalf("SR1010 should not advertise %q capability: %v", forbidden, p.Capabilities)
		}
	}
}

func TestClassifyTierFallbackWithoutBoardType(t *testing.T) {
	if got := ClassifyTier(0, 413<<20); got != TierStandard {
		t.Fatalf("413 MiB MemTotal = %q, want standard", got)
	}
	if got := ClassifyTier(0, 663<<20); got != TierPro {
		t.Fatalf("663 MiB MemTotal = %q, want pro", got)
	}
	if got := ClassifyTier(0, 1500<<20); got != TierUltra {
		t.Fatalf("1500 MiB MemTotal = %q, want ultra", got)
	}
	// Per-tier plugin memory safety ceilings protect 512 MiB routers from oversized configs.
	std := Profile{Tier: TierStandard}
	if got := std.EffectivePluginMemoryCapMB(128); got != 64 {
		t.Fatalf("standard EffectivePluginMemoryCapMB(128) = %d, want 64", got)
	}
	pro := Profile{Tier: TierPro}
	if got := pro.EffectivePluginMemoryCapMB(200); got != 128 {
		t.Fatalf("pro EffectivePluginMemoryCapMB(200) = %d, want 128", got)
	}
	// Gigabit boardtype suffix & bounded Samba XML parsing.
	if got := parseMegabytes("2G"); got != 2048 {
		t.Fatalf("parseMegabytes(2G) = %d, want 2048", got)
	}
	if en, nb := parseSambaCfg([]byte(`<DM name='EnableSmb'/><DM name='NetbiosName' val='ZTE-Box'/>`)); en || nb != "ZTE-Box" {
		t.Fatalf("parseSambaCfg leaked val across tags: en=%v nb=%q", en, nb)
	}
}

func TestCoreMemoryCeilingsPartialLimitsMLD1AndProRAMFloor(t *testing.T) {
	// Per-tier upper safety ceilings for EffectiveCoreMemoryMB.
	if got := (Profile{Tier: TierStandard}).EffectiveCoreMemoryMB(512); got != 192 {
		t.Fatalf("standard EffectiveCoreMemoryMB(512) = %d, want 192", got)
	}
	if got := (Profile{Tier: TierPro}).EffectiveCoreMemoryMB(512); got != 384 {
		t.Fatalf("pro EffectiveCoreMemoryMB(512) = %d, want 384", got)
	}
	if got := (Profile{Tier: TierUltra}).EffectiveCoreMemoryMB(1024); got != 768 {
		t.Fatalf("ultra EffectiveCoreMemoryMB(1024) = %d, want 768", got)
	}
	// Partial TierLimits must fill zero-valued fields from tier defaults.
	partial := Profile{Tier: TierPro, Limits: TierLimits{CoreMemoryLimitMB: 300}}
	eff := partial.EffectiveLimits()
	if eff.CoreMemoryLimitMB != 300 || eff.DNSCacheCeiling != 24576 || eff.AdblockMaxRules != 1_500_000 {
		t.Fatalf("partial effectiveLimits did not fill zero fields: %+v", eff)
	}
	// Without boardtype, 663 MiB MemTotal classifies as TierPro and sets RAMMB >= 768 + mld1 MLO detection.
	fs := &fakeFS{
		files: map[string]string{
			"/proc/meminfo": "MemTotal: 678912 kB\n",
		},
		stats: map[string]bool{
			"/sys/class/net/mld1": true,
		},
	}
	p := Probe(context.Background(), fs, nil)
	if p.Tier != TierPro || p.RAMMB < 768 || !p.HasMLO || !p.HasCapability(CapProRAM) || !p.HasCapability(CapMLO) {
		t.Fatalf("Pro fallback without boardtype / mld1 failed: %+v", p)
	}
}

func TestProbeCPUCoresFallbackWithoutBoardType(t *testing.T) {
	t.Run("sysfs_online_without_boardtype", func(t *testing.T) {
		fs := &fakeFS{
			files: map[string]string{
				"/sys/devices/system/cpu/online": "0-3\n",
				"/proc/cpuinfo":                  "processor\t: 0\nprocessor\t: 1\n",
			},
		}
		p := Probe(context.Background(), fs, nil)
		if p.CPUCores != 4 {
			t.Fatalf("CPUCores = %d, want 4 from /sys/devices/system/cpu/online", p.CPUCores)
		}
	})

	t.Run("boardtype_missing_cpuprocess_uses_sysfs", func(t *testing.T) {
		fs := &fakeFS{
			files: map[string]string{
				"/proc/capability/boardtype":     "type : CUSTOM\ntotalram : 512M\n",
				"/sys/devices/system/cpu/online": "0,2-3\n",
			},
		}
		p := Probe(context.Background(), fs, nil)
		if p.CPUCores != 3 {
			t.Fatalf("CPUCores = %d, want 3 from /sys/devices/system/cpu/online", p.CPUCores)
		}
	})

	t.Run("boardtype_oversized_cpuprocess_falls_back_to_sysfs", func(t *testing.T) {
		fs := &fakeFS{
			files: map[string]string{
				"/proc/capability/boardtype":     "type : CUSTOM\ncpuprocess : 9999\ntotalram : 512M\n",
				"/sys/devices/system/cpu/online": "0-1\n",
			},
		}
		p := Probe(context.Background(), fs, nil)
		if p.CPUCores != 2 {
			t.Fatalf("CPUCores = %d, want 2 after rejecting oversized cpuprocess", p.CPUCores)
		}
	})

	t.Run("proc_cpuinfo_fallback_when_sysfs_missing_or_malformed", func(t *testing.T) {
		fs := &fakeFS{
			files: map[string]string{
				"/sys/devices/system/cpu/online": "bad-range\n",
				"/proc/cpuinfo": "Processor\t: ARMv7 Processor rev 4 (v7l)\n" +
					"processor\t: 0\nBogoMIPS\t: 48.00\n\n" +
					"processor\t: 1\nBogoMIPS\t: 48.00\n\n" +
					"processor\t: 2\nBogoMIPS\t: 48.00\n",
			},
		}
		p := Probe(context.Background(), fs, nil)
		if p.CPUCores != 3 {
			t.Fatalf("CPUCores = %d, want 3 from /proc/cpuinfo", p.CPUCores)
		}
	})

	t.Run("boardtype_cpuprocess_takes_precedence", func(t *testing.T) {
		fs := &fakeFS{
			files: map[string]string{
				"/proc/capability/boardtype":     "type : SR7100\ncpuprocess : 2\n",
				"/sys/devices/system/cpu/online": "0-3\n",
			},
		}
		p := Probe(context.Background(), fs, nil)
		if p.CPUCores != 2 {
			t.Fatalf("CPUCores = %d, want 2 from boardtype", p.CPUCores)
		}
	})

	t.Run("runtime_numcpu_final_fallback", func(t *testing.T) {
		fs := &fakeFS{files: map[string]string{}}
		p := Probe(context.Background(), fs, nil)
		if p.CPUCores != runtime.NumCPU() {
			t.Fatalf("CPUCores = %d, want runtime.NumCPU()=%d", p.CPUCores, runtime.NumCPU())
		}
	})
}

func TestProbeAESCEFeature(t *testing.T) {
	t.Run("sr7011_zx279129_has_aes_ce", func(t *testing.T) {
		fs := &fakeFS{
			files: map[string]string{
				"/proc/capability/boardtype": "type : SR7011\ncpuname : ZX279129\ntotalram : 256M\n",
				"/proc/meminfo":              "MemTotal: 215040 kB\n",
				"/proc/cpuinfo": "processor\t: 0\n" +
					"Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32\n" +
					"CPU implementer\t: 0x41\n",
			},
		}
		p := Probe(context.Background(), fs, nil)
		if !p.HasAESCE || !p.HasCapability(CapAESCE) {
			t.Fatalf("expected HasAESCE=true and aes_ce cap on ZX279129: has=%v caps=%v", p.HasAESCE, p.Capabilities)
		}
	})

	t.Run("zx279133_without_whole_word_aes_is_false", func(t *testing.T) {
		fs := &fakeFS{
			files: map[string]string{
				"/proc/capability/boardtype": "type : SR7100\ncpuname : ZX279133\ntotalram : 512M\n",
				"/proc/meminfo":              "MemTotal: 422640 kB\n",
				"/proc/cpuinfo": "processor\t: 0\n" +
					"model name\t: fake aes core\n" +
					"Features\t: fp asimd evtstrm crc32 aesni_fake\n",
			},
		}
		p := Probe(context.Background(), fs, nil)
		if p.HasAESCE || p.HasCapability(CapAESCE) {
			t.Fatalf("expected HasAESCE=false without whole-word aes feature: has=%v caps=%v", p.HasAESCE, p.Capabilities)
		}
	})
}

func TestResolveIWOrder(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/iw"
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	fs := &fakeFS{stats: map[string]bool{path: true, "/sbin/iw": true, "/usr/sbin/iw": true}}
	for _, want := range []string{"/sbin/iw", "/usr/sbin/iw", path, ""} {
		if got := ResolveIW(fs); got != want {
			t.Fatalf("iw = %q, want %q", got, want)
		}
		if want != "" && detectWiFiVendor(fs) != "mediatek" {
			t.Fatal("iw missed", want)
		}
		delete(fs.stats, want)
	}
}

func TestProbeSysfsPortFallbackAndFlexibleSpeedFormats(t *testing.T) {
	t.Run("sysfs_fallback_when_ethernetmac_absent", func(t *testing.T) {
		fs := &fakeFS{
			files: map[string]string{
				"/proc/capability/boardtype":  "type : SR7011\ncpuname : ZX279129\ntotalram : 256M\n",
				"/proc/meminfo":               "MemTotal: 215040 kB\n",
				"/sys/class/net/eth0/carrier": "1\n",
				"/sys/class/net/eth0/speed":   "2500\n",
				"/sys/class/net/eth1/carrier": "0\n",
				"/sys/class/net/eth1/speed":   "-1\n",
				"/sys/class/net/eth2/carrier": "1\n",
			},
			dirs: map[string][]string{
				"/sys/class/net": {"lo", "br0", "eth0", "eth0.1", "eth2", "eth1", "wlan0"},
			},
		}
		p := Probe(context.Background(), fs, nil)
		want := []EthPort{
			{Name: "eth0", MaxSpeedMbps: 2500, Role: "wan", LinkUp: true},
			{Name: "eth1", MaxSpeedMbps: 0, Role: "lan", LinkUp: false},
			{Name: "eth2", MaxSpeedMbps: 0, Role: "lan", LinkUp: true},
		}
		if len(p.Ports) != len(want) {
			t.Fatalf("sysfs fallback ports = %+v, want %+v", p.Ports, want)
		}
		for i := range want {
			if p.Ports[i] != want[i] {
				t.Fatalf("port[%d] = %+v, want %+v", i, p.Ports[i], want[i])
			}
		}
		if !p.HasCapability(Cap25G) {
			t.Fatalf("expected 25g cap from sysfs speed 2500: %v", p.Capabilities)
		}
		// RefreshDynamic populates speed once a previously unknown-speed port links up.
		fs.files["/sys/class/net/eth1/carrier"] = "1\n"
		fs.files["/sys/class/net/eth1/speed"] = "1000\n"
		RefreshDynamic(context.Background(), &p, fs, nil)
		if !p.Ports[1].LinkUp || p.Ports[1].MaxSpeedMbps != 1000 {
			t.Fatalf("RefreshDynamic did not pick up eth1 speed: %+v", p.Ports[1])
		}
	})

	t.Run("ethernetmac_gigabit_shorthand_speeds", func(t *testing.T) {
		ports, _ := parseEthernetMac([]byte("IfName Speed Duplex\neth0 2.5G full\neth1 1Gbps full\neth2 1000M full\nwan_lport: 0\n"))
		want := []int{2500, 1000, 1000}
		if len(ports) != len(want) {
			t.Fatalf("parsed ports = %+v", ports)
		}
		for i, w := range want {
			if ports[i].MaxSpeedMbps != w {
				t.Fatalf("port[%d].MaxSpeedMbps = %d, want %d", i, ports[i].MaxSpeedMbps, w)
			}
		}
	})
}

func TestDetectBridgeWANPortAndApply(t *testing.T) {
	basePorts := func() []EthPort {
		return []EthPort{
			{Name: "eth0", MaxSpeedMbps: 2500, Role: "wan"},
			{Name: "eth1", MaxSpeedMbps: 2500, Role: "lan"},
			{Name: "eth2", MaxSpeedMbps: 1000, Role: "lan"},
			{Name: "eth3", MaxSpeedMbps: 1000, Role: "lan"},
			{Name: "eth4", MaxSpeedMbps: 1000, Role: "lan"},
		}
	}

	t.Run("sr7410_blind_mate_eth4_auto_detected", func(t *testing.T) {
		fs := &fakeFS{dirs: map[string][]string{
			"/sys/class/net/br0/brif": {"eth0", "eth1", "eth2", "eth3", "wlan0", "wlan4"},
		}}
		ports := basePorts()
		got, ok := DetectBridgeWANPort(fs, "br0", ports)
		if !ok || got != "eth4" {
			t.Fatalf("DetectBridgeWANPort = (%q, %v), want (eth4, true)", got, ok)
		}
		if !ApplyWANPort(ports, got) {
			t.Fatal("ApplyWANPort(eth4) returned false")
		}
		if WANPortName(ports) != "eth4" || ports[0].Role != "lan" || ports[4].Role != "wan" {
			t.Fatalf("updated ports = %+v", ports)
		}
	})

	t.Run("standard_eth0_wan_unchanged", func(t *testing.T) {
		fs := &fakeFS{dirs: map[string][]string{
			"/sys/class/net/br0/brif": {"eth1", "eth2", "eth3", "eth4"},
		}}
		got, ok := DetectBridgeWANPort(fs, "", basePorts())
		if !ok || got != "eth0" {
			t.Fatalf("DetectBridgeWANPort = (%q, %v), want (eth0, true)", got, ok)
		}
	})

	t.Run("ambiguous_or_unavailable_brif_declines_remap", func(t *testing.T) {
		cases := []struct {
			name string
			dirs map[string][]string
		}{
			{"missing_brif", nil},
			{"empty_brif", map[string][]string{"/sys/class/net/br0/brif": {}}},
			{"bridge_ap_mode_all_in_br0", map[string][]string{"/sys/class/net/br0/brif": {"eth0", "eth1", "eth2", "eth3", "eth4"}}},
			{"dual_wan_or_iptv_two_outside", map[string][]string{"/sys/class/net/br0/brif": {"eth1", "eth2", "eth3"}}},
			{"no_eth_slaves_in_brif", map[string][]string{"/sys/class/net/br0/brif": {"wlan0", "wlan4"}}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if got, ok := DetectBridgeWANPort(&fakeFS{dirs: tc.dirs}, "br0", basePorts()); ok || got != "" {
					t.Fatalf("%s: got (%q, %v), want (\"\", false)", tc.name, got, ok)
				}
			})
		}
	})

	t.Run("apply_rejects_unmapped_or_invalid_port", func(t *testing.T) {
		ports := basePorts()
		for _, bad := range []string{"", "eth5", "eth9", "wlan0", "ppp0"} {
			if ApplyWANPort(ports, bad) {
				t.Fatalf("ApplyWANPort(%q) unexpectedly succeeded", bad)
			}
		}
		if WANPortName(ports) != "eth0" {
			t.Fatalf("failed ApplyWANPort mutated ports: %+v", ports)
		}
	})
}

func sr7410SilkPorts() []EthPort {
	return []EthPort{
		{Name: "eth0", MaxSpeedMbps: 2500, Role: "wan"},
		{Name: "eth1", MaxSpeedMbps: 2500, Role: "lan"},
		{Name: "eth2", MaxSpeedMbps: 1000, Role: "lan"},
		{Name: "eth3", MaxSpeedMbps: 1000, Role: "lan"},
		{Name: "eth4", MaxSpeedMbps: 1000, Role: "lan"},
	}
}

func TestParseDeviceSummaryPorts(t *testing.T) {
	raw := `<Tbl name="DevInfo"><Row No="0"><DM name="DeviceSummary" val="E-1-LAN4,E-1-LAN3,E-1-LAN2,E-2.5-LAN1,W-2.5-WAN"/></Row></Tbl>`
	got := ParseDeviceSummaryPorts([]byte(raw))
	if len(got) != 5 || got[0] != "E-1-LAN4" || got[3] != "E-2.5-LAN1" || got[4] != "W-2.5-WAN" {
		t.Fatalf("DeviceSummary tokens = %v", got)
	}
	rev := `<Tbl name="DevInfo"><Row No="0"><DM val="E-1-LAN4,E-1-LAN3,E-1-LAN2,E-2.5-LAN1,W-2.5-WAN" name="DeviceSummary"/></Row></Tbl>`
	if gotRev := ParseDeviceSummaryPorts([]byte(rev)); len(gotRev) != 5 || gotRev[4] != "W-2.5-WAN" {
		t.Fatalf("reversed-attr DeviceSummary tokens = %v", gotRev)
	}
	for _, bad := range []string{"", `<DM name="ModelName" val="ZXSLC SR7410"/>`, `<DM name="DeviceSummary" val=""/>`} {
		if g := ParseDeviceSummaryPorts([]byte(bad)); len(g) != 0 {
			t.Fatalf("unexpected tokens for %q: %v", bad, g)
		}
	}
}

func TestApplyPortSilkMapsStockSilkscreenToPorts(t *testing.T) {
	ports := sr7410SilkPorts()
	raw := []byte(`<DM name="DeviceSummary" val="E-1-LAN4,E-1-LAN3,E-1-LAN2,E-2.5-LAN1,W-2.5-WAN"/>`)
	if !ApplyPortSilk(ports, raw, "eth0") {
		t.Fatal("ApplyPortSilk rejected the SR7410 layout")
	}
	want := map[string]string{
		"eth0": "W-2.5-WAN",
		"eth1": "E-2.5-LAN1",
		"eth2": "E-1-LAN2",
		"eth3": "E-1-LAN3",
		"eth4": "E-1-LAN4",
	}
	for _, p := range ports {
		if p.PortSummary != want[p.Name] {
			t.Fatalf("port %s silk = %q, want %q", p.Name, p.PortSummary, want[p.Name])
		}
	}
	m := PortSilkMap(ports)
	if len(m) != 5 || m["eth0"] != "W-2.5-WAN" {
		t.Fatalf("PortSilkMap = %v", m)
	}
}

func TestApplyPortSilkFailsClosedOnSpeedOrLayoutMismatch(t *testing.T) {
	// Rated speed must agree: declaring eth1 at 1G with a 2.5G LAN1 token fails.
	ports := sr7410SilkPorts()
	ports[1].MaxSpeedMbps = 1000
	if ApplyPortSilk(ports, []byte(`<DM name="DeviceSummary" val="E-1-LAN4,E-1-LAN3,E-1-LAN2,E-2.5-LAN1,W-2.5-WAN"/>`), "eth0") {
		t.Fatal("speed mismatch must not be applied")
	}
	for _, p := range ports {
		if p.PortSummary != "" {
			t.Fatalf("failed apply leaked silk: %+v", p)
		}
	}
	// Token count must match the port count.
	ports = sr7410SilkPorts()
	if ApplyPortSilk(ports, []byte(`<DM name="DeviceSummary" val="W-2.5-WAN,E-2.5-LAN1"/>`), "eth0") {
		t.Fatal("short DeviceSummary must not be applied")
	}
	// Duplicate/missing WAN tokens or duplicate LAN indices are rejected.
	ports = sr7410SilkPorts()
	if ApplyPortSilk(ports, []byte(`<DM name="DeviceSummary" val="W-2.5-WAN,W-2.5-WAN,E-1-LAN1,E-1-LAN2,E-1-LAN3"/>`), "eth0") {
		t.Fatal("duplicate WAN token must not be applied")
	}
	ports = sr7410SilkPorts()
	if ApplyPortSilk(ports, []byte(`<DM name="DeviceSummary" val="W-2.5-WAN,E-2.5-LAN1,E-1-LAN2,E-1-LAN2,E-1-LAN4"/>`), "eth0") {
		t.Fatal("duplicate LAN index must not be applied")
	}
	// Unknown WAN port leaves every port unlabelled.
	ports = sr7410SilkPorts()
	if ApplyPortSilk(ports, []byte(`<DM name="DeviceSummary" val="E-1-LAN4,E-1-LAN3,E-1-LAN2,E-2.5-LAN1,W-2.5-WAN"/>`), "eth9") {
		t.Fatal("unmapped WAN port must not be applied")
	}
}

func TestLoadPortSilkReadsDevInfo(t *testing.T) {
	ports := sr7410SilkPorts()
	cmd := fakeCmd{out: map[string]string{
		"sendcmd 1 DB p DevInfo": `<Tbl name="DevInfo"><Row No="0"><DM name="DeviceSummary" val="E-1-LAN4,E-1-LAN3,E-1-LAN2,E-2.5-LAN1,W-2.5-WAN"/></Row></Tbl>`,
	}}
	if !LoadPortSilk(context.Background(), cmd, ports, "eth0") {
		t.Fatal("LoadPortSilk failed on a valid DevInfo row")
	}
	if ports[0].PortSummary != "W-2.5-WAN" || ports[4].PortSummary != "E-1-LAN4" {
		t.Fatalf("LoadPortSilk assigned %+v", ports)
	}
	// A firmware without DeviceSummary leaves ports untouched.
	ports2 := sr7410SilkPorts()
	cmd2 := fakeCmd{out: map[string]string{"sendcmd 1 DB p DevInfo": `<DM name="ModelName" val="ZXSLC SR7410"/>`}}
	if LoadPortSilk(context.Background(), cmd2, ports2, "eth0") {
		t.Fatal("missing DeviceSummary must not be applied")
	}
	if ports2[0].PortSummary != "" {
		t.Fatalf("unexpected silk without DeviceSummary: %+v", ports2[0])
	}
	if LoadPortSilk(context.Background(), nil, ports2, "eth0") {
		t.Fatal("nil runner must be a no-op")
	}
}
