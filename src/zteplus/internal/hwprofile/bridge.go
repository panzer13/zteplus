package hwprofile

import (
	"os"
	"slices"
	"strings"
)

// On SR7420 wan_lport describes the factory layout even after a WAN swap.
// Only a complete, explicitly mapped inventory can identify a port by exclusion.
var sr7420Ports = [...]string{"eth0", "eth1", "eth2", "eth3", "eth4"}

// EnableLiveWAN is called once at startup, after reading the user's port and
// bridge settings. Leave overrides and other layouts on the startup resolver.
func (p *Profile) EnableLiveWAN(fs FSReader, bridge, override string) bool {
	bridge = strings.TrimSpace(bridge)
	if strings.TrimSpace(override) != "" || (bridge != "" && bridge != "br0") {
		return false
	}
	if p.BoardType != "SR7420" || !p.ExplicitWANPort || len(p.Ports) != len(sr7420Ports) {
		return false
	}
	var seen uint16
	for _, port := range p.Ports {
		if n := slices.Index(sr7420Ports[:], port.Name); n >= 0 {
			seen |= 1 << n
		}
	}
	factoryWAN := WANPortName(p.Ports)
	if seen != 1<<len(sr7420Ports)-1 || factoryWAN == "" {
		return false
	}
	p.factoryWAN = factoryWAN
	p.refreshBridgePorts(fs)
	return true
}

// UsesBridgePorts reports whether the verified layout follows br0 live.
func (p Profile) UsesBridgePorts() bool { return p.factoryWAN != "" }

func (p *Profile) refreshBridgePorts(fs FSReader) {
	wan, lan := BridgePorts(fs)
	for i := range p.Ports {
		port := &p.Ports[i]
		switch {
		case port.Name == wan:
			port.Role = "wan"
		case lan&(1<<slices.Index(sr7420Ports[:], port.Name)) != 0:
			port.Role = "lan"
		default:
			port.Role = "unknown"
		}
	}
}

// SwitchProbePorts retains a valid target for the startup capability check
// even if all sockets are bridged or WAN selection is still in progress.
// Runtime accounting always consults the live bridge on these boards.
func (p Profile) SwitchProbePorts() []EthPort {
	if !p.UsesBridgePorts() || WANPortName(p.Ports) != "" {
		return p.Ports
	}
	ports := slices.Clone(p.Ports)
	ApplyWANPort(ports, p.factoryWAN)
	return ports
}

// BridgePorts returns the sole unbridged physical port and the bitmap of
// confirmed LAN members. An empty WAN forbids physical counter substitution.
func BridgePorts(fs FSReader) (wan string, lan uint16) {
	if fs == nil {
		fs = OSReader{}
	}
	entries, err := fs.ReadDir("/sys/class/net/br0/brif")
	if err != nil {
		return "", 0
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "eth") {
			continue
		}
		n := slices.Index(sr7420Ports[:], e.Name())
		if n < 0 || lan&(1<<n) != 0 {
			return "", 0
		}
		lan |= 1 << n
	}
	for i, name := range sr7420Ports {
		if lan&(1<<i) == 0 {
			if wan != "" {
				return "", lan // Multiple isolated ports, e.g. dual WAN.
			}
			wan = name
		}
	}
	if wan != "" {
		dir := "/sys/class/net/" + wan
		if _, err := fs.Stat(dir); err != nil {
			return "", lan // A missing device also has no master.
		}
		if _, err := fs.Stat(dir + "/master"); !os.IsNotExist(err) {
			return "", lan // Enslaved elsewhere, or changing during the read.
		}
	}
	return wan, lan
}
