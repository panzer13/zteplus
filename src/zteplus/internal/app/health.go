package app

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"zteplus/internal/model"
	"zteplus/internal/util"
)

const (
	healthWindow            = 15
	busyCPU                 = 70
	heavyMemoryFloor        = 96 << 20
	compactHeavyMemoryFloor = 18 << 20
	memoryLowFloor          = 32 << 20
	compactMemoryLowFloor   = 16 << 20
)

func (a *App) heavyMemoryFloor() uint64 {
	if a.compactTier() {
		return compactHeavyMemoryFloor
	}
	return heavyMemoryFloor
}

func (a *App) memoryLowFloor() uint64 {
	if a.compactTier() {
		return compactMemoryLowFloor
	}
	return memoryLowFloor
}

type healthMonitor struct {
	mu         sync.Mutex
	active     map[string]bool
	checked    int64
	overloaded bool
	compact    compactGate
}

func (h *healthMonitor) busy() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.overloaded || h.active["cpu_high"] || h.active["memory_low"]
}

func (h *healthMonitor) snapshot() (int64, []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	codes := make([]string, 0, len(h.active))
	for code := range h.active {
		codes = append(codes, code)
	}
	slices.Sort(codes)
	return h.checked, codes
}

func (a *App) condition(code, message string, bad bool) {
	h := &a.health
	h.mu.Lock()
	if h.active == nil {
		h.active = make(map[string]bool)
	}
	changed := bad != h.active[code]
	if bad {
		h.active[code] = true
	} else {
		delete(h.active, code)
	}
	h.mu.Unlock()
	if !changed {
		return
	}
	switch code {
	case "dns_down":
		if bad {
			a.queueTrigger(code)
			a.publishHealthAlertEvent(code, message)
		} else {
			a.queueTrigger("dns_recovered")
		}
	case "dns_upstream_failed":
		if bad {
			a.publishHealthAlertEvent(code, message)
		}
	case "cpu_high", "memory_low", "plugin_low_space":
		if bad {
			a.queueTrigger(code)
			a.publishHealthAlertEvent(code, message)
		}
	}
	level := "warn"
	if !bad {
		code += "_recovered"
		message = "已恢复 · " + message
		level = "info"
	}
	a.raiseAlert(model.Alert{Code: code, Level: level, Message: message})
}

func (a *App) inspectHealth() {
	c := a.store.Get()
	window := a.Live(healthWindow)
	if len(window) == healthWindow {
		var cpu float64
		lowFloor := a.memoryLowFloor()
		low := true
		for _, s := range window {
			cpu += s.CPUPercent
			low = low && s.MemAvailable > 0 && s.MemAvailable < lowFloor
		}
		available := window[len(window)-1].MemAvailable
		a.health.mu.Lock()
		a.health.overloaded = cpu > busyCPU*healthWindow || (available > 0 && available < a.heavyMemoryFloor())
		a.health.mu.Unlock()
		a.condition("cpu_high", "30 秒平均 CPU 占用超过 85%", cpu > 85*healthWindow)
		a.condition("memory_low", fmt.Sprintf("可用内存持续低于 %d MiB", lowFloor>>20), low)
	}
	if free, err := util.FreeSpace(c.Plugins.Dir); err == nil {
		a.condition("plugin_low_space", "扩展存储区可用空间过低", free < c.Plugins.FlashFloorBytes)
	}
	needed := a.localDNSNeeded(c)
	paused := a.safeMode.Load()
	running := a.dns.Running()
	a.checkLocalDNS(needed, paused, running)
	samples, failed, _ := a.dns.RecentOutcomes()
	state := dnsState(needed, paused, running, samples, failed)
	// Expiring failures alone are not evidence of recovery.
	if running && (state == "failed" || samples > failed) {
		a.condition("dns_upstream_failed", "本地 DNS 上游解析持续失败，请检查 DNS 上游或外网连接", state == "failed")
	}
	for _, kind := range feedKinds {
		f := a.feedByKind(kind)
		f.statusMu.RLock()
		bad := f.status.Error != ""
		f.statusMu.RUnlock()
		a.condition(kind+"_feed_error", "过滤列表更新失败", bad)
	}
	if clock := a.clockStatus(); clock.Suspect {
		a.condition("clock_unsynced", clockUnsyncedMessage, true)
	} else {
		a.condition("clock_unsynced", clockUnsyncedMessage, false)
	}
	a.trimRuntimeDaemonLog(c.RuntimeDir)
	a.health.mu.Lock()
	a.health.checked = time.Now().Unix()
	a.health.mu.Unlock()
}

const (
	daemonLogMaxBytes  int64 = 512 << 10 // rotate daemon.log on tmpfs above 512 KiB
	daemonLogKeepBytes int64 = 128 << 10 // keep last 128 KiB in daemon.log.prev
)

// trimRuntimeDaemonLog bounds <RuntimeDir>/logs/daemon.log during long uptimes
// so repeated warning logs can never fill tmpfs. Because init.sh opens the log
// with O_APPEND (>>), truncating in place resets subsequent writes to offset 0
// immediately for both new installs and OTA-upgraded routers.
func (a *App) trimRuntimeDaemonLog(runtimeDir string) {
	if runtimeDir == "" {
		return
	}
	trimDaemonLogFile(filepath.Join(runtimeDir, "logs", "daemon.log"), daemonLogMaxBytes, daemonLogKeepBytes)
}

func trimDaemonLogFile(logPath string, maxBytes, keepBytes int64) bool {
	if logPath == "" || maxBytes <= 0 {
		return false
	}
	fi, err := os.Lstat(logPath)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() <= maxBytes {
		return false
	}
	if keepBytes > 0 {
		if f, err := os.Open(logPath); err == nil {
			start := fi.Size() - keepBytes
			if start < 0 {
				start = 0
			}
			if _, serr := f.Seek(start, io.SeekStart); serr == nil {
				if tail, rerr := io.ReadAll(io.LimitReader(f, keepBytes)); rerr == nil && len(tail) > 0 {
					_ = util.AtomicWriteFile(logPath+".prev", tail, 0o600)
				}
			}
			_ = f.Close()
		}
	}
	return os.Truncate(logPath, 0) == nil
}

func (a *App) upstreamFailureActive() bool {
	a.health.mu.Lock()
	defer a.health.mu.Unlock()
	return a.health.active["dns_upstream_failed"]
}

func (a *App) probeDNSRecovery(ctx context.Context) {
	if !a.upstreamFailureActive() || a.safeMode.Load() || !a.localDNSNeeded(a.store.Get()) {
		return
	}
	if samples, _, _ := a.dns.RecentOutcomes(); samples == 0 {
		a.dns.ProbeRecovery(ctx)
	}
}

func (a *App) effectiveDNSState(needed, paused, running bool, samples, failed int) string {
	state := dnsState(needed, paused, running, samples, failed)
	if samples == failed && (state == "unknown" || state == "errors") && a.upstreamFailureActive() {
		return "failed"
	}
	return state
}

func dnsState(needed, paused, running bool, samples, failed int) string {
	switch {
	case paused:
		return "paused"
	case !needed:
		return "off"
	case !running:
		return "down"
	case samples == 0:
		return "unknown"
	case samples >= 3 && failed == samples:
		return "failed"
	case failed > 0:
		return "errors"
	default:
		return "answered"
	}
}

func (a *App) checkLocalDNS(needed, paused, running bool) {
	if needed && !paused {
		a.condition("dns_down", "本地 DNS 监听异常", !running)
		return
	}
	// With no remaining demand there is no recovery transition.
	a.health.mu.Lock()
	delete(a.health.active, "dns_down")
	delete(a.health.active, "dns_upstream_failed")
	a.health.mu.Unlock()
	b := &a.automation
	b.queueMu.Lock()
	delete(b.pending, "dns_down")
	delete(b.pending, "dns_recovered")
	b.queueMu.Unlock()
}
