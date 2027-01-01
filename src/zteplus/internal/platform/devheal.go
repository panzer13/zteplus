package platform

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"zteplus/internal/util"
)

const (
	defaultDevHealFloorBytes int64 = 2621440 // 2.5 MiB flash headroom floor
	maxLegacySSHScriptBytes  int64 = 64 << 10
	maxDevSyncDepth                = 3
	maxDevSyncEntries              = 1024
)

var errSkipDevEntry = errors.New("skip non-device entry")

// DevHealResult summarizes one run of HealShadowedDev.
type DevHealResult struct {
	Skipped       bool
	Reason        string
	RestoredNodes int
	RestoredDirs  int
	RestoredLinks int
	Errors        int
}

// procMountsHasDevtmpfs reports whether the topmost mount entry on target in
// /proc/mounts has filesystem type "devtmpfs".
func procMountsHasDevtmpfs(raw, target string) bool {
	var lastFS string
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		mnt := unescapeProcMountPath(fields[1])
		if mnt == target {
			lastFS = fields[2]
		}
	}
	return lastFS == "devtmpfs"
}

func unescapeProcMountPath(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	r := strings.NewReplacer(
		`\040`, " ",
		`\011`, "\t",
		`\012`, "\n",
		`\134`, `\`,
	)
	return r.Replace(s)
}

type specialNodeCreator func(srcPath, dstPath string, srcInfo os.FileInfo) error

func syncMissingDevNodes(srcRoot, dstRoot string, maxDepth, maxEntries int, createSpecial specialNodeCreator) DevHealResult {
	var res DevHealResult
	visited := 0
	var walk func(srcDir, dstDir string, depth int)
	walk = func(srcDir, dstDir string, depth int) {
		if depth > maxDepth || visited >= maxEntries {
			return
		}
		entries, err := os.ReadDir(srcDir)
		if err != nil {
			res.Errors++
			return
		}
		for _, entry := range entries {
			if visited >= maxEntries {
				return
			}
			visited++
			name := entry.Name()
			if depth == 0 && name == "pts" {
				continue
			}
			srcPath := filepath.Join(srcDir, name)
			dstPath := filepath.Join(dstDir, name)

			srcInfo, err := os.Lstat(srcPath)
			if err != nil {
				res.Errors++
				continue
			}
			srcMode := srcInfo.Mode()

			dstInfo, dstErr := os.Lstat(dstPath)
			if dstErr == nil {
				// Never overwrite any existing devtmpfs entry (char/block dev,
				// symlink, file). Only recurse when BOTH sides are real dirs.
				if srcMode.IsDir() && dstInfo.Mode().IsDir() {
					walk(srcPath, dstPath, depth+1)
				}
				continue
			}
			if !errors.Is(dstErr, os.ErrNotExist) {
				res.Errors++
				continue
			}

			switch {
			case srcMode.IsDir():
				if err := os.Mkdir(dstPath, srcMode.Perm()); err != nil {
					res.Errors++
					continue
				}
				_ = os.Chmod(dstPath, srcMode&(os.ModePerm|os.ModeSticky|os.ModeSetuid|os.ModeSetgid))
				res.RestoredDirs++
				walk(srcPath, dstPath, depth+1)
			case srcMode&os.ModeSymlink != 0:
				target, err := os.Readlink(srcPath)
				if err != nil {
					res.Errors++
					continue
				}
				if err := os.Symlink(target, dstPath); err != nil {
					res.Errors++
					continue
				}
				res.RestoredLinks++
			default:
				if createSpecial == nil {
					continue
				}
				err := createSpecial(srcPath, dstPath, srcInfo)
				if err == nil {
					res.RestoredNodes++
				} else if !errors.Is(err, errSkipDevEntry) {
					res.Errors++
				}
			}
		}
	}
	walk(srcRoot, dstRoot, 0)
	return res
}

// Legacy v2.x host boot-script self-heals below (SSH devtmpfs, PluginInfo
// zteplus/ssh32 start wrappers, and init.sh tmpfs ceiling) are kept through
// v2.x for telemetry-free OTA safety and scheduled for one-shot retirement in
// v3.0 (see docs/ROADMAP.md §1.3; require upgrading through v2.4.5+ first).
func readRegularScript(scriptPath string) (string, bool, error) {
	scriptPath = strings.TrimSpace(scriptPath)
	if scriptPath == "" {
		return "", false, nil
	}
	fi, err := os.Lstat(scriptPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", false, nil
		}
		return "", false, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxLegacySSHScriptBytes {
		return "", false, nil
	}
	f, err := os.Open(scriptPath)
	if err != nil {
		return "", false, err
	}
	rawBytes, readErr := io.ReadAll(io.LimitReader(f, maxLegacySSHScriptBytes+1))
	_ = f.Close()
	if readErr != nil {
		return "", false, readErr
	}
	if int64(len(rawBytes)) > maxLegacySSHScriptBytes {
		return "", false, nil
	}
	return string(rawBytes), true, nil
}

func patchLegacyScriptFile(scriptPath string, floorBytes int64, freeSpace func(string) (int64, error), transform func(string) (string, bool)) (bool, error) {
	raw, ok, err := readRegularScript(scriptPath)
	if err != nil || !ok {
		return false, err
	}
	patched, changed := transform(raw)
	if !changed {
		return false, nil
	}
	if floorBytes <= 0 {
		floorBytes = defaultDevHealFloorBytes
	}
	if freeSpace == nil {
		freeSpace = util.FreeSpace
	}
	free, err := freeSpace(filepath.Dir(scriptPath))
	if err != nil {
		return false, fmt.Errorf("devheal: stat flash free space: %w", err)
	}
	need := int64(len(patched))
	if free < floorBytes || free-need < floorBytes {
		return false, fmt.Errorf("devheal: insufficient flash headroom (%d B free, need %d B + %d B floor)", free, need, floorBytes)
	}
	// Re-verify target is still a regular file (not swapped to a symlink).
	fi2, err := os.Lstat(scriptPath)
	if err != nil {
		return false, err
	}
	if !fi2.Mode().IsRegular() {
		return false, nil
	}
	if err := util.AtomicWriteFile(scriptPath, []byte(patched), 0o755); err != nil {
		return false, err
	}
	return true, nil
}

// PatchLegacySSHDevtmpfsScript idempotently upgrades a legacy ZTEPlus-Tool
// /Plugin/ssh32/start.sh whose bare `mount -t devtmpfs devtmpfs /dev` shadows
// factory static device nodes (/dev/boardcfg, /dev/switch_dev, etc.).
//
// It refuses symlinks, non-regular files, unrecognized/customized scripts, and
// writes that would breach the persistent flash floor (>= 2.5 MiB).
func PatchLegacySSHDevtmpfsScript(scriptPath string, floorBytes int64, freeSpace func(string) (int64, error)) (bool, error) {
	return patchLegacyScriptFile(scriptPath, floorBytes, freeSpace, patchLegacySSHDevtmpfsContent)
}

// PatchLegacyPluginStartWrapper idempotently upgrades a legacy ZTEPlus
// PluginInfo /Plugin/apps/zteplus/start.sh that runs `exec /bin/sh "$APP_DIR/init.sh"`
// in the foreground. Holding StartCMD open blocks the stock single-threaded
// /bin/pc launcher (LXCPcStartProgram) for ~60s on boot, stalling wlan_config,
// accwebdm, hostapd and pppd (and causing ppp_mgr PcStartProgram timeouts on
// models without preloaded uu/wanchen plugins).
//
// It refuses symlinks, non-regular files, unrecognized/QDUU/customized scripts,
// and writes that would breach the persistent flash floor (>= 2.5 MiB).
func PatchLegacyPluginStartWrapper(scriptPath string, floorBytes int64, freeSpace func(string) (int64, error)) (bool, error) {
	return patchLegacyScriptFile(scriptPath, floorBytes, freeSpace, patchLegacyPluginStartWrapperContent)
}

// PatchLegacySSHStartWrapper idempotently detaches a pre-v2.3.7 PluginInfo
// /Plugin/apps/ssh32/start.sh wrapper ONLY when /Plugin/ssh32/start.sh still
// contains the legacy 60s foreground br0 wait loop (fixed in v2.3.7 via
// background --wait-lan). Modern v2.3.7+ SSH installs are untouched (zero writes).
func PatchLegacySSHStartWrapper(wrapperPath, sshScriptPath string, floorBytes int64, freeSpace func(string) (int64, error)) (bool, error) {
	sshRaw, ok, err := readRegularScript(sshScriptPath)
	if err != nil || !ok || !isLegacyBlockingSSHStartScript(sshRaw) {
		return false, err
	}
	return patchLegacyScriptFile(wrapperPath, floorBytes, freeSpace, patchLegacySSHStartWrapperContent)
}

func isLegacyBlockingSSHStartScript(raw string) bool {
	if !strings.HasPrefix(raw, "#!/bin/sh\n") {
		return false
	}
	if !strings.Contains(raw, "BASE=/Plugin/ssh32") || !strings.Contains(raw, "dropbear") {
		return false
	}
	if strings.Contains(raw, "--wait-lan") {
		return false
	}
	return strings.Contains(raw, `while [ "$WAIT" -lt 60 ]; do`)
}

func patchLegacySSHStartWrapperContent(raw string) (string, bool) {
	if !strings.HasPrefix(raw, "#!/bin/sh\n") {
		return "", false
	}
	if strings.Contains(raw, "setsid") || strings.Contains(raw, "/Plugin/ssh32/start.sh </dev/null >/dev/null 2>&1 &") {
		return "", false
	}
	lines := strings.Split(raw, "\n")
	matchIdx := -1
	matches := 0
	for i, line := range lines {
		switch strings.TrimSpace(line) {
		case `exec /bin/sh /Plugin/ssh32/start.sh`,
			`exec /bin/sh "/Plugin/ssh32/start.sh"`:
			matches++
			matchIdx = i
		}
	}
	if matches != 1 || matchIdx < 0 {
		return "", false
	}
	replacement := []string{
		`BB=/lxc/lxclower/bin/busybox`,
		`if [ -x "$BB" ] && "$BB" pgrep -f '/Plugin/ssh32/[s]tart.sh' >/dev/null 2>&1; then`,
		`  exit 0`,
		`fi`,
		`if [ -x "$BB" ] && "$BB" setsid /bin/sh -c ':' >/dev/null 2>&1; then`,
		`  "$BB" setsid /bin/sh /Plugin/ssh32/start.sh </dev/null >/dev/null 2>&1 &`,
		`elif command -v setsid >/dev/null 2>&1; then`,
		`  setsid /bin/sh /Plugin/ssh32/start.sh </dev/null >/dev/null 2>&1 &`,
		`else`,
		`  /bin/sh /Plugin/ssh32/start.sh </dev/null >/dev/null 2>&1 &`,
		`fi`,
		`exit 0`,
	}
	out := make([]string, 0, len(lines)+len(replacement)-1)
	out = append(out, lines[:matchIdx]...)
	out = append(out, replacement...)
	out = append(out, lines[matchIdx+1:]...)
	return strings.Join(out, "\n"), true
}

func patchLegacyPluginStartWrapperContent(raw string) (string, bool) {
	if !strings.HasPrefix(raw, "#!/bin/sh\n") {
		return "", false
	}
	if !strings.Contains(raw, "# 4B8 PluginInfo autostart wrapper for /Plugin/apps/zteplus") ||
		!strings.Contains(raw, "APP_DIR=/Plugin/apps/zteplus") {
		return "", false
	}
	if strings.Contains(raw, "setsid") || strings.Contains(raw, `init.sh" </dev/null >/dev/null 2>&1 &`) {
		return "", false
	}

	lines := strings.Split(raw, "\n")
	matchIdx := -1
	matches := 0
	for i, line := range lines {
		switch strings.TrimSpace(line) {
		case `exec /bin/sh "$APP_DIR/init.sh"`,
			`exec /bin/sh "$APP_DIR/init.sh" </dev/null >/dev/null 2>&1`:
			matches++
			matchIdx = i
		}
	}
	if matches != 1 || matchIdx < 0 {
		return "", false
	}

	replacement := []string{
		`BB=/lxc/lxclower/bin/busybox`,
		`if [ -x "$BB" ] && "$BB" pgrep -f "$APP_DIR/init.sh" >/dev/null 2>&1; then`,
		`  exit 0`,
		`fi`,
		`if [ -x "$BB" ] && "$BB" setsid /bin/sh -c ':' >/dev/null 2>&1; then`,
		`  "$BB" setsid /bin/sh "$APP_DIR/init.sh" </dev/null >/dev/null 2>&1 &`,
		`elif command -v setsid >/dev/null 2>&1; then`,
		`  setsid /bin/sh "$APP_DIR/init.sh" </dev/null >/dev/null 2>&1 &`,
		`else`,
		`  /bin/sh "$APP_DIR/init.sh" </dev/null >/dev/null 2>&1 &`,
		`fi`,
		`exit 0`,
	}

	out := make([]string, 0, len(lines)+len(replacement)-1)
	out = append(out, lines[:matchIdx]...)
	out = append(out, replacement...)
	out = append(out, lines[matchIdx+1:]...)
	return strings.Join(out, "\n"), true
}

// PatchLegacyInitTmpfsScript idempotently upgrades a legacy ZTEPlus
// /Plugin/apps/zteplus/init.sh whose tmpfs ceiling is stuck at 64m (or
// standard=64m / pro=96m from v2.0–v2.3.4) to the current tier ceilings
// (compact=32m, standard=96m, pro/ultra=128m). On ZTE Linux 5.4.196 kernels
// where MS_REMOUNT size= is a no-op, patching init.sh lets OTA-upgraded routers
// obtain the larger tmpfs after the next reboot without re-running the toolbox.
//
// It refuses symlinks, non-regular files, unrecognized/customized scripts, and
// writes that would breach the persistent flash floor (>= 2.5 MiB).
func PatchLegacyInitTmpfsScript(scriptPath string, floorBytes int64, freeSpace func(string) (int64, error)) (bool, error) {
	return patchLegacyScriptFile(scriptPath, floorBytes, freeSpace, patchLegacyInitTmpfsContent)
}

func patchLegacyInitTmpfsContent(raw string) (string, bool) {
	if !strings.HasPrefix(raw, "#!/bin/sh\n") {
		return "", false
	}
	if !strings.Contains(raw, `APP_DIR="${ZTEPLUS_APP_DIR:-/Plugin/apps/zteplus}"`) ||
		!strings.Contains(raw, `RUN_DIR="${ZTEPLUS_RUN_DIR:-/var/run/zteplus}"`) ||
		!strings.Contains(raw, "mount -t tmpfs") {
		return "", false
	}
	if strings.Contains(raw, `echo "128m"`) {
		return "", false
	}

	lines := strings.Split(raw, "\n")

	// Variant 1 (v2.0.0–v2.3.4): detect_tmpfs_size() returns 32m / 64m / 96m.
	// Upgrade 96m -> 128m and 64m -> 96m inside detect_tmpfs_size() only.
	fnStart, fnEnd := -1, -1
	for i, line := range lines {
		if strings.TrimSpace(line) == "detect_tmpfs_size() {" {
			if fnStart != -1 {
				return "", false
			}
			fnStart = i
			continue
		}
		if fnStart != -1 && fnEnd == -1 && line == "}" {
			fnEnd = i
		}
	}
	if fnStart != -1 && fnEnd > fnStart {
		changed := 0
		out := append([]string(nil), lines...)
		for i := fnStart + 1; i < fnEnd; i++ {
			switch out[i] {
			case `      echo "96m"`:
				out[i] = `      echo "128m"`
				changed++
			case `      echo "64m"`:
				out[i] = `      echo "96m"`
				changed++
			case `  echo "64m"`:
				out[i] = `  echo "96m"`
				changed++
			}
		}
		if changed == 0 {
			return "", false
		}
		return strings.Join(out, "\n"), true
	}

	// Variant 2 (pre-v2.0.0): hardcoded TMPFS_SIZE="${ZTEPLUS_TMPFS_SIZE:-64m}" (or 64m).
	matchIdx := -1
	matches := 0
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == `TMPFS_SIZE="${ZTEPLUS_TMPFS_SIZE:-64m}"` || trimmed == `TMPFS_SIZE=64m` || trimmed == `TMPFS_SIZE="64m"` {
			matchIdx = i
			matches++
		}
	}
	if matches != 1 || matchIdx < 0 {
		return "", false
	}
	replacement := []string{
		`TMPFS_SIZE="${ZTEPLUS_TMPFS_SIZE:-}"`,
		`BOARDTYPE_FILE="${ZTEPLUS_BOARDTYPE_FILE:-/proc/capability/boardtype}"`,
		`MEMINFO_FILE="${ZTEPLUS_MEMINFO_FILE:-/proc/meminfo}"`,
		`detect_tmpfs_size() {`,
		`  TOTAL_RAM_MB=0`,
		`  if [ -x "${BB:-}" ] && [ -r "$BOARDTYPE_FILE" ]; then`,
		`    TOTAL_RAM_MB=$($BB awk -F: 'tolower($1) ~ /totalram/ {`,
		`      v=$2; gsub(/[[:space:]]/, "", v); u=toupper(v);`,
		`      if (u ~ /GIB$/ || u ~ /GB$/ || u ~ /G$/) { gsub(/[^0-9]/, "", u); if (u != "") print u*1024; }`,
		`      else if (u ~ /KIB$/ || u ~ /KB$/ || u ~ /K$/) { gsub(/[^0-9]/, "", u); if (u != "") print int(u/1024); }`,
		`      else { gsub(/[^0-9]/, "", u); if (u != "") print u; }`,
		`      exit`,
		`    }' "$BOARDTYPE_FILE" 2>/dev/null || echo 0)`,
		`    case "$TOTAL_RAM_MB" in`,
		`      ''|*[!0-9]*) TOTAL_RAM_MB=0 ;;`,
		`    esac`,
		`  fi`,
		`  if [ "$TOTAL_RAM_MB" -gt 0 ]; then`,
		`    if [ "$TOTAL_RAM_MB" -le 320 ]; then`,
		`      echo "32m"`,
		`    elif [ "$TOTAL_RAM_MB" -ge 768 ]; then`,
		`      echo "128m"`,
		`    else`,
		`      echo "96m"`,
		`    fi`,
		`    return 0`,
		`  fi`,
		`  if [ -x "${BB:-}" ] && [ -r "$MEMINFO_FILE" ]; then`,
		`    MEM_KB=$($BB awk '/^MemTotal:/ {print $2; exit}' "$MEMINFO_FILE" 2>/dev/null || echo 0)`,
		`    case "$MEM_KB" in`,
		`      ''|*[!0-9]*) MEM_KB=0 ;;`,
		`    esac`,
		`    if [ "$MEM_KB" -gt 0 ] && [ "$MEM_KB" -lt 307200 ]; then`,
		`      echo "32m"`,
		`      return 0`,
		`    elif [ "$MEM_KB" -ge 614400 ]; then`,
		`      echo "128m"`,
		`      return 0`,
		`    fi`,
		`  fi`,
		`  echo "96m"`,
		`}`,
		`if [ -z "$TMPFS_SIZE" ]; then`,
		`  TMPFS_SIZE=$(detect_tmpfs_size)`,
		`fi`,
	}
	out := make([]string, 0, len(lines)+len(replacement)-1)
	out = append(out, lines[:matchIdx]...)
	out = append(out, replacement...)
	out = append(out, lines[matchIdx+1:]...)
	return strings.Join(out, "\n"), true
}

func patchLegacySSHDevtmpfsContent(raw string) (string, bool) {
	if !strings.HasPrefix(raw, "#!/bin/sh\n") {
		return "", false
	}
	if !strings.Contains(raw, "BASE=/Plugin/ssh32") || !strings.Contains(raw, "dropbear") {
		return "", false
	}
	if strings.Contains(raw, "sync_dev_nodes") {
		return "", false
	}

	lines := strings.Split(raw, "\n")
	matchStart := -1
	matchEnd := -1
	echoLine := ""
	matches := 0

	for i := 0; i+4 < len(lines); i++ {
		if lines[i] != "    if [ ! -d /dev/pts ]; then" {
			continue
		}
		if lines[i+1] != "        mount -t devtmpfs devtmpfs /dev 2>/dev/null" ||
			lines[i+2] != "        [ -d /dev/pts ] || mkdir -p /dev/pts 2>/dev/null" ||
			lines[i+3] != "        mount -t devpts devpts /dev/pts 2>/dev/null" {
			continue
		}
		if lines[i+4] == "    fi" {
			matches++
			matchStart, matchEnd, echoLine = i, i+4, ""
		} else if i+5 < len(lines) &&
			strings.HasPrefix(lines[i+4], `        echo "devpts:`) &&
			lines[i+5] == "    fi" {
			matches++
			matchStart, matchEnd, echoLine = i, i+5, lines[i+4]
		}
	}

	if matches != 1 || matchStart < 0 {
		return "", false
	}

	replacement := []string{
		`    sync_dev_nodes() (`,
		`        src_dir="$1"`,
		`        dst_dir="$2"`,
		`        for s in "$src_dir"/*; do`,
		`            [ -e "$s" ] || [ -L "$s" ] || continue`,
		`            name=${s##*/}`,
		`            [ "$name" = "pts" ] && continue`,
		`            d="$dst_dir/$name"`,
		`            if [ -d "$s" ] && [ ! -L "$s" ]; then`,
		`                [ -L "$d" ] && continue`,
		`                if [ ! -e "$d" ]; then`,
		`                    cp -a "$s" "$d" 2>/dev/null`,
		`                elif [ -d "$d" ]; then`,
		`                    sync_dev_nodes "$s" "$d"`,
		`                fi`,
		`            elif [ ! -e "$d" ] && [ ! -L "$d" ]; then`,
		`                cp -a "$s" "$d" 2>/dev/null`,
		`            fi`,
		`        done`,
		`    )`,
		`    if [ ! -d /dev/pts ]; then`,
		`        DEVTMP="/var/run/.zteplus-devtmp-$$"`,
		`        mkdir -p "$DEVTMP" 2>/dev/null`,
		`        if mount -t devtmpfs devtmpfs "$DEVTMP" 2>/dev/null; then`,
		`            sync_dev_nodes /dev "$DEVTMP"`,
		`            [ -d "$DEVTMP/pts" ] || mkdir -p "$DEVTMP/pts" 2>/dev/null`,
		`            mount -t devtmpfs devtmpfs /dev 2>/dev/null`,
		`            umount "$DEVTMP" 2>/dev/null`,
		`        else`,
		`            mount -t devtmpfs devtmpfs /dev 2>/dev/null`,
		`        fi`,
		`        rmdir "$DEVTMP" 2>/dev/null`,
		`        [ -d /dev/pts ] || mkdir -p /dev/pts 2>/dev/null`,
		`        mount -t devpts devpts /dev/pts 2>/dev/null`,
	}
	if echoLine != "" {
		replacement = append(replacement, echoLine)
	}
	replacement = append(replacement,
		`    fi`,
		`    if grep ' /dev devtmpfs ' /proc/mounts >/dev/null 2>&1 && { [ ! -e /dev/boardcfg ] || [ ! -e /dev/switch_dev ]; }; then`,
		`        ORIGROOT="/var/run/.zteplus-origroot-$$"`,
		`        mkdir -p "$ORIGROOT" 2>/dev/null`,
		`        if mount -o bind / "$ORIGROOT" 2>/dev/null; then`,
		`            [ -d "$ORIGROOT/dev" ] && sync_dev_nodes "$ORIGROOT/dev" /dev`,
		`            umount "$ORIGROOT" 2>/dev/null`,
		`        fi`,
		`        rmdir "$ORIGROOT" 2>/dev/null`,
		`    fi`,
	)

	out := make([]string, 0, len(lines)-((matchEnd-matchStart)+1)+len(replacement))
	out = append(out, lines[:matchStart]...)
	out = append(out, replacement...)
	out = append(out, lines[matchEnd+1:]...)
	return strings.Join(out, "\n"), true
}
