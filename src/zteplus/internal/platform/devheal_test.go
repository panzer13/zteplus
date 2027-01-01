package platform

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestProcMountsHasDevtmpfs(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want bool
	}{
		{
			name: "devtmpfs_mounted_over_dev",
			raw: "mtdblock9 / jffs2 ro,relatime 0 0\n" +
				"devtmpfs /dev devtmpfs rw,relatime,size=200000k,nr_inodes=50000,mode=755 0 0\n" +
				"devpts /dev/pts devpts rw,relatime,mode=600 0 0\n",
			want: true,
		},
		{
			name: "devtmpfs_only_elsewhere",
			raw: "mtdblock9 / jffs2 ro,relatime 0 0\n" +
				"devtmpfs /var/run/.zteplus-devtmp devtmpfs rw 0 0\n",
			want: false,
		},
		{
			name: "tmpfs_stacked_over_devtmpfs",
			raw: "devtmpfs /dev devtmpfs rw 0 0\n" +
				"tmpfs /dev tmpfs rw 0 0\n",
			want: false,
		},
		{
			name: "empty",
			raw:  "",
			want: false,
		},
	}
	for _, tc := range cases {
		if got := procMountsHasDevtmpfs(tc.raw, "/dev"); got != tc.want {
			t.Errorf("%s: procMountsHasDevtmpfs = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestSyncMissingDevNodes(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "orig-dev")
	dst := filepath.Join(root, "live-dev")
	if err := os.MkdirAll(filepath.Join(src, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(src, "pts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(src, "shm"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dst, "net"), 0o755); err != nil {
		t.Fatal(err)
	}

	mustWrite := func(p, body string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(filepath.Join(src, "boardcfg"), "chr-134-0")
	mustWrite(filepath.Join(src, "switch_dev"), "chr-104-0")
	mustWrite(filepath.Join(src, "ptmx"), "factory-ptmx")
	mustWrite(filepath.Join(src, "pts", "0"), "skip-pts")
	mustWrite(filepath.Join(src, "net", "tun"), "factory-tun")
	mustWrite(filepath.Join(src, "net", "zte_dev"), "chr-99-0")
	if err := os.Symlink("boardcfg", filepath.Join(src, "boardcfg_alias")); err != nil {
		t.Fatal(err)
	}
	// Deep directory exceeding maxDepth=2.
	if err := os.MkdirAll(filepath.Join(src, "a", "b", "c", "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(filepath.Join(src, "a", "b", "c", "d", "too_deep"), "deep")

	// Existing devtmpfs entries that must NOT be overwritten.
	mustWrite(filepath.Join(dst, "ptmx"), "devtmpfs-ptmx")
	mustWrite(filepath.Join(dst, "net", "tun"), "devtmpfs-tun")
	if err := os.Symlink("/nonexistent", filepath.Join(dst, "shm")); err != nil {
		t.Fatal(err)
	}

	fakeSpecial := func(srcPath, dstPath string, _ os.FileInfo) error {
		b, err := os.ReadFile(srcPath)
		if err != nil {
			return err
		}
		return os.WriteFile(dstPath, b, 0o644)
	}

	res := syncMissingDevNodes(src, dst, 2, 1024, fakeSpecial)
	if res.Errors != 0 {
		t.Fatalf("unexpected sync errors: %+v", res)
	}
	if res.RestoredNodes != 3 {
		t.Errorf("RestoredNodes = %d, want 3 (boardcfg, switch_dev, net/zte_dev)", res.RestoredNodes)
	}
	if res.RestoredLinks != 1 {
		t.Errorf("RestoredLinks = %d, want 1 (boardcfg_alias)", res.RestoredLinks)
	}

	// Existing devtmpfs nodes remain untouched.
	if got, _ := os.ReadFile(filepath.Join(dst, "ptmx")); string(got) != "devtmpfs-ptmx" {
		t.Errorf("ptmx overwritten: %q", string(got))
	}
	if got, _ := os.ReadFile(filepath.Join(dst, "net", "tun")); string(got) != "devtmpfs-tun" {
		t.Errorf("net/tun overwritten: %q", string(got))
	}
	// Dangling symlink in dst was not overwritten or traversed.
	if target, err := os.Readlink(filepath.Join(dst, "shm")); err != nil || target != "/nonexistent" {
		t.Errorf("dst/shm symlink clobbered: target=%q err=%v", target, err)
	}
	// pts skipped.
	if _, err := os.Lstat(filepath.Join(dst, "pts")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("pts should not be created, got err=%v", err)
	}
	// Deep path past maxDepth skipped.
	if _, err := os.Lstat(filepath.Join(dst, "a", "b", "c", "d", "too_deep")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("too_deep should be bounded by maxDepth, got err=%v", err)
	}
}

func TestPatchLegacySSHDevtmpfsScript(t *testing.T) {
	legacyBE5100 := `#!/bin/sh
# ZTE CSP (BE5100 / BE7200 Pro+) SSH bootstrap
BASE=/Plugin/ssh32
LOG=/var/log/ssh-boot.log
PIDFILE=/var/run/dropbear.pid
{
    echo "[$(date)] ssh-boot: begin"

    if [ ! -d /dev/pts ]; then
        mount -t devtmpfs devtmpfs /dev 2>/dev/null
        [ -d /dev/pts ] || mkdir -p /dev/pts 2>/dev/null
        mount -t devpts devpts /dev/pts 2>/dev/null
        echo "devpts: ptmx=$(ls /dev/pts 2>/dev/null | wc -l) entries"
    fi

    echo "done dropbear"
} >>"$LOG" 2>&1
`

	legacySR7011 := `#!/bin/sh
export PATH=/sbin:/bin:/usr/sbin:/usr/bin
BASE=/Plugin/ssh32
LOG=/var/log/ssh-boot.log
{
    if [ ! -d /dev/pts ]; then
        mount -t devtmpfs devtmpfs /dev 2>/dev/null
        [ -d /dev/pts ] || mkdir -p /dev/pts 2>/dev/null
        mount -t devpts devpts /dev/pts 2>/dev/null
        echo "devpts: entries=$(ls /dev/pts 2>/dev/null | wc -l)"
    fi
    "$BASE/dropbear" -s
} >>"$LOG" 2>&1
`

	alwaysEnough := func(string) (int64, error) { return 8 << 20, nil }

	for name, src := range map[string]string{"be5100": legacyBE5100, "sr7011": legacySR7011} {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "start.sh")
			if err := os.WriteFile(p, []byte(src), 0o755); err != nil {
				t.Fatal(err)
			}
			patched, err := PatchLegacySSHDevtmpfsScript(p, defaultDevHealFloorBytes, alwaysEnough)
			if err != nil || !patched {
				t.Fatalf("first patch = (%v, %v), want (true, nil)", patched, err)
			}
			gotBytes, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			got := string(gotBytes)
			if !strings.Contains(got, "sync_dev_nodes()") || !strings.Contains(got, `mount -t devtmpfs devtmpfs "$DEVTMP"`) {
				t.Fatalf("patched script missing sync_dev_nodes pre-population:\n%s", got)
			}
			if !strings.Contains(got, `mount -o bind / "$ORIGROOT"`) {
				t.Fatalf("patched script missing bind-mount fallback:\n%s", got)
			}
			// Verify POSIX shell syntax of patched output.
			cmd := exec.Command("/bin/sh", "-n")
			cmd.Stdin = strings.NewReader(got)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("patched %s failed /bin/sh -n: %v\n%s\nscript:\n%s", name, err, string(out), got)
			}
			// Second run must be a clean idempotent no-op.
			patched2, err := PatchLegacySSHDevtmpfsScript(p, defaultDevHealFloorBytes, alwaysEnough)
			if err != nil || patched2 {
				t.Fatalf("second patch = (%v, %v), want (false, nil)", patched2, err)
			}
		})
	}

	t.Run("rejects_insufficient_flash_headroom", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "start.sh")
		if err := os.WriteFile(p, []byte(legacyBE5100), 0o755); err != nil {
			t.Fatal(err)
		}
		lowSpace := func(string) (int64, error) { return defaultDevHealFloorBytes - 1, nil }
		patched, err := PatchLegacySSHDevtmpfsScript(p, defaultDevHealFloorBytes, lowSpace)
		if err == nil || patched {
			t.Fatalf("expected headroom error, got patched=%v err=%v", patched, err)
		}
		// Original content must remain untouched.
		got, _ := os.ReadFile(p)
		if string(got) != legacyBE5100 {
			t.Fatal("script was modified despite insufficient flash headroom")
		}
	})

	t.Run("ignores_symlink_and_custom_script", func(t *testing.T) {
		dir := t.TempDir()
		realFile := filepath.Join(dir, "real.sh")
		link := filepath.Join(dir, "start.sh")
		if err := os.WriteFile(realFile, []byte(legacyBE5100), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realFile, link); err != nil {
			t.Fatal(err)
		}
		patched, err := PatchLegacySSHDevtmpfsScript(link, defaultDevHealFloorBytes, alwaysEnough)
		if err != nil || patched {
			t.Fatalf("symlink should be ignored: patched=%v err=%v", patched, err)
		}

		custom := filepath.Join(dir, "custom.sh")
		if err := os.WriteFile(custom, []byte("#!/bin/sh\necho custom\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		patched, err = PatchLegacySSHDevtmpfsScript(custom, defaultDevHealFloorBytes, alwaysEnough)
		if err != nil || patched {
			t.Fatalf("custom script should be untouched: patched=%v err=%v", patched, err)
		}
	})
}

func TestPatchLegacyPluginStartWrapper(t *testing.T) {
	legacyV1 := "#!/bin/sh\n" +
		"# 4B8 PluginInfo autostart wrapper for /Plugin/apps/zteplus\n" +
		"export PATH=/sbin:/bin:/usr/sbin:/usr/bin\n" +
		"APP_DIR=/Plugin/apps/zteplus\n" +
		"[ -d /var/log ] || mkdir -p /var/log\n" +
		"echo \"[$(date)] zteplus-wrapper: invoked pid=$$ ppid=$PPID mnt=$(readlink /proc/self/ns/mnt 2>/dev/null)\" >> /var/log/zteplus-boot.log\n" +
		"exec /bin/sh \"$APP_DIR/init.sh\"\n"

	legacyV2 := "#!/bin/sh\n" +
		"# 4B8 PluginInfo autostart wrapper for /Plugin/apps/zteplus\n" +
		"export PATH=/sbin:/bin:/usr/sbin:/usr/bin\n" +
		"APP_DIR=/Plugin/apps/zteplus\n" +
		"[ -d /var/log ] || mkdir -p /var/log\n" +
		"echo \"[$(date)] zteplus-wrapper: invoked pid=$$ ppid=$PPID mnt=$(readlink /proc/self/ns/mnt 2>/dev/null)\" >> /var/log/zteplus-boot.log\n" +
		"exec /bin/sh \"$APP_DIR/init.sh\" </dev/null >/dev/null 2>&1\n"

	alwaysEnough := func(string) (int64, error) { return 8 << 20, nil }

	for name, src := range map[string]string{"v1_bare_exec": legacyV1, "v2_redirected_exec": legacyV2} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, "start.sh")
			if err := os.WriteFile(p, []byte(src), 0o755); err != nil {
				t.Fatal(err)
			}
			patched, err := PatchLegacyPluginStartWrapper(p, defaultDevHealFloorBytes, alwaysEnough)
			if err != nil || !patched {
				t.Fatalf("first patch = (%v, %v), want (true, nil)", patched, err)
			}
			gotBytes, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			got := string(gotBytes)
			if strings.Contains(got, `exec /bin/sh "$APP_DIR/init.sh"`) {
				t.Fatalf("legacy foreground exec still present:\n%s", got)
			}
			if !strings.Contains(got, "setsid /bin/sh \"$APP_DIR/init.sh\" </dev/null >/dev/null 2>&1 &") || !strings.Contains(got, "\nexit 0\n") {
				t.Fatalf("patched wrapper missing detached launch + exit 0:\n%s", got)
			}
			cmd := exec.Command("/bin/sh", "-n")
			cmd.Stdin = strings.NewReader(got)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("patched %s failed /bin/sh -n: %v\n%s", name, err, string(out))
			}

			// Verify patched wrapper exits immediately while init.sh stays running in background.
			pidFile := filepath.Join(dir, "init.pid")
			fakeInit := "echo $$ > " + pidFile + "\nsleep 30\n"
			if err := os.WriteFile(filepath.Join(dir, "init.sh"), []byte(fakeInit), 0o755); err != nil {
				t.Fatal(err)
			}
			runScript := strings.NewReplacer("/Plugin/apps/zteplus", dir, "/var/log", dir).Replace(got)
			start := time.Now()
			runCmd := exec.Command("/bin/sh", "-c", runScript)
			if out, err := runCmd.CombinedOutput(); err != nil || len(out) != 0 {
				t.Fatalf("patched wrapper execution failed: out=%q err=%v", string(out), err)
			}
			if elapsed := time.Since(start); elapsed > 2*time.Second {
				t.Fatalf("patched wrapper blocked caller for %v", elapsed)
			}
			deadline := time.Now().Add(3 * time.Second)
			var childPID int
			for {
				if raw, err := os.ReadFile(pidFile); err == nil {
					if n, convErr := strconv.Atoi(strings.TrimSpace(string(raw))); convErr == nil && n > 0 {
						childPID = n
						break
					}
				}
				if time.Now().After(deadline) {
					t.Fatal("detached init.sh did not start")
				}
				time.Sleep(10 * time.Millisecond)
			}
			t.Cleanup(func() {
				if p, err := os.FindProcess(childPID); err == nil {
					_ = p.Kill()
				}
			})

			// Second run must be an idempotent no-op (zero flash wear).
			patched2, err := PatchLegacyPluginStartWrapper(p, defaultDevHealFloorBytes, alwaysEnough)
			if err != nil || patched2 {
				t.Fatalf("second patch = (%v, %v), want (false, nil)", patched2, err)
			}
		})
	}

	t.Run("rejects_insufficient_flash_headroom", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "start.sh")
		if err := os.WriteFile(p, []byte(legacyV1), 0o755); err != nil {
			t.Fatal(err)
		}
		lowSpace := func(string) (int64, error) { return defaultDevHealFloorBytes - 1, nil }
		patched, err := PatchLegacyPluginStartWrapper(p, defaultDevHealFloorBytes, lowSpace)
		if err == nil || patched {
			t.Fatalf("expected headroom error, got patched=%v err=%v", patched, err)
		}
		got, _ := os.ReadFile(p)
		if string(got) != legacyV1 {
			t.Fatal("start.sh was modified despite insufficient flash headroom")
		}
	})

	t.Run("ignores_symlink_qduu_and_custom_script", func(t *testing.T) {
		dir := t.TempDir()
		realFile := filepath.Join(dir, "real.sh")
		link := filepath.Join(dir, "start.sh")
		if err := os.WriteFile(realFile, []byte(legacyV1), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realFile, link); err != nil {
			t.Fatal(err)
		}
		patched, err := PatchLegacyPluginStartWrapper(link, defaultDevHealFloorBytes, alwaysEnough)
		if err != nil || patched {
			t.Fatalf("symlink should be ignored: patched=%v err=%v", patched, err)
		}

		qduu := "#!/bin/sh\n# QDCfg/uuplugind autostart wrapper for /Plugin/apps/zteplus\nAPP_DIR=/Plugin/apps/zteplus\nexec /bin/sh \"$APP_DIR/init.sh\"\n"
		qduuPath := filepath.Join(dir, "qduu.sh")
		if err := os.WriteFile(qduuPath, []byte(qduu), 0o755); err != nil {
			t.Fatal(err)
		}
		patched, err = PatchLegacyPluginStartWrapper(qduuPath, defaultDevHealFloorBytes, alwaysEnough)
		if err != nil || patched {
			t.Fatalf("qduu wrapper should be untouched: patched=%v err=%v", patched, err)
		}

		custom := filepath.Join(dir, "custom.sh")
		if err := os.WriteFile(custom, []byte("#!/bin/sh\necho custom\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		patched, err = PatchLegacyPluginStartWrapper(custom, defaultDevHealFloorBytes, alwaysEnough)
		if err != nil || patched {
			t.Fatalf("custom script should be untouched: patched=%v err=%v", patched, err)
		}
	})
}

func TestPatchLegacyInitTmpfsScript(t *testing.T) {
	legacyV2 := `#!/bin/sh
set -u
BB=/lxc/lxclower/bin/busybox
APP_DIR="${ZTEPLUS_APP_DIR:-/Plugin/apps/zteplus}"
PKG_DIR="${ZTEPLUS_PKG_DIR:-/Plugin/zteplus}"
RUN_DIR="${ZTEPLUS_RUN_DIR:-/var/run/zteplus}"
TMPFS_SIZE="${ZTEPLUS_TMPFS_SIZE:-}"
BOARDTYPE_FILE="${ZTEPLUS_BOARDTYPE_FILE:-/proc/capability/boardtype}"
MEMINFO_FILE="${ZTEPLUS_MEMINFO_FILE:-/proc/meminfo}"
detect_tmpfs_size() {
  TOTAL_RAM_MB=0
  if [ "$TOTAL_RAM_MB" -gt 0 ]; then
    if [ "$TOTAL_RAM_MB" -le 320 ]; then
      echo "32m"
    elif [ "$TOTAL_RAM_MB" -ge 768 ]; then
      echo "96m"
    else
      echo "64m"
    fi
    return 0
  fi
  if [ -r "$MEMINFO_FILE" ]; then
    MEM_KB=$($BB awk '/^MemTotal:/ {print $2; exit}' "$MEMINFO_FILE" 2>/dev/null || echo 0)
    if [ "$MEM_KB" -gt 0 ] && [ "$MEM_KB" -lt 307200 ]; then
      echo "32m"
      return 0
    elif [ "$MEM_KB" -ge 614400 ]; then
      echo "96m"
      return 0
    fi
  fi
  echo "64m"
}
$BB mount -t tmpfs -o size="$TMPFS_SIZE" tmpfs "$RUN_DIR"
`

	legacyV1 := `#!/bin/sh
set -u
BB="${ZTEPLUS_BUSYBOX:-/lxc/lxclower/bin/busybox}"
APP_DIR="${ZTEPLUS_APP_DIR:-/Plugin/apps/zteplus}"
PKG_DIR="${ZTEPLUS_PKG_DIR:-/Plugin/zteplus}"
RUN_DIR="${ZTEPLUS_RUN_DIR:-/var/run/zteplus}"
TMPFS_SIZE="${ZTEPLUS_TMPFS_SIZE:-64m}"
$BB mount -t tmpfs -o size="$TMPFS_SIZE" tmpfs "$RUN_DIR"
`

	alwaysEnough := func(string) (int64, error) { return 8 << 20, nil }

	for name, src := range map[string]string{"v2_detect_64m_96m": legacyV2, "v1_hardcoded_64m": legacyV1} {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "init.sh")
			if err := os.WriteFile(p, []byte(src), 0o755); err != nil {
				t.Fatal(err)
			}
			patched, err := PatchLegacyInitTmpfsScript(p, defaultDevHealFloorBytes, alwaysEnough)
			if err != nil || !patched {
				t.Fatalf("first patch = (%v, %v), want (true, nil)", patched, err)
			}
			gotBytes, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			got := string(gotBytes)
			if !strings.Contains(got, `echo "128m"`) || !strings.Contains(got, `echo "96m"`) || strings.Contains(got, `echo "64m"`) {
				t.Fatalf("patched %s unexpected tmpfs ceilings:\n%s", name, got)
			}
			cmd := exec.Command("/bin/sh", "-n")
			cmd.Stdin = strings.NewReader(got)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("patched %s failed /bin/sh -n: %v\n%s", name, err, string(out))
			}
			// Idempotent second run must perform zero writes.
			patched2, err := PatchLegacyInitTmpfsScript(p, defaultDevHealFloorBytes, alwaysEnough)
			if err != nil || patched2 {
				t.Fatalf("second patch = (%v, %v), want (false, nil)", patched2, err)
			}
		})
	}

	t.Run("rejects_insufficient_flash_headroom", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "init.sh")
		if err := os.WriteFile(p, []byte(legacyV1), 0o755); err != nil {
			t.Fatal(err)
		}
		lowSpace := func(string) (int64, error) { return defaultDevHealFloorBytes - 1, nil }
		patched, err := PatchLegacyInitTmpfsScript(p, defaultDevHealFloorBytes, lowSpace)
		if err == nil || patched {
			t.Fatalf("expected headroom error, got patched=%v err=%v", patched, err)
		}
		got, _ := os.ReadFile(p)
		if string(got) != legacyV1 {
			t.Fatal("init.sh modified despite insufficient flash headroom")
		}
	})

	t.Run("ignores_symlink_and_custom_script", func(t *testing.T) {
		dir := t.TempDir()
		realFile := filepath.Join(dir, "real.sh")
		link := filepath.Join(dir, "init.sh")
		if err := os.WriteFile(realFile, []byte(legacyV1), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realFile, link); err != nil {
			t.Fatal(err)
		}
		patched, err := PatchLegacyInitTmpfsScript(link, defaultDevHealFloorBytes, alwaysEnough)
		if err != nil || patched {
			t.Fatalf("symlink should be ignored: patched=%v err=%v", patched, err)
		}
		custom := filepath.Join(dir, "custom.sh")
		if err := os.WriteFile(custom, []byte("#!/bin/sh\nTMPFS_SIZE=64m\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		patched, err = PatchLegacyInitTmpfsScript(custom, defaultDevHealFloorBytes, alwaysEnough)
		if err != nil || patched {
			t.Fatalf("custom script should be untouched: patched=%v err=%v", patched, err)
		}
	})
}

func TestPatchLegacySSHStartWrapper(t *testing.T) {
	legacyWrapper := "#!/bin/sh\nexport PATH=/sbin:/bin:/usr/sbin:/usr/bin\nexec /bin/sh /Plugin/ssh32/start.sh\n"
	legacySSH := `#!/bin/sh
BASE=/Plugin/ssh32
WAIT=0
while [ "$WAIT" -lt 60 ]; do
    sleep 1
done
"$BASE/dropbear" -p 192.168.5.1:22
`
	modernSSH := `#!/bin/sh
BASE=/Plugin/ssh32
if [ "$1" = "--wait-lan" ]; then
    exit 0
fi
"$BASE/dropbear" -p 192.168.5.1:22
`
	alwaysEnough := func(string) (int64, error) { return 8 << 20, nil }

	t.Run("patches_pre_v237_and_detaches_nonblocking", func(t *testing.T) {
		dir := t.TempDir()
		wrap := filepath.Join(dir, "apps-start.sh")
		sshScript := filepath.Join(dir, "ssh-start.sh")
		if err := os.WriteFile(wrap, []byte(legacyWrapper), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(sshScript, []byte(legacySSH), 0o755); err != nil {
			t.Fatal(err)
		}
		patched, err := PatchLegacySSHStartWrapper(wrap, sshScript, defaultDevHealFloorBytes, alwaysEnough)
		if err != nil || !patched {
			t.Fatalf("first patch = (%v, %v), want (true, nil)", patched, err)
		}
		gotBytes, err := os.ReadFile(wrap)
		if err != nil {
			t.Fatal(err)
		}
		got := string(gotBytes)
		if strings.Contains(got, "exec /bin/sh /Plugin/ssh32/start.sh") || !strings.Contains(got, "\nexit 0\n") {
			t.Fatalf("unexpected patched wrapper:\n%s", got)
		}
		cmd := exec.Command("/bin/sh", "-n")
		cmd.Stdin = strings.NewReader(got)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("patched wrapper failed /bin/sh -n: %v\n%s", err, string(out))
		}
		// Verify detached execution returns immediately while child stays alive.
		pidFile := filepath.Join(dir, "ssh.pid")
		fakeSSH := filepath.Join(dir, "fake-ssh.sh")
		if err := os.WriteFile(fakeSSH, []byte("echo $$ > "+pidFile+"\nsleep 30\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		runScript := strings.ReplaceAll(got, "/Plugin/ssh32/start.sh", fakeSSH)
		start := time.Now()
		if out, err := exec.Command("/bin/sh", "-c", runScript).CombinedOutput(); err != nil || len(out) != 0 {
			t.Fatalf("wrapper run failed: out=%q err=%v", string(out), err)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("patched SSH wrapper blocked caller for %v", elapsed)
		}
		deadline := time.Now().Add(3 * time.Second)
		for {
			if raw, err := os.ReadFile(pidFile); err == nil {
				if n, convErr := strconv.Atoi(strings.TrimSpace(string(raw))); convErr == nil && n > 0 {
					t.Cleanup(func() {
						if p, err := os.FindProcess(n); err == nil {
							_ = p.Kill()
						}
					})
					break
				}
			}
			if time.Now().After(deadline) {
				t.Fatal("detached ssh start script did not launch")
			}
			time.Sleep(10 * time.Millisecond)
		}
		// Second run must be an idempotent no-op.
		if patched2, err := PatchLegacySSHStartWrapper(wrap, sshScript, defaultDevHealFloorBytes, alwaysEnough); err != nil || patched2 {
			t.Fatalf("second patch = (%v, %v), want (false, nil)", patched2, err)
		}
	})

	t.Run("skips_modern_v237_and_low_flash", func(t *testing.T) {
		dir := t.TempDir()
		wrap := filepath.Join(dir, "apps-start.sh")
		sshScript := filepath.Join(dir, "ssh-start.sh")
		if err := os.WriteFile(wrap, []byte(legacyWrapper), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(sshScript, []byte(modernSSH), 0o755); err != nil {
			t.Fatal(err)
		}
		if patched, err := PatchLegacySSHStartWrapper(wrap, sshScript, defaultDevHealFloorBytes, alwaysEnough); err != nil || patched {
			t.Fatalf("modern v2.3.7+ ssh script must not be patched: (%v, %v)", patched, err)
		}
		if err := os.WriteFile(sshScript, []byte(legacySSH), 0o755); err != nil {
			t.Fatal(err)
		}
		lowSpace := func(string) (int64, error) { return defaultDevHealFloorBytes - 1, nil }
		if patched, err := PatchLegacySSHStartWrapper(wrap, sshScript, defaultDevHealFloorBytes, lowSpace); err == nil || patched {
			t.Fatalf("low flash must reject patch: (%v, %v)", patched, err)
		}
	})
}
