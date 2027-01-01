//go:build linux

package workflow

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Run the deployed script with a synthetic /dev and a minimal stock PATH.
// Only the simulated LXC BusyBox provides setsid and pgrep.
type ssh32Boot struct {
	*testing.T
	dir string
}

func newSSH32Boot(t *testing.T) ssh32Boot {
	t.Helper()
	b := ssh32Boot{t, t.TempDir()}
	for _, name := range []string{"dbd", "dev/pts", "bin"} {
		if err := os.MkdirAll(filepath.Join(b.dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"awk", "cat", "chmod", "cp", "date", "grep", "mkdir", "rm", "rmdir", "sed"} {
		path, err := exec.LookPath(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(path, filepath.Join(b.dir, "bin", name)); err != nil {
			t.Fatal(err)
		}
	}
	paths := strings.NewReplacer("/Plugin/ssh32", b.dir, "/var/log", b.dir, "/var/run", b.dir,
		"/lib/ld-linux.so.3", b.dir+"/loader", "/lxc/lxclower/bin/busybox", b.dir+"/bin/busybox",
		"/proc/mounts", b.dir+"/mounts", "/dev/null", "/dev/null", "/dev", b.dir+"/dev")
	b.write("start.sh", paths.Replace(ssh32StartScript))
	b.write("stop.sh", paths.Replace(ssh32StopScript))
	b.write("mounts", "")
	b.write("host_ed25519", "fixture")
	b.write("dbd/authorized_keys", "fixture")
	b.write("dropbear", "#!/bin/sh\nexit 1\n")
	b.write("bin/ifconfig", "#!/bin/sh\n[ \"$1\" = br0 ] && cat addresses\n")
	b.write("bin/sleep", "#!/bin/sh\nexit 0\n")
	b.write("bin/busybox", `#!/bin/sh
case "$1" in
    setsid)
        shift
        case "$*" in
            *--watch-lan*|*--wait-lan*)
                _m="watcher.$$.alive"
                : > "$_m"
                "$@"
                _rc=$?
                rm -f "$_m"
                exit $_rc
                ;;
        esac
        exec "$@"
        ;;
    pgrep) exit 1 ;;
    *) exit 2 ;;
esac
`)
	b.write("loader", `#!/bin/sh
echo "launch $*" >> launches
`)
	t.Cleanup(func() {
		_ = os.WriteFile(filepath.Join(b.dir, "release"), []byte("yes"), 0o644)
		_ = os.Remove(filepath.Join(b.dir, "ssh32-wait"))
		_ = os.Remove(filepath.Join(b.dir, "ssh32-watch"))
		_ = os.RemoveAll(filepath.Join(b.dir, "ssh32.lock"))
		quiet := 0
		for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
			matches, _ := filepath.Glob(filepath.Join(b.dir, "watcher.*.alive"))
			if len(matches) == 0 {
				quiet++
				if quiet >= 2 {
					break
				}
			} else {
				quiet = 0
			}
			time.Sleep(25 * time.Millisecond)
		}
	})
	return b
}

func (b ssh32Boot) write(name, data string) {
	b.Helper()
	if err := os.WriteFile(filepath.Join(b.dir, name), []byte(data), 0o755); err != nil {
		b.Fatal(err)
	}
}

func (b ssh32Boot) run(script string) {
	b.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", script)
	cmd.Dir, cmd.Env = b.dir, []string{"PATH=" + b.dir + "/bin"}
	if out, err := cmd.CombinedOutput(); err != nil {
		b.Fatalf("%s: %v %s", script, err, out)
	}
}

func (b ssh32Boot) waitFor(name, marker string) string {
	b.Helper()
	for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); {
		out, _ := os.ReadFile(filepath.Join(b.dir, name))
		if strings.Contains(string(out), marker) {
			return string(out)
		}
		time.Sleep(10 * time.Millisecond)
	}
	log, _ := os.ReadFile(filepath.Join(b.dir, "ssh-boot.log"))
	b.Fatalf("timed out waiting for %q in %s, boot log: %s", marker, name, log)
	return ""
}

func TestSSH32BindsAllBr0AddressesCapped(t *testing.T) {
	b := newSSH32Boot(t)
	b.write("addresses", " inet addr:0.0.0.0\n inet addr:127.0.0.1\n inet addr:192.0.2.7\n")
	b.write("bin/ip", "#!/bin/sh\nprintf '    inet 192.0.2.7/24 scope global br0\\n    inet 192.0.2.8/24 scope global secondary br0:2\\n    inet 192.0.2.9/24 scope global secondary br0:3\\n    inet 192.0.2.10/24 scope global secondary br0:4\\n    inet 192.0.2.11/24 scope global secondary br0:5\\n'\n")
	b.run("start.sh")
	args := b.waitFor("launches", "launch")
	want := " -p 192.0.2.7:22 -p 192.0.2.8:22 -p 192.0.2.9:22 -p 192.0.2.10:22 -p 127.0.0.1:22 -s "
	if !strings.Contains(args, want) || strings.Count(args, " -p ") != 5 {
		t.Fatalf("invalid multi-IP br0 binding: %s", args)
	}
	if strings.Contains(args, "192.0.2.11:22") || strings.Contains(args, "0.0.0.0:22") {
		t.Fatalf("must cap at 4 br0 IPs and skip 0.0.0.0: %s", args)
	}
}

func TestPluginInfoInitDoesNotInheritControlPipe(t *testing.T) {
	dir := t.TempDir()
	wrapper := strings.NewReplacer("/Plugin/apps/zteplus", dir, "/var/log", dir).Replace(string(startWrapper("zteplus")))
	marker := filepath.Join(dir, "done")
	init := "if read -r input; then echo bad > " + marker + "; exit 2; fi\necho stdout\necho stderr >&2\necho ok > " + marker + "\n"
	if err := os.WriteFile(filepath.Join(dir, "init.sh"), []byte(init), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/bin/sh", "-c", wrapper)
	cmd.Stdin = strings.NewReader("parent input\n")
	if out, err := cmd.CombinedOutput(); err != nil || len(out) != 0 {
		t.Fatalf("init inherited PluginInfo pipes: %q, %v", out, err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		raw, err := os.ReadFile(marker)
		if err == nil {
			if strings.TrimSpace(string(raw)) != "ok" {
				t.Fatalf("init.sh inherited stdin from PluginInfo wrapper: marker=%q", string(raw))
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("detached init.sh did not run after wrapper exited")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestPluginInfoStartWrapperReturnsImmediately(t *testing.T) {
	dir := t.TempDir()
	wrapper := strings.NewReplacer("/Plugin/apps/zteplus", dir, "/var/log", dir).Replace(string(startWrapper("zteplus")))
	pidFile := filepath.Join(dir, "init.pid")
	init := "echo $$ > " + pidFile + "\nsleep 30\n"
	if err := os.WriteFile(filepath.Join(dir, "init.sh"), []byte(init), 0o755); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	cmd := exec.Command("/bin/sh", "-c", wrapper)
	if out, err := cmd.CombinedOutput(); err != nil || len(out) != 0 {
		t.Fatalf("startWrapper failed: out=%q err=%v", out, err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("startWrapper blocked PluginInfo caller for %v (must detach and exit 0 immediately)", elapsed)
	}
	deadline := time.Now().Add(3 * time.Second)
	var pid int
	for {
		raw, err := os.ReadFile(pidFile)
		if err == nil {
			if n, convErr := strconv.Atoi(strings.TrimSpace(string(raw))); convErr == nil && n > 0 {
				pid = n
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("detached init.sh did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Cleanup(func() {
		if p, err := os.FindProcess(pid); err == nil {
			_ = p.Kill()
		}
	})
}

func TestSSH32UsesIPWhenIfconfigHasNoAddress(t *testing.T) {
	b := newSSH32Boot(t)
	b.write("addresses", " inet addr:0.0.0.0\n")
	b.write("bin/ip", "#!/bin/sh\necho '    inet 192.0.2.45/24 scope global br0'\n")
	b.run("start.sh")
	if args := b.waitFor("launches", "launch"); !strings.Contains(args, " -p 192.0.2.45:22 ") {
		t.Fatalf("missing fallback address: %s", args)
	}
}

func TestSSH32DeferredBoot(t *testing.T) {
	for _, name := range []string{"DHCP after PluginInfo returns", "stop before DHCP", "replace waiter"} {
		t.Run(name, func(t *testing.T) {
			b := newSSH32Boot(t)
			b.write("addresses", " inet addr:0.0.0.0\n")
			b.write("bin/sleep", `#!/bin/sh
[ "$1" = 1 ] && exit 0
[ ! -e release ] && echo waiting > state
while [ -e start.sh ] && [ ! -e release ]; do /bin/sleep 0.01; done
`)
			b.run("start.sh")
			b.waitFor("state", "waiting")
			if name == "stop before DHCP" {
				b.run("stop.sh")
			}
			b.write("addresses", " inet 192.0.2.11/24 scope global br0\n")
			if name == "replace waiter" {
				b.run("start.sh")
			}
			b.write("release", "yes")
			if name != "DHCP after PluginInfo returns" {
				b.waitFor("ssh-boot.log", "cancelled")
			}
			if name == "stop before DHCP" {
				if _, err := os.Stat(filepath.Join(b.dir, "launches")); !os.IsNotExist(err) {
					t.Fatal("stopped service restarted")
				}
			} else if args := b.waitFor("launches", "launch"); !strings.Contains(args, " -p 192.0.2.11:22 ") || strings.Count(args, "launch") != 1 {
				t.Fatalf("wrong address after DHCP: %s", args)
			}
		})
	}
}

func TestSSH32NoDHCPThenRetry(t *testing.T) {
	b := newSSH32Boot(t)
	b.write("addresses", "")
	b.run("start.sh")
	b.waitFor("ssh-boot.log", "no br0 IPv4")
	b.write("addresses", " inet addr:192.0.2.12\n")
	b.run("start.sh")
	args := b.waitFor("launches", "launch")
	if !strings.Contains(args, " -p 192.0.2.12:22 ") || strings.Count(args, "launch") != 1 {
		t.Fatalf("unexpected launch: %s", args)
	}
}

func TestSSH32DevOverlay(t *testing.T) {
	for _, scenario := range []string{"static", "submount", "socket", "mount-failed", "copy-failed"} {
		t.Run(scenario, func(t *testing.T) {
			b := newSSH32Boot(t)
			b.write("addresses", " inet addr:192.0.2.7\n")
			if err := os.Remove(filepath.Join(b.dir, "dev/pts")); err != nil {
				t.Fatal(err)
			}
			b.write("dev/boardcfg", "factory")
			b.write("bin/mount", `#!/bin/sh
echo "$4" >> targets
case "$4" in *devtmp-*) [ ! -e fail-mount ] ;; esac
`)
			switch scenario {
			case "submount":
				b.write("mounts", "tmpfs "+b.dir+"/dev/shm tmpfs rw 0 0\n")
			case "socket":
				l, err := net.Listen("unix", filepath.Join(b.dir, "dev/log"))
				if err != nil {
					t.Fatal(err)
				}
				defer l.Close()
			case "mount-failed":
				b.write("fail-mount", "yes")
			case "copy-failed":
				if err := os.Remove(filepath.Join(b.dir, "bin/cp")); err != nil {
					t.Fatal(err)
				}
			}
			b.run("start.sh")
			b.waitFor("launches", "launch")
			targets, _ := os.ReadFile(filepath.Join(b.dir, "targets"))
			overlay := strings.Contains(string(targets), b.dir+"/dev\n")
			if overlay != (scenario == "static") {
				t.Fatalf("unexpected mount targets: %s", targets)
			}
		})
	}
}

func TestSSH32RebindsWhenBridgeIPChanges(t *testing.T) {
	b := newSSH32Boot(t)
	b.write("addresses", " inet addr:192.168.5.1\n")
	// On the first watcher sleep (5s), simulate AP/bridge DHCP changing br0
	// from factory 192.168.5.1 to upstream 192.0.2.33.
	b.write("bin/sleep", `#!/bin/sh
if [ "$1" = 5 ] && [ ! -e switched ]; then
    echo yes > switched
    printf ' inet addr:192.0.2.33\n' > addresses
fi
exit 0
`)
	b.run("start.sh")
	b.waitFor("launches", "192.0.2.33:22")
	args, _ := os.ReadFile(filepath.Join(b.dir, "launches"))
	if !strings.Contains(string(args), " -p 192.168.5.1:22 -p 127.0.0.1:22 ") ||
		!strings.Contains(string(args), " -p 192.0.2.33:22 -p 127.0.0.1:22 ") {
		t.Fatalf("expected initial 192.168.5.1 bind followed by 192.0.2.33 rebind, got:\n%s", args)
	}
	logBytes, _ := os.ReadFile(filepath.Join(b.dir, "ssh-boot.log"))
	if !strings.Contains(string(logBytes), "br0 IPv4 changed (192.168.5.1 -> 192.0.2.33); rebinding") {
		t.Fatalf("expected rebind log line, got:\n%s", logBytes)
	}
}
