package workflow

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zteplus-companion/core/telnet"
)

func TestUnknownControlResultNeverReplays(t *testing.T) {
	for _, fail := range []string{"mkdir /tmp/.zteplus-maintenance", "ctl auth", "/proc/self/stat"} {
		tr := newPWFakeTransport()
		hit := false
		tr.onRun = func(cmd string) (string, string, int, error) {
			if strings.Contains(cmd, fail) {
				hit = true
				return "", "", 1, errors.New("unknown")
			}
			if strings.Contains(cmd, "ctl.sock") && fail == "ctl auth" {
				return runtimeDir + "/bin/zteplus", "", 0, nil
			}
			if strings.Contains(cmd, "test -f "+ConfigPath) {
				return "yes", "", 0, nil
			}
			return "", "", 0, nil
		}
		_, err := ResetPanelPassword(context.Background(), Request{ProfileID: "be5100"}, Deps{OpenSSH: func(context.Context, Request) (Transport, error) { return tr, nil }, Probe: func(context.Context, string, int, time.Duration) bool { return false }}, ResetPanelPasswordOptions{Clear: true}, nil)
		if err == nil || !hit || tr.files[ConfigPath+".pwtmp"] != nil {
			t.Fatalf("unverified %s hit=%v err=%v", fail, hit, err)
		}
	}
}

func TestAcquireMaintenanceDistinguishesTransportErrorFromBusyLock(t *testing.T) {
	trErr := newPWFakeTransport()
	transportBoom := errors.New("telnet: command timed out after 10s")
	trErr.onRun = func(cmd string) (string, string, int, error) {
		return "", "", 1, transportBoom
	}
	if _, err := acquireMaintenance(context.Background(), trErr); !errors.Is(err, transportBoom) {
		t.Fatalf("transport failure = %v, want wrapped %v", err, transportBoom)
	}

	trBusy := newPWFakeTransport()
	trBusy.onRun = func(cmd string) (string, string, int, error) {
		return "", "", 1, nil
	}
	if _, err := acquireMaintenance(context.Background(), trBusy); err == nil || !strings.Contains(err.Error(), "无法取得维护锁") {
		t.Fatalf("busy lock = %v, want lock contention error", err)
	}
}

func TestOpenWriteTransportRetriesPostRebootUnreadyTelnetShell(t *testing.T) {
	workDir := t.TempDir()
	stockBlob := newStockConfig(t)
	web := &fakeWeb{password: "pw", configBlob: stockBlob, deviceInfo: WebDeviceInfo{Model: "ZXSLC SR7100", Firmware: "V1.0.0.4B8.8000"}}

	attempts := 0
	deps := Deps{
		NewWeb: func(Request) WebAPI { return web },
		OpenTelnet: func(context.Context, Request) (Transport, error) {
			attempts++
			tr := newPWFakeTransport()
			tr.onRun = func(cmd string) (string, string, int, error) {
				if cmd == postRebootFlashReadyCmd {
					return "/Plugin rw\nREADY", "", 0, nil
				}
				return "", "", 0, nil
			}
			if attempts == 1 {
				tr.onRun = func(cmd string) (string, string, int, error) {
					return "", "", 1, errors.New("telnet: connection closed")
				}
			}
			return tr, nil
		},
		Probe: func(context.Context, string, int, time.Duration) bool { return false },
		Sleep: func(context.Context, time.Duration) error { return nil },
	}
	req := Request{Host: "192.168.5.1", WebPassword: "pw", WorkDir: workDir, ProfileID: "be5100"}
	backup, err := BackupStock(context.Background(), req, deps, nil)
	if err != nil {
		t.Fatalf("BackupStock: %v", err)
	}
	tr, telBoot, rebooted, _, err := openWriteTransportDetailed(context.Background(), req, deps, backup, nil)
	if err != nil {
		t.Fatalf("openWriteTransportDetailed failed: %v", err)
	}
	_ = tr.Close()
	if !telBoot || !rebooted || attempts != 2 {
		t.Fatalf("got telBoot=%v rebooted=%v attempts=%d, want true/true/2", telBoot, rebooted, attempts)
	}
}

func TestOpenWriteTransportFailsFastOnRepeatedTelnetShellTimeout(t *testing.T) {
	workDir := t.TempDir()
	stockBlob := newStockConfig(t)
	web := &fakeWeb{password: "pw", configBlob: stockBlob, deviceInfo: WebDeviceInfo{Model: "ZXSLC SR7100", Firmware: "V1.0.0.4B8.8000"}}

	attempts := 0
	deps := Deps{
		NewWeb: func(Request) WebAPI { return web },
		OpenTelnet: func(context.Context, Request) (Transport, error) {
			attempts++
			tr := newPWFakeTransport()
			tr.onRun = func(cmd string) (string, string, int, error) {
				return "", "", 1, fmt.Errorf("%w after 10s", telnet.ErrTimeout)
			}
			return tr, nil
		},
		Probe: func(context.Context, string, int, time.Duration) bool { return false },
		Sleep: func(context.Context, time.Duration) error { return nil },
	}
	req := Request{Host: "192.168.5.1", WebPassword: "pw", WorkDir: workDir, ProfileID: "be5100"}
	backup, err := BackupStock(context.Background(), req, deps, nil)
	if err != nil {
		t.Fatalf("BackupStock: %v", err)
	}
	_, _, _, _, err = openWriteTransportDetailed(context.Background(), req, deps, backup, nil)
	if err == nil || !strings.Contains(err.Error(), "Shell 未就绪") {
		t.Fatalf("err = %v, want shell readiness timeout error", err)
	}
	if attempts != 2 {
		t.Fatalf("attempts = %d, want fast break at 2", attempts)
	}
}

type hostKeyTransport struct {
	Transport
	fp string
}

func (h *hostKeyTransport) HostKeyFingerprint() string { return h.fp }

func TestAcquireMaintenanceReconnectBehavior(t *testing.T) {
	t.Run("reconnects with pinned host key after transport drop", func(t *testing.T) {
		dropped := newPWFakeTransport()
		dropped.onRun = func(cmd string) (string, string, int, error) {
			if strings.Contains(cmd, "mkdir "+maintenancePath) {
				return "", "", 0, nil
			}
			return "", "", 1, errors.New("ssh: broken pipe")
		}
		primary := &hostKeyTransport{Transport: dropped, fp: "SHA256:router-fp-test"}

		reconnectedRemove := false
		var seenHostKey string
		fresh := newPWFakeTransport()
		fresh.onRun = func(cmd string) (string, string, int, error) {
			if strings.Contains(cmd, "rmdir "+maintenancePath) {
				reconnectedRemove = true
				return "", "", 0, nil
			}
			return "", "", 0, nil
		}

		deps := Deps{
			OpenSSH: func(_ context.Context, r Request) (Transport, error) {
				seenHostKey = r.SSHHostKey
				return fresh, nil
			},
		}
		release, err := acquireMaintenanceWithReconnect(
			context.Background(),
			primary,
			sshMaintenanceReconnect(Request{Host: "192.168.5.1"}, primary, deps),
		)
		if err != nil {
			t.Fatalf("acquireMaintenanceWithReconnect: %v", err)
		}
		release()
		if !reconnectedRemove {
			t.Fatal("expected maintenance lock release to reconnect and remove lock after transport drop")
		}
		if seenHostKey != "SHA256:router-fp-test" {
			t.Fatalf("reconnect SSHHostKey = %q, want pinned live fingerprint", seenHostKey)
		}
	})

	t.Run("does not reconnect when transport is alive and rmdir returns nonzero", func(t *testing.T) {
		alive := newPWFakeTransport()
		alive.onRun = func(cmd string) (string, string, int, error) {
			if strings.Contains(cmd, "rmdir "+maintenancePath) {
				return "", "", 3, nil
			}
			return "", "", 0, nil
		}
		reconnected := false
		err := releaseMaintenance(alive, "0123456789abcdef", func(context.Context) (Transport, func(), error) {
			reconnected = true
			return alive, func() {}, nil
		})
		if err == nil || !strings.Contains(err.Error(), "归属不匹配") {
			t.Fatalf("expected ownership mismatch error, got %v", err)
		}
		if reconnected {
			t.Fatal("should not reconnect when primary transport succeeded with rc!=0")
		}
	})
}

func TestReleaseMaintenanceOwnerTokenPreventsStealingNextLock(t *testing.T) {
	if _, err := exec.LookPath("/bin/sh"); err != nil {
		t.Skip("requires POSIX sh")
	}

	makeShTransport := func(lockDir string, dropOnRelease bool) *pwFakeTransport {
		sh := shEvalTransport{}
		tr := newPWFakeTransport()
		tr.onRun = func(cmd string) (string, string, int, error) {
			mapped := strings.ReplaceAll(cmd, maintenancePath, lockDir)
			out, stderr, rc, err := sh.Run(context.Background(), mapped)
			if dropOnRelease && strings.Contains(cmd, "rmdir "+maintenancePath) {
				return out, stderr, 1, errors.New("ssh: lost exit status after remote rmdir")
			}
			return out, stderr, rc, err
		}
		return tr
	}

	t.Run("reconnect never deletes another client's active lock", func(t *testing.T) {
		lockDir := filepath.Join(t.TempDir(), "lock")
		var releaseB func()
		ownerA, err := takeMaintenance(context.Background(), makeShTransport(lockDir, false))
		if err != nil {
			t.Fatalf("A takeMaintenance: %v", err)
		}
		// Primary release actually removes A's lock on the router, then SSH
		// drops before returning rc=0. Before A reconnects, B acquires the lock.
		releaseErr := releaseMaintenance(makeShTransport(lockDir, true), ownerA, func(context.Context) (Transport, func(), error) {
			var bErr error
			releaseB, bErr = acquireMaintenance(context.Background(), makeShTransport(lockDir, false))
			if bErr != nil {
				return nil, nil, bErr
			}
			return makeShTransport(lockDir, false), func() {}, nil
		})
		if releaseErr == nil || !strings.Contains(releaseErr.Error(), "归属不匹配") {
			t.Fatalf("expected ownership mismatch when B now holds the lock, got %v", releaseErr)
		}
		if releaseB == nil {
			t.Fatal("B did not acquire lock")
		}
		defer releaseB()

		// B's lock must still exist and block client C.
		if _, err := acquireMaintenance(context.Background(), makeShTransport(lockDir, false)); err == nil {
			t.Fatal("C acquired lock while B was still active (A's reconnect stole B's lock)")
		}
		releaseB()
		if _, statErr := os.Stat(lockDir); !os.IsNotExist(statErr) {
			t.Fatalf("expected B's release to remove lockDir, stat err=%v", statErr)
		}
	})

	t.Run("reconnect succeeds cleanly when dropped release already cleared lock and no one reacquired", func(t *testing.T) {
		lockDir := filepath.Join(t.TempDir(), "lock")
		ownerA, err := takeMaintenance(context.Background(), makeShTransport(lockDir, false))
		if err != nil {
			t.Fatalf("A takeMaintenance: %v", err)
		}
		if err := releaseMaintenance(makeShTransport(lockDir, true), ownerA, func(context.Context) (Transport, func(), error) {
			return makeShTransport(lockDir, false), func() {}, nil
		}); err != nil {
			t.Fatalf("expected clean release when lock already gone, got %v", err)
		}
	})

	t.Run("reconnect preserves legacy empty-dir lock without owner file", func(t *testing.T) {
		lockDir := filepath.Join(t.TempDir(), "lock")
		ownerA, err := takeMaintenance(context.Background(), makeShTransport(lockDir, false))
		if err != nil {
			t.Fatalf("A takeMaintenance: %v", err)
		}
		err = releaseMaintenance(makeShTransport(lockDir, true), ownerA, func(context.Context) (Transport, func(), error) {
			// Simulate an older toolbox creating a bare /tmp/.zteplus-maintenance directory.
			if mkErr := os.Mkdir(lockDir, 0o700); mkErr != nil {
				return nil, nil, mkErr
			}
			return makeShTransport(lockDir, false), func() {}, nil
		})
		if err == nil || !strings.Contains(err.Error(), "归属不匹配") {
			t.Fatalf("expected ownership mismatch for legacy lock, got %v", err)
		}
		if _, statErr := os.Stat(lockDir); statErr != nil {
			t.Fatalf("legacy lock dir was unexpectedly removed: %v", statErr)
		}
	})
}

func TestInstallPreflightDownloadFailureNeverAcquiresMaintenanceLock(t *testing.T) {
	env := newTestEnv(t)
	downloadCalls := 0
	env.deps.DownloadArtifact = func(context.Context, string, string) ([]byte, error) {
		downloadCalls++
		return nil, errors.New("network unreachable")
	}
	_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
		ManifestURL: "https://example.invalid/manifest.json",
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "network unreachable") {
		t.Fatalf("InstallZTEPlus err = %v, want network unreachable", err)
	}
	if downloadCalls == 0 {
		t.Fatal("expected DownloadArtifact to be invoked before aborting")
	}
	if env.shell.wroteCommand(maintenancePath) {
		t.Fatal("InstallZTEPlus acquired /tmp/.zteplus-maintenance before remote artifact download completed")
	}
}

func TestInstallConcurrentInstallPreservesPeersConfigAndPluginRow(t *testing.T) {
	for _, lateFail := range []bool{false, true} {
		name := "commit"
		if lateFail {
			name = "rollback"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			a, b := newTestEnv(t), newTestEnv(t)
			b.shell = a.shell
			daemon, _ := installFixtures(t)
			started := false
			a.shell.onRun = func(cmd string) {
				if strings.Contains(cmd, "nohup /bin/sh "+AppDir+"/start.sh") {
					started = true
				}
				if strings.Contains(cmd, "pkill") {
					started = false
				}
			}
			a.deps.Probe = func(_ context.Context, _ string, port int, _ time.Duration) bool {
				return port == ConsolePort && started && !lateFail
			}
			b.deps.Probe = func(_ context.Context, _ string, port int, _ time.Duration) bool {
				return port == ConsolePort && started
			}
			a.deps.DownloadArtifact = func(_ context.Context, url, _ string) ([]byte, error) {
				if strings.HasSuffix(url, "manifest.json") {
					return []byte(`{"version":"0.4.0","files":[{"name":"zteplus.xz","kind":"zteplus","sha256":"` + strings.Repeat("a", 64) + `","url":"https://example/zteplus.xz"}]}`), nil
				}
				if !strings.HasSuffix(url, "zteplus.xz") {
					return nil, errors.New("unexpected url: " + url)
				}
				if a.shell.wroteCommand("mkdir " + maintenancePath) {
					t.Fatal("client A acquired maintenance lock before download completed")
				}
				// Client B completes a full install and writes custom config + ads
				// while client A is still downloading outside the lock.
				r, err := InstallZTEPlus(ctx, b.req(), b.deps, InstallOptions{ZteplusXZPath: daemon}, nil)
				if err != nil || !r.Installed || findPluginRow(a.shell.pluginRows, "zteplus") == nil {
					t.Fatalf("peer install B failed: %v", err)
				}
				a.shell.files[ConfigPath] = []byte(`{"auth":{"setup_complete":true},"review":"B"}`)
				a.shell.files[RulesDir+"/ads.txt"] = []byte("example.invalid")
				a.shell.uploads = nil
				return []byte("\xfd7zXZ\x00daemon"), nil
			}

			r, err := InstallZTEPlus(ctx, a.req(), a.deps, InstallOptions{
				ConfigMode:  "auto",
				ManifestURL: "https://example/manifest.json",
			}, nil)
			if lateFail {
				if err == nil {
					t.Fatal("expected late readiness failure to trigger rollback")
				}
				if findPluginRow(a.shell.pluginRows, "zteplus") == nil {
					t.Fatal("client A rollback deleted client B's pre-existing PluginInfo row")
				}
			} else {
				if err != nil {
					t.Fatalf("client A install failed: %v", err)
				}
				if !r.ConfigPreserved {
					t.Fatal("client A did not preserve client B's config after acquiring lock")
				}
				if a.shell.uploadedIndex(ConfigPath) >= 0 || a.shell.uploadedIndex(RulesDir+"/ads.txt") >= 0 {
					t.Fatal("client A overwrote client B's config.json or ads.txt")
				}
				if !strings.Contains(string(a.shell.files[ConfigPath]), `"review":"B"`) {
					t.Fatalf("client B config lost: %s", string(a.shell.files[ConfigPath]))
				}
				if string(a.shell.files[RulesDir+"/ads.txt"]) != "example.invalid" {
					t.Fatalf("client B ads.txt lost: %s", string(a.shell.files[RulesDir+"/ads.txt"]))
				}
				if _, statErr := os.Stat(filepath.Join(r.BackupDir, "zteplus-config.json.bak")); statErr != nil {
					t.Fatalf("client A did not back up client B's config locally: %v", statErr)
				}
			}
		})
	}
}
