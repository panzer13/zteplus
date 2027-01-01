package workflow

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"zteplus-companion/core/telnet"
)

type timeoutRecord struct {
	cmd     string
	timeout time.Duration
}

type timeoutInjectTransport struct {
	Transport
	onCmd          func(cmd string) error
	minTimeoutSeen []timeoutRecord
}

func (t *timeoutInjectTransport) Run(ctx context.Context, cmd string) (string, string, int, error) {
	if t.onCmd != nil {
		if err := t.onCmd(cmd); err != nil {
			return "", "", 1, err
		}
	}
	return t.Transport.Run(ctx, cmd)
}

func (t *timeoutInjectTransport) RunWithTimeout(ctx context.Context, cmd string, timeout time.Duration) (string, string, int, error) {
	t.minTimeoutSeen = append(t.minTimeoutSeen, timeoutRecord{cmd: cmd, timeout: timeout})
	return t.Run(ctx, cmd)
}

func TestUploadFileLiteCurlTimeoutPropagatesAndDisablesBatchHTTPPull(t *testing.T) {
	origHook := liteEphemeralServerHook
	defer func() { liteEphemeralServerHook = origHook }()

	var serverStarts atomic.Int32
	liteEphemeralServerHook = func(host string, data []byte) (string, func(), error) {
		serverStarts.Add(1)
		return "http://127.0.0.1:65432/test", func() {}, nil
	}

	sh := newLiteFakeShell(8192)
	injected := &timeoutInjectTransport{
		Transport: sh,
		onCmd: func(cmd string) error {
			if strings.HasPrefix(cmd, "curl ") {
				return fmt.Errorf("%w after 15s", telnet.ErrTimeout)
			}
			return nil
		},
	}

	batchCtx := withLiteHTTPPullState(context.Background())
	err := uploadFileLite(batchCtx, injected, "127.0.0.1", "/owdptsplugin/bin/owdpts/bin/.version", []byte("99.0.0\n"), 0o644)
	if !errors.Is(err, telnet.ErrTimeout) {
		t.Fatalf("uploadFileLite curl timeout err = %v, want telnet.ErrTimeout", err)
	}
	// Must NOT have continued writing printf chunks onto the poisoned Telnet stream.
	for _, cmd := range sh.seen {
		if strings.HasPrefix(cmd, "printf '") || strings.HasPrefix(cmd, "true > ") || strings.HasPrefix(cmd, ": > ") {
			t.Fatalf("uploadFileLite sent follow-up command %q after curl transport timeout", cmd)
		}
	}
	// Verify per-command timeouts explicitly: curl gets >= 15s (> --max-time 8) and mkdir gets >= 25s.
	foundCurlTimeout := false
	foundMkdirTimeout := false
	for _, rec := range injected.minTimeoutSeen {
		if strings.HasPrefix(rec.cmd, "curl ") && rec.timeout >= liteTelnetCurlTimeout {
			foundCurlTimeout = true
		}
		if strings.HasPrefix(rec.cmd, "mkdir -p ") && rec.timeout >= liteTelnetWriteTimeout {
			foundMkdirTimeout = true
		}
	}
	if !foundCurlTimeout || !foundMkdirTimeout {
		t.Fatalf("expected curl>=%s (%v) and mkdir>=%s (%v), got %+v",
			liteTelnetCurlTimeout, foundCurlTimeout, liteTelnetWriteTimeout, foundMkdirTimeout, injected.minTimeoutSeen)
	}
	if !liteHTTPPullDisabled(batchCtx) {
		t.Fatal("expected batch HTTP pull to be disabled after curl transport timeout")
	}

	// Next upload in the same batch (e.g. after reconnect) skips curl immediately.
	sh2 := newLiteFakeShell(8192)
	if err := uploadFileLite(batchCtx, sh2, "127.0.0.1", "/owdptsplugin/bin/owdpts/bin/.version", []byte("99.0.0\n"), 0o644); err != nil {
		t.Fatalf("retry uploadFileLite: %v", err)
	}
	if serverStarts.Load() != 1 {
		t.Fatalf("ephemeral server started %d times, want 1 (skipped after failure)", serverStarts.Load())
	}
	if string(sh2.files["/owdptsplugin/bin/owdpts/bin/.version"]) != "99.0.0\n" {
		t.Fatalf("uploaded content = %q", sh2.files["/owdptsplugin/bin/owdpts/bin/.version"])
	}
}

func TestUploadFileLiteSkipsCurlAcrossBatchAfterNonZeroExit(t *testing.T) {
	origHook := liteEphemeralServerHook
	defer func() { liteEphemeralServerHook = origHook }()

	var serverStarts atomic.Int32
	liteEphemeralServerHook = func(host string, data []byte) (string, func(), error) {
		serverStarts.Add(1)
		return "http://127.0.0.1:65432/test", func() {}, nil
	}

	sh := newLiteFakeShell(8192)
	sh.failCurl = true
	batchCtx := withLiteHTTPPullState(context.Background())

	for _, name := range []string{"a.txt", "b.txt", "c.txt"} {
		path := "/owdptsplugin/bin/owdpts/" + name
		if err := uploadFileLite(batchCtx, sh, "127.0.0.1", path, []byte("hello-"+name), 0o644); err != nil {
			t.Fatalf("upload %s: %v", name, err)
		}
		if string(sh.files[path]) != "hello-"+name {
			t.Fatalf("%s content mismatch: %q", name, sh.files[path])
		}
	}
	if serverStarts.Load() != 1 {
		t.Fatalf("curl attempted %d times across 3 files after first failure, want 1", serverStarts.Load())
	}
}

func TestSetupSSHLiteRetriesAfterTransientTelnetTimeoutOnOwdptsVersion(t *testing.T) {
	origHook := liteEphemeralServerHook
	liteEphemeralServerHook = makeLoopbackHTTPPullHook(t)
	defer func() { liteEphemeralServerHook = origHook }()

	workDir := t.TempDir()
	blob := syntheticSR6211ConfigBlob(t, false)
	sh := newSR6211FakeShell(4700)
	web := &fakeWeb{
		password:   "stock-admin-password",
		configBlob: blob,
		deviceInfo: WebDeviceInfo{Model: "ZXSLC SR6211", Firmware: "V1.0.0.7B6.8000"},
	}

	var telnetOpens atomic.Int32
	var sshReady atomic.Bool
	var injectedOnce atomic.Bool

	deps := Deps{
		NewWeb: func(Request) WebAPI { return web },
		OpenSSH: func(ctx context.Context, req Request) (Transport, error) {
			if !sshReady.Load() {
				return nil, errors.New("ssh not running yet")
			}
			return sh, nil
		},
		OpenTelnet: func(ctx context.Context, req Request) (Transport, error) {
			n := telnetOpens.Add(1)
			if n == 1 {
				// Simulate Issue #29: first Telnet session times out specifically when
				// writing /owdptsplugin/bin/owdpts/bin/.version after /status writes.
				return &timeoutInjectTransport{
					Transport: sh,
					onCmd: func(cmd string) error {
						if strings.Contains(cmd, "/owdptsplugin/bin/owdpts/bin/.version") && injectedOnce.CompareAndSwap(false, true) {
							return fmt.Errorf("%w after 10s", telnet.ErrTimeout)
						}
						return nil
					},
				}, nil
			}
			// Reconnected Telnet session succeeds cleanly and starts Dropbear.
			return &timeoutInjectTransport{
				Transport: sh,
				onCmd: func(cmd string) error {
					if strings.Contains(cmd, liteSSHStartPath) {
						sshReady.Store(true)
					}
					return nil
				},
			}, nil
		},
		Probe: func(context.Context, string, int, time.Duration) bool { return sshReady.Load() },
		Sleep: func(ctx context.Context, d time.Duration) error { return nil },
	}

	req := Request{
		Host:        "192.168.5.1",
		ProfileID:   "sr6211",
		WebPassword: "stock-admin-password",
		WorkDir:     workDir,
		SSHKeyPath:  filepath.Join(workDir, "keys", "zteplus_ed25519"),
	}
	res, err := SetupSSH(context.Background(), req, deps, SetupSSHOptions{LockUpgrade: true}, nil)
	if err != nil {
		t.Fatalf("SetupSSH(SR6211 with transient .version timeout) failed: %v", err)
	}
	if !res.Verified {
		t.Fatal("expected SSH verified after automatic reconnect retry")
	}
	if !injectedOnce.Load() {
		t.Fatal("expected timeout fault to be injected on /owdptsplugin/bin/owdpts/bin/.version")
	}
	if got := telnetOpens.Load(); got != 2 {
		t.Fatalf("OpenTelnet calls = %d, want 2 (initial + reconnect without reboot)", got)
	}
	if string(sh.files[LiteHookDir+"/bin/.version"]) != liteHookVersionContent {
		t.Fatalf(".version content = %q, want %q", sh.files[LiteHookDir+"/bin/.version"], liteHookVersionContent)
	}
}

type uploadFaultTransport struct {
	Transport
	onUpload func(remotePath string) error
}

func (u *uploadFaultTransport) UploadBytes(ctx context.Context, remotePath string, data []byte, perm uint32) error {
	if u.onUpload != nil {
		if err := u.onUpload(remotePath); err != nil {
			return err
		}
	}
	return u.Transport.UploadBytes(ctx, remotePath, data, perm)
}

func TestSetupSSHRetriesAfterTransientTelnetTimeoutOnPluginPlatform(t *testing.T) {
	workDir := t.TempDir()
	stockBlob := newStockConfig(t)
	web := &fakeWeb{
		password:   "stock-admin-password",
		configBlob: stockBlob,
		deviceInfo: WebDeviceInfo{Model: "ZXSLC SR7100", Firmware: "V1.0.0.4B8.8000"},
	}
	sh := newFakeShell()

	var telnetOpens atomic.Int32
	var sshReady atomic.Bool
	var injectedOnce atomic.Bool

	deps := Deps{
		NewWeb: func(Request) WebAPI { return web },
		OpenSSH: func(ctx context.Context, req Request) (Transport, error) {
			if !sshReady.Load() {
				return nil, errors.New("ssh not running yet")
			}
			return sh, nil
		},
		OpenTelnet: func(ctx context.Context, req Request) (Transport, error) {
			n := telnetOpens.Add(1)
			if n == 1 {
				return &uploadFaultTransport{
					Transport: sh,
					onUpload: func(remotePath string) error {
						if strings.HasSuffix(remotePath, "/start.sh") && injectedOnce.CompareAndSwap(false, true) {
							return fmt.Errorf("%w after 10s", telnet.ErrTimeout)
						}
						return nil
					},
				}, nil
			}
			return &timeoutInjectTransport{
				Transport: sh,
				onCmd: func(cmd string) error {
					if strings.Contains(cmd, SSH32Dir+"/start.sh") {
						sshReady.Store(true)
					}
					return nil
				},
			}, nil
		},
		Probe: func(context.Context, string, int, time.Duration) bool { return sshReady.Load() },
		Sleep: func(ctx context.Context, d time.Duration) error { return nil },
	}

	req := Request{
		Host:        "192.168.5.1",
		ProfileID:   "be5100",
		WebPassword: "stock-admin-password",
		WorkDir:     workDir,
		SSHKeyPath:  filepath.Join(workDir, "keys", "zteplus_ed25519"),
	}
	res, err := SetupSSH(context.Background(), req, deps, SetupSSHOptions{LockUpgrade: true}, nil)
	if err != nil {
		t.Fatalf("SetupSSH with transient upload timeout failed: %v", err)
	}
	if !res.Verified {
		t.Fatal("expected SSH verified after automatic reconnect retry")
	}
	if !injectedOnce.Load() {
		t.Fatal("expected upload timeout fault to be injected")
	}
	if got := telnetOpens.Load(); got != 2 {
		t.Fatalf("OpenTelnet calls = %d, want 2 (initial + reconnect)", got)
	}
	if !bytes.Contains(sh.files[SSH32Dir+"/start.sh"], []byte("sync_dev_nodes")) {
		t.Fatal("expected ssh32/start.sh uploaded on retry")
	}
}

func TestSetupSSHAbortsFailClosedWhenDirProbeTimesOutAndReconnectFails(t *testing.T) {
	workDir := t.TempDir()
	stockBlob := newStockConfig(t)
	web := &fakeWeb{
		password:   "stock-admin-password",
		configBlob: stockBlob,
		deviceInfo: WebDeviceInfo{Model: "ZXSLC SR7100", Firmware: "V1.0.0.4B8.8000"},
	}
	sh := newFakeShell()
	sh.files[SSH32Dir+"/dbd/authorized_keys"] = []byte("ssh-ed25519 AAAAexisting\n")

	var telnetOpens atomic.Int32
	deps := Deps{
		NewWeb:  func(Request) WebAPI { return web },
		OpenSSH: func(context.Context, Request) (Transport, error) { return nil, errors.New("ssh closed") },
		OpenTelnet: func(context.Context, Request) (Transport, error) {
			if telnetOpens.Add(1) > 1 {
				return nil, errors.New("reconnect refused")
			}
			return &timeoutInjectTransport{
				Transport: sh,
				onCmd: func(cmd string) error {
					if strings.HasPrefix(cmd, "test -d "+SSH32Dir) {
						return fmt.Errorf("%w after 10s", telnet.ErrTimeout)
					}
					return nil
				},
			}, nil
		},
		Probe: func(context.Context, string, int, time.Duration) bool { return false },
		Sleep: func(context.Context, time.Duration) error { return nil },
	}

	req := Request{
		Host:        "192.168.5.1",
		ProfileID:   "be5100",
		WebPassword: "stock-admin-password",
		WorkDir:     workDir,
		SSHKeyPath:  filepath.Join(workDir, "keys", "zteplus_ed25519"),
	}
	_, err := SetupSSH(context.Background(), req, deps, SetupSSHOptions{LockUpgrade: true}, nil)
	if err == nil || !strings.Contains(err.Error(), "保护原有密钥") {
		t.Fatalf("expected fail-closed dir probe error, got %v", err)
	}
	if string(sh.files[SSH32Dir+"/dbd/authorized_keys"]) != "ssh-ed25519 AAAAexisting\n" {
		t.Fatal("existing authorized_keys was modified after failed dir probe")
	}
}

func TestSetupSSHLiteRetryRechecksFlashFloorAndSurfacesRollbackFailure(t *testing.T) {
	origHook := liteEphemeralServerHook
	liteEphemeralServerHook = makeLoopbackHTTPPullHook(t)
	defer func() { liteEphemeralServerHook = origHook }()

	workDir := t.TempDir()
	blob := syntheticSR6211ConfigBlob(t, false)
	sh := newSR6211FakeShell(4700)
	web := &fakeWeb{
		password:   "stock-admin-password",
		configBlob: blob,
		deviceInfo: WebDeviceInfo{Model: "ZXSLC SR6211", Firmware: "V1.0.0.7B6.8000"},
	}

	var telnetOpens atomic.Int32
	deps := Deps{
		NewWeb:  func(Request) WebAPI { return web },
		OpenSSH: func(context.Context, Request) (Transport, error) { return nil, errors.New("ssh closed") },
		OpenTelnet: func(context.Context, Request) (Transport, error) {
			n := telnetOpens.Add(1)
			if n == 1 {
				return &timeoutInjectTransport{
					Transport: sh,
					onCmd: func(cmd string) error {
						if strings.Contains(cmd, "/owdptsplugin/bin/owdpts/bin/.version") {
							// Shrink free space below 2.5 MiB floor before retry runs.
							sh.statusFreeKB = 2500
							return fmt.Errorf("%w after 10s", telnet.ErrTimeout)
						}
						return nil
					},
				}, nil
			}
			return sh, nil
		},
		Probe: func(context.Context, string, int, time.Duration) bool { return false },
		Sleep: func(context.Context, time.Duration) error { return nil },
	}

	req := Request{
		Host:        "192.168.5.1",
		ProfileID:   "sr6211",
		WebPassword: "stock-admin-password",
		WorkDir:     workDir,
		SSHKeyPath:  filepath.Join(workDir, "keys", "zteplus_ed25519"),
	}
	_, err := SetupSSH(context.Background(), req, deps, SetupSSHOptions{LockUpgrade: true}, nil)
	if !errors.Is(err, ErrFlashFloor) {
		t.Fatalf("expected ErrFlashFloor on low-space retry, got %v", err)
	}
	// Verify retry cleanup explicitly targets hidden .version.tmp / .version.b64.
	if !containsSubstring(sh.seen, LiteHookDir+"/bin/.version.tmp") || !containsSubstring(sh.seen, LiteHookDir+"/bin/.version.b64") {
		t.Fatalf("retry cleanup did not explicitly remove hidden .version.tmp/.version.b64: %v", sh.seen)
	}
}

type customResultTransport struct {
	Transport
	onCmd func(cmd string) (out, errOut string, rc int, err error, handled bool)
}

func (c *customResultTransport) Run(ctx context.Context, cmd string) (string, string, int, error) {
	if c.onCmd != nil {
		if out, errOut, rc, err, ok := c.onCmd(cmd); ok {
			return out, errOut, rc, err
		}
	}
	return c.Transport.Run(ctx, cmd)
}

func (c *customResultTransport) RunWithTimeout(ctx context.Context, cmd string, _ time.Duration) (string, string, int, error) {
	return c.Run(ctx, cmd)
}

func TestUploadFileLiteUsesTrueRedirectAndSurfacesDiskErrors(t *testing.T) {
	origHook := liteEphemeralServerHook
	defer func() { liteEphemeralServerHook = origHook }()

	t.Run("printf_fallback_uses_true_redirect_and_surfaces_enospc", func(t *testing.T) {
		liteEphemeralServerHook = nil
		sh := newLiteFakeShell(8192)
		var seenColon bool
		tr := &customResultTransport{
			Transport: sh,
			onCmd: func(cmd string) (string, string, int, error, bool) {
				if strings.HasPrefix(cmd, ": > ") {
					seenColon = true
				}
				if strings.HasPrefix(cmd, "true > ") && strings.Contains(cmd, ".version.tmp") {
					return "-sh: can't create /owdptsplugin/bin/owdpts/bin/.version.tmp: No space left on device", "", 2, nil, true
				}
				return "", "", 0, nil, false
			},
		}
		err := uploadFileLite(withLiteHTTPPullState(context.Background()), tr, "127.0.0.1", "/owdptsplugin/bin/owdpts/bin/.version", []byte("99.0.0\n"), 0o644)
		if seenColon {
			t.Fatal("uploadFileLite emitted POSIX special built-in `: >` instead of `true >`")
		}
		if !errors.Is(err, ErrFlashFloor) || !strings.Contains(err.Error(), "No space left on device") {
			t.Fatalf("uploadFileLite ENOSPC err = %v, want ErrFlashFloor with shell detail", err)
		}
		if isRetryableTelnetError(err) {
			t.Fatalf("ENOSPC error must not be misclassified as retryable Telnet timeout: %v", err)
		}
	})

	t.Run("curl_rc23_legacy_fwrite_body_error_fails_fast", func(t *testing.T) {
		liteEphemeralServerHook = func(host string, data []byte) (string, func(), error) {
			return "http://127.0.0.1:65432/test", func() {}, nil
		}
		sh := newLiteFakeShell(8192)
		var sawFallback bool
		tr := &customResultTransport{
			Transport: sh,
			onCmd: func(cmd string) (string, string, int, error, bool) {
				if strings.HasPrefix(cmd, "curl ") {
					return "curl: (23) Failed writing body (0 != 7)", "", 23, nil, true
				}
				if strings.HasPrefix(cmd, "true > ") || strings.HasPrefix(cmd, "printf '") {
					sawFallback = true
				}
				return "", "", 0, nil, false
			},
		}
		err := uploadFileLite(withLiteHTTPPullState(context.Background()), tr, "127.0.0.1", "/owdptsplugin/bin/owdpts/bin/.version", []byte("99.0.0\n"), 0o644)
		if err == nil || !strings.Contains(err.Error(), "Failed writing body") {
			t.Fatalf("legacy curl rc=23 err = %v, want Failed writing body detail", err)
		}
		if sawFallback {
			t.Fatal("legacy curl rc=23 should fail fast without falling back to printf")
		}
	})

	t.Run("curl_rc23_disk_error_fails_fast_without_masking", func(t *testing.T) {
		liteEphemeralServerHook = func(host string, data []byte) (string, func(), error) {
			return "http://127.0.0.1:65432/test", func() {}, nil
		}
		sh := newLiteFakeShell(8192)
		var sawFallback bool
		tr := &customResultTransport{
			Transport: sh,
			onCmd: func(cmd string) (string, string, int, error, bool) {
				if strings.HasPrefix(cmd, "curl ") {
					return "curl: (23) Failed to create the file /owdptsplugin/bin/owdpts/bin/.version.tmp: Read-only file system", "", 23, nil, true
				}
				if strings.HasPrefix(cmd, "true > ") || strings.HasPrefix(cmd, "printf '") {
					sawFallback = true
				}
				return "", "", 0, nil, false
			},
		}
		err := uploadFileLite(withLiteHTTPPullState(context.Background()), tr, "127.0.0.1", "/owdptsplugin/bin/owdpts/bin/.version", []byte("99.0.0\n"), 0o644)
		if sawFallback {
			t.Fatal("uploadFileLite fell back to printf after explicit curl rc=23 Read-only file system error")
		}
		if err == nil || !strings.Contains(err.Error(), "Read-only file system") || !strings.Contains(err.Error(), "curl rc=23") {
			t.Fatalf("curl rc=23 disk err = %v, want explicit read-only detail", err)
		}
	})
}

func TestSetupSSHLitePreflightsOwdptsPartitionOverReusedTelnet(t *testing.T) {
	origHook := liteEphemeralServerHook
	liteEphemeralServerHook = makeLoopbackHTTPPullHook(t)
	defer func() { liteEphemeralServerHook = origHook }()

	for _, tc := range []struct {
		name      string
		mountLine string
		freeKB    int64
		wantFloor bool
		wantSub   string
	}{
		{
			name:      "owdpts_mounted_ro",
			mountLine: "/ ro,relatime\n/owdptsplugin/bin ro,relatime\n",
			freeKB:    256,
			wantSub:   "只读挂载",
		},
		{
			name:      "owdpts_parent_mounted_ro",
			mountLine: "/ ro,relatime\n/owdptsplugin ro,relatime\n",
			freeKB:    256,
			wantSub:   "只读挂载",
		},
		{
			name:      "owdpts_unmounted_under_ro_root",
			mountLine: "/ ro,relatime\n",
			freeKB:    256,
			wantSub:   "未独立挂载且根分区 / 为只读挂载",
		},
		{
			name:      "owdpts_full_enospc",
			mountLine: "/ ro,relatime\n/owdptsplugin/bin rw,relatime\n",
			freeKB:    4,
			wantFloor: true,
			wantSub:   "剩余空间不足",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			workDir := t.TempDir()
			blob := syntheticE2631ConfigBlob(t, true)
			sh := newLiteFakeShell(4700)
			sh.firmware = "V1.0.0.8B8.8000"
			sh.hookMountLine = tc.mountLine
			sh.hookFreeKB = tc.freeKB
			sh.hookFreeKBSet = true

			web := &fakeWeb{
				password:   "stock-admin-password",
				configBlob: blob,
				deviceInfo: WebDeviceInfo{Model: "ZXHN E2631", Firmware: "V1.0.0.8B8.8000"},
			}
			deps := Deps{
				NewWeb:     func(Request) WebAPI { return web },
				OpenSSH:    func(context.Context, Request) (Transport, error) { return nil, errors.New("ssh closed") },
				OpenTelnet: func(context.Context, Request) (Transport, error) { return sh, nil },
				Probe:      func(_ context.Context, _ string, port int, _ time.Duration) bool { return port == TelnetPort },
				Sleep:      func(context.Context, time.Duration) error { return nil },
			}
			req := Request{
				Host:        "192.168.5.1",
				ProfileID:   "e2631",
				WebPassword: "stock-admin-password",
				WorkDir:     workDir,
				SSHKeyPath:  filepath.Join(workDir, "keys", "zteplus_ed25519"),
			}
			_, err := SetupSSH(context.Background(), req, deps, SetupSSHOptions{LockUpgrade: true}, nil)
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("SetupSSH(%s) err = %v, want substring %q", tc.name, err, tc.wantSub)
			}
			if tc.wantFloor && !errors.Is(err, ErrFlashFloor) {
				t.Fatalf("SetupSSH(%s) err = %v, want ErrFlashFloor", tc.name, err)
			}
			// Preflight must fail before writing dropbear.xz or .version to flash.
			if len(sh.files[liteDropbearXZPath]) != 0 || len(sh.files[LiteHookDir+"/bin/.version"]) != 0 {
				t.Fatalf("SetupSSH(%s) wrote files despite failing /owdptsplugin/bin preflight", tc.name)
			}
		})
	}
}

func TestPreflightAndUploadLiteHookReclaimStockOwdpts(t *testing.T) {
	origHook := liteEphemeralServerHook
	liteEphemeralServerHook = makeLoopbackHTTPPullHook(t)
	defer func() { liteEphemeralServerHook = origHook }()

	t.Run("jffs2_enospc_despite_df_132k_without_stock_binary_fails_as_flash_floor", func(t *testing.T) {
		workDir := t.TempDir()
		blob := syntheticE2631ConfigBlob(t, true)
		sh := newLiteFakeShell(4700)
		sh.firmware = "V1.0.0.8B8.8000"
		sh.hookFreeKB = 132
		sh.hookFreeKBSet = true

		tr := &customResultTransport{
			Transport: sh,
			onCmd: func(cmd string) (string, string, int, error, bool) {
				if strings.Contains(cmd, liteHookProbePath) {
					return "", "sh: can't create /owdptsplugin/bin/.zteplus-write-probe: No space left on device", 1, nil, true
				}
				return "", "", 0, nil, false
			},
		}
		web := &fakeWeb{
			password:   "stock-admin-password",
			configBlob: blob,
			deviceInfo: WebDeviceInfo{Model: "ZXHN E2631", Firmware: "V1.0.0.8B8.8000"},
		}
		deps := Deps{
			NewWeb:     func(Request) WebAPI { return web },
			OpenSSH:    func(context.Context, Request) (Transport, error) { return nil, errors.New("ssh closed") },
			OpenTelnet: func(context.Context, Request) (Transport, error) { return tr, nil },
			Probe:      func(_ context.Context, _ string, port int, _ time.Duration) bool { return port == TelnetPort },
			Sleep:      func(context.Context, time.Duration) error { return nil },
		}
		req := Request{
			Host:        "192.168.5.1",
			ProfileID:   "e2631",
			WebPassword: "stock-admin-password",
			WorkDir:     workDir,
			SSHKeyPath:  filepath.Join(workDir, "keys", "zteplus_ed25519"),
		}
		_, err := SetupSSH(context.Background(), req, deps, SetupSSHOptions{LockUpgrade: true}, nil)
		if !errors.Is(err, ErrFlashFloor) {
			t.Fatalf("SetupSSH err = %v, want ErrFlashFloor", err)
		}
		if !strings.Contains(err.Error(), "132") || !strings.Contains(err.Error(), "擦除块") {
			t.Fatalf("SetupSSH err = %v, want df/erase-block detail", err)
		}
		if len(sh.files[liteDropbearXZPath]) != 0 || len(sh.files[LiteHookDir+"/bin/.version"]) != 0 {
			t.Fatalf("SetupSSH wrote files despite mtd10 write-probe ENOSPC")
		}
	})

	t.Run("jffs2_enospc_auto_reclaims_stock_owdpts_binary_and_recovers", func(t *testing.T) {
		sh := newLiteFakeShell(4700)
		sh.hookFreeKB = 132
		sh.hookFreeKBSet = true
		sh.files[liteStockOwdptsBinPath] = bytes.Repeat([]byte("W"), 1024)

		var sawStopStock bool
		var sawProbeBeforeReclaim bool
		var sawProbeAfterReclaim bool
		tr := &customResultTransport{
			Transport: sh,
			onCmd: func(cmd string) (string, string, int, error, bool) {
				if strings.Contains(cmd, "/owdptsplugin/bin/owdpts/bin/owdpts|*/owdpts/bin/owdpts|owdpts") {
					sawStopStock = true
					if strings.Contains(cmd, "owdplugind") {
						t.Errorf("stopStockOwdptsBody must never target owdplugind: %s", cmd)
					}
					return "", "", 0, nil, true
				}
				if strings.Contains(cmd, liteHookProbePath) {
					sh.mu.Lock()
					_, stockStillPresent := sh.files[liteStockOwdptsBinPath]
					sh.mu.Unlock()
					if stockStillPresent {
						sawProbeBeforeReclaim = true
						return "", "sh: can't create /owdptsplugin/bin/.zteplus-write-probe: No space left on device", 1, nil, true
					}
					sawProbeAfterReclaim = true
					return "", "", 0, nil, true
				}
				if strings.HasPrefix(cmd, "rm -f ") && strings.Contains(cmd, liteStockOwdptsBinPath) {
					sh.mu.Lock()
					delete(sh.files, liteStockOwdptsBinPath)
					sh.hookFreeKB = 228
					sh.mu.Unlock()
					return "", "", 0, nil, true
				}
				return "", "", 0, nil, false
			},
		}

		var events []Event
		err := preflightLiteHookPartitionWithEmit(context.Background(), tr, func(ev Event) {
			events = append(events, ev)
		})
		if err != nil {
			t.Fatalf("preflightLiteHookPartitionWithEmit = %v, want nil after reclaiming stock owdpts", err)
		}
		if !sawProbeBeforeReclaim || !sawStopStock || !sawProbeAfterReclaim {
			t.Fatalf("unexpected sequence: probeBefore=%v stopStock=%v probeAfter=%v",
				sawProbeBeforeReclaim, sawStopStock, sawProbeAfterReclaim)
		}
		if _, stillThere := sh.files[liteStockOwdptsBinPath]; stillThere {
			t.Fatalf("expected stock binary %s removed", liteStockOwdptsBinPath)
		}
		foundNotice := false
		for _, ev := range events {
			if strings.Contains(ev.Title, "玩辰") {
				foundNotice = true
				break
			}
		}
		if !foundNotice {
			t.Fatalf("expected progress warning notice about reclaiming stock owdpts, got %v", events)
		}
	})

	t.Run("upload_reclaims_leftover_stock_owdpts_before_writing_hook_files", func(t *testing.T) {
		sh := newLiteFakeShell(4700)
		sh.files[liteStockOwdptsBinPath] = bytes.Repeat([]byte("S"), 512)
		var stockRemovedBeforeVersion bool

		tr := &customResultTransport{
			Transport: sh,
			onCmd: func(cmd string) (string, string, int, error, bool) {
				if strings.Contains(cmd, LiteHookDir+"/bin/.version") && strings.HasPrefix(cmd, "curl ") {
					sh.mu.Lock()
					_, stillPresent := sh.files[liteStockOwdptsBinPath]
					sh.mu.Unlock()
					stockRemovedBeforeVersion = !stillPresent
				}
				return "", "", 0, nil, false
			},
		}

		xz, err := EmbeddedDropbearARM5XZ()
		if err != nil {
			t.Fatalf("EmbeddedDropbearARM5XZ: %v", err)
		}
		if err := uploadLiteSSHTree(context.Background(), tr, "127.0.0.1", xz, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@local", true); err != nil {
			t.Fatalf("uploadLiteSSHTree: %v", err)
		}
		if !stockRemovedBeforeVersion {
			t.Fatal("expected leftover stock /owdptsplugin/bin/owdpts/bin/owdpts to be removed before uploading .version")
		}
		if _, stillThere := sh.files[liteStockOwdptsBinPath]; stillThere {
			t.Fatalf("expected stock binary %s to be deleted", liteStockOwdptsBinPath)
		}
		if string(sh.files[LiteHookDir+"/bin/.version"]) != liteHookVersionContent {
			t.Fatalf(".version = %q, want %q", sh.files[LiteHookDir+"/bin/.version"], liteHookVersionContent)
		}
	})

	t.Run("read_only_probe_failure_does_not_delete_stock_owdpts", func(t *testing.T) {
		sh := newLiteFakeShell(4700)
		sh.hookFreeKB = 256
		sh.hookFreeKBSet = true
		sh.files[liteStockOwdptsBinPath] = []byte("stock")

		tr := &customResultTransport{
			Transport: sh,
			onCmd: func(cmd string) (string, string, int, error, bool) {
				if strings.Contains(cmd, liteHookProbePath) {
					return "", "sh: can't create /owdptsplugin/bin/.zteplus-write-probe: Read-only file system", 1, nil, true
				}
				return "", "", 0, nil, false
			},
		}
		err := preflightLiteHookPartitionWithEmit(context.Background(), tr, nil)
		if err == nil || errors.Is(err, ErrFlashFloor) || !strings.Contains(err.Error(), "Read-only file system") {
			t.Fatalf("preflight read-only err = %v, want non-floor Read-only file system error", err)
		}
		if _, stillThere := sh.files[liteStockOwdptsBinPath]; !stillThere {
			t.Fatal("read-only probe error must not delete stock owdpts binary")
		}
	})

	t.Run("hook_backup_and_restore_shell_commands_work_in_posix_sh", func(t *testing.T) {
		if _, err := exec.LookPath("/bin/sh"); err != nil {
			t.Skip("requires POSIX sh")
		}
		root := t.TempDir()
		hookDir := filepath.Join(root, "owdpts")
		prevDir := filepath.Join(root, "hook.prev")
		if err := os.MkdirAll(filepath.Join(hookDir, "bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(hookDir, "bin", "owdpts"), []byte("STOCK-BIN"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(hookDir, "bin", ".version"), []byte("2.3.16\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(hookDir, "start.sh"), []byte("#!/bin/sh\nexec /owdptsplugin/bin/owdpts/bin/owdpts\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		repl := strings.NewReplacer(LiteHookDir, hookDir, liteHookPrevBackupDir, prevDir)
		sh := shEvalTransport{}
		if _, stderr, rc, err := sh.Run(context.Background(), repl.Replace(backupLiteHookDirCmd())); err != nil || rc != 0 {
			t.Fatalf("backup cmd failed: rc=%d err=%v stderr=%s", rc, err, stderr)
		}
		// Simulate reclaim + partial .version overwrite before deploy failure.
		_ = os.Remove(filepath.Join(hookDir, "bin", "owdpts"))
		_ = os.WriteFile(filepath.Join(hookDir, "bin", ".version"), []byte("99.0.0\n"), 0o644)
		// Calling backup a second time must NOT clobber the pristine snapshot.
		if _, stderr, rc, err := sh.Run(context.Background(), repl.Replace(backupLiteHookDirCmd())); err != nil || rc != 0 {
			t.Fatalf("second backup cmd failed: rc=%d err=%v stderr=%s", rc, err, stderr)
		}
		if _, stderr, rc, err := sh.Run(context.Background(), repl.Replace(restoreLiteHookDirCmd())); err != nil || rc != 0 {
			t.Fatalf("restore cmd failed: rc=%d err=%v stderr=%s", rc, err, stderr)
		}
		if got, err := os.ReadFile(filepath.Join(hookDir, "bin", "owdpts")); err != nil || string(got) != "STOCK-BIN" {
			t.Fatalf("restored binary = %q err=%v, want STOCK-BIN", got, err)
		}
		if got, err := os.ReadFile(filepath.Join(hookDir, "bin", ".version")); err != nil || string(got) != "2.3.16\n" {
			t.Fatalf("restored .version = %q err=%v, want 2.3.16", got, err)
		}
		if _, err := os.Stat(prevDir); !os.IsNotExist(err) {
			t.Fatalf("expected temp backup dir %s removed after restore, stat err=%v", prevDir, err)
		}
		// Verify strict clear command removes both prev and .tmp cleanly in POSIX sh.
		if err := os.MkdirAll(prevDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(prevDir+".tmp", 0o755); err != nil {
			t.Fatal(err)
		}
		if _, stderr, rc, err := sh.Run(context.Background(), repl.Replace(clearLiteHookBackupCmd())); err != nil || rc != 0 {
			t.Fatalf("clear cmd failed: rc=%d err=%v stderr=%s", rc, err, stderr)
		}
		if _, err := os.Stat(prevDir); !os.IsNotExist(err) {
			t.Fatalf("expected prevDir removed by clear cmd, stat err=%v", err)
		}
		if _, err := os.Stat(prevDir + ".tmp"); !os.IsNotExist(err) {
			t.Fatalf("expected prevDir.tmp removed by clear cmd, stat err=%v", err)
		}
		// Verify master start.sh/stop.sh snapshot & restore (one existing, one absent).
		masterDir := filepath.Join(root, "lite")
		masterPrev := filepath.Join(root, "master.prev")
		if err := os.MkdirAll(masterDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(masterDir, "start.sh"), []byte("#!/bin/sh\n# old master start\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		mRepl := strings.NewReplacer(
			liteMasterStartPath, filepath.Join(masterDir, "start.sh"),
			liteMasterStopPath, filepath.Join(masterDir, "stop.sh"),
			liteMasterPrevBackupDir, masterPrev,
		)
		if _, stderr, rc, err := sh.Run(context.Background(), mRepl.Replace(backupLiteMasterScriptsCmd())); err != nil || rc != 0 {
			t.Fatalf("master backup cmd failed: rc=%d err=%v stderr=%s", rc, err, stderr)
		}
		_ = os.WriteFile(filepath.Join(masterDir, "start.sh"), []byte("#!/bin/sh\n# overwritten\n"), 0o755)
		_ = os.WriteFile(filepath.Join(masterDir, "stop.sh"), []byte("#!/bin/sh\n# newly created\n"), 0o755)
		if _, stderr, rc, err := sh.Run(context.Background(), mRepl.Replace(restoreLiteMasterScriptsCmd())); err != nil || rc != 0 {
			t.Fatalf("master restore cmd failed: rc=%d err=%v stderr=%s", rc, err, stderr)
		}
		if got, err := os.ReadFile(filepath.Join(masterDir, "start.sh")); err != nil || !strings.Contains(string(got), "old master start") {
			t.Fatalf("restored master start.sh = %q err=%v", got, err)
		}
		if _, err := os.Stat(filepath.Join(masterDir, "stop.sh")); !os.IsNotExist(err) {
			t.Fatalf("expected newly created master stop.sh removed on restore, stat err=%v", err)
		}
		if _, err := os.Stat(masterPrev); !os.IsNotExist(err) {
			t.Fatalf("expected masterPrev removed on restore, stat err=%v", err)
		}
	})

	t.Run("deploy_failure_restores_stock_owdpts_binary_and_version", func(t *testing.T) {
		for _, tc := range []struct {
			name             string
			probeENOSPCFirst bool
			probeStillFail   bool
			failUploadTarget string
		}{
			{name: "start_sh_upload_io_error", failUploadTarget: LiteHookDir + "/start.sh.tmp"},
			{name: "version_upload_io_error", failUploadTarget: LiteHookDir + "/bin/.version.tmp"},
			{name: "status_upload_fails_after_preflight_reclaim", probeENOSPCFirst: true, failUploadTarget: liteSSHStartPath + ".tmp"},
			{name: "preflight_reprobe_still_enospc_after_reclaim", probeENOSPCFirst: true, probeStillFail: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				workDir := t.TempDir()
				blob := syntheticE2631ConfigBlob(t, true)
				sh := newLiteFakeShell(4700)
				sh.firmware = "V1.0.0.8B8.8000"
				sh.hookFreeKB = 132
				sh.hookFreeKBSet = true
				sh.qdCfg["OwdptsplugindEnable"] = "1"
				sh.files[liteStockOwdptsBinPath] = []byte("STOCK-OWDPTS-ELF")
				sh.files[LiteHookDir+"/start.sh"] = []byte("#!/bin/sh\n# stock wanchen start\n")
				sh.files[LiteHookDir+"/bin/.version"] = []byte("2.3.16\n")

				tr := &customResultTransport{
					Transport: sh,
					onCmd: func(cmd string) (string, string, int, error, bool) {
						if tc.probeENOSPCFirst && strings.Contains(cmd, liteHookProbePath) {
							sh.mu.Lock()
							_, stockPresent := sh.files[liteStockOwdptsBinPath]
							sh.mu.Unlock()
							if stockPresent || tc.probeStillFail {
								return "", "sh: can't create /owdptsplugin/bin/.zteplus-write-probe: No space left on device", 1, nil, true
							}
							return "", "", 0, nil, true
						}
						if tc.failUploadTarget != "" && strings.Contains(cmd, tc.failUploadTarget) && (strings.HasPrefix(cmd, "curl ") || strings.Contains(cmd, "base64")) {
							return "", "curl: (23) Failed writing body: Input/output error", 23, nil, true
						}
						return "", "", 0, nil, false
					},
				}
				web := &fakeWeb{
					password:   "stock-admin-password",
					configBlob: blob,
					deviceInfo: WebDeviceInfo{Model: "ZXHN E2631", Firmware: "V1.0.0.8B8.8000"},
				}
				deps := Deps{
					NewWeb:     func(Request) WebAPI { return web },
					OpenSSH:    func(context.Context, Request) (Transport, error) { return nil, errors.New("ssh closed") },
					OpenTelnet: func(context.Context, Request) (Transport, error) { return tr, nil },
					Probe:      func(_ context.Context, _ string, port int, _ time.Duration) bool { return port == TelnetPort },
					Sleep:      func(context.Context, time.Duration) error { return nil },
				}
				req := Request{
					Host:        "192.168.5.1",
					ProfileID:   "e2631",
					WebPassword: "stock-admin-password",
					WorkDir:     workDir,
					SSHKeyPath:  filepath.Join(workDir, "keys", "zteplus_ed25519"),
				}
				_, err := SetupSSH(context.Background(), req, deps, SetupSSHOptions{LockUpgrade: true}, nil)
				if err == nil {
					t.Fatal("expected SetupSSH to fail")
				}
				if got := string(sh.files[liteStockOwdptsBinPath]); got != "STOCK-OWDPTS-ELF" {
					t.Fatalf("stock binary after rollback = %q, want STOCK-OWDPTS-ELF", got)
				}
				if got := string(sh.files[LiteHookDir+"/start.sh"]); !strings.Contains(got, "stock wanchen start") {
					t.Fatalf("stock start.sh after rollback = %q, want original stock script", got)
				}
				if got := string(sh.files[LiteHookDir+"/bin/.version"]); got != "2.3.16\n" {
					t.Fatalf("stock .version after rollback = %q, want 2.3.16", got)
				}
			})
		}
	})

	t.Run("hook_rollback_failure_warns_user_explicitly", func(t *testing.T) {
		sh := newLiteFakeShell(4700)
		sh.files[liteHookPrevBackupDir+"/bin/owdpts"] = []byte("STOCK")
		tr := &customResultTransport{
			Transport: sh,
			onCmd: func(cmd string) (string, string, int, error, bool) {
				if cmd == restoreLiteHookDirCmd() {
					return "", "Input/output error", 1, nil, true
				}
				return "", "", 0, nil, false
			},
		}
		if err := restoreLiteHookDir(context.Background(), tr); err == nil || !strings.Contains(err.Error(), "原厂玩辰插件可能需要重新恢复") {
			t.Fatalf("restoreLiteHookDir err = %v, want explicit recovery warning", err)
		}
	})

	t.Run("preflight_reprobe_telnet_drop_restores_stock_after_reconnect_failure", func(t *testing.T) {
		workDir := t.TempDir()
		blob := syntheticE2631ConfigBlob(t, true)
		sh := newLiteFakeShell(4700)
		sh.firmware = "V1.0.0.8B8.8000"
		sh.hookFreeKB = 132
		sh.hookFreeKBSet = true
		sh.qdCfg["OwdptsplugindEnable"] = "1"
		sh.files[liteStockOwdptsBinPath] = []byte("STOCK-OWDPTS-ELF")
		sh.files[LiteHookDir+"/start.sh"] = []byte("#!/bin/sh\n# stock wanchen start\n")
		sh.files[LiteHookDir+"/bin/.version"] = []byte("2.3.16\n")

		var probes atomic.Int32
		tr := &customResultTransport{
			Transport: sh,
			onCmd: func(cmd string) (string, string, int, error, bool) {
				if strings.Contains(cmd, liteHookProbePath) {
					n := probes.Add(1)
					if n == 1 {
						return "", "sh: can't create /owdptsplugin/bin/.zteplus-write-probe: No space left on device", 1, nil, true
					}
					return "", "", 0, telnet.ErrTimeout, true
				}
				return "", "", 0, nil, false
			},
		}
		web := &fakeWeb{
			password:   "stock-admin-password",
			configBlob: blob,
			deviceInfo: WebDeviceInfo{Model: "ZXHN E2631", Firmware: "V1.0.0.8B8.8000"},
		}
		deps := Deps{
			NewWeb:     func(Request) WebAPI { return web },
			OpenSSH:    func(context.Context, Request) (Transport, error) { return nil, errors.New("ssh closed") },
			OpenTelnet: func(context.Context, Request) (Transport, error) { return tr, nil },
			Probe:      func(_ context.Context, _ string, port int, _ time.Duration) bool { return port == TelnetPort },
			Sleep:      func(context.Context, time.Duration) error { return nil },
		}
		req := Request{
			Host:        "192.168.5.1",
			ProfileID:   "e2631",
			WebPassword: "stock-admin-password",
			WorkDir:     workDir,
			SSHKeyPath:  filepath.Join(workDir, "keys", "zteplus_ed25519"),
		}
		_, err := SetupSSH(context.Background(), req, deps, SetupSSHOptions{LockUpgrade: true}, nil)
		if err == nil {
			t.Fatal("expected SetupSSH to fail on repeated preflight timeout")
		}
		if got := string(sh.files[liteStockOwdptsBinPath]); got != "STOCK-OWDPTS-ELF" {
			t.Fatalf("stock binary after timeout rollback = %q, want STOCK-OWDPTS-ELF", got)
		}
		if got := string(sh.files[LiteHookDir+"/bin/.version"]); got != "2.3.16\n" {
			t.Fatalf("stock .version after timeout rollback = %q, want 2.3.16", got)
		}
	})

	t.Run("stock_dir_without_start_sh_preserved_when_backup_fails", func(t *testing.T) {
		workDir := t.TempDir()
		blob := syntheticE2631ConfigBlob(t, true)
		sh := newLiteFakeShell(4700)
		sh.firmware = "V1.0.0.8B8.8000"
		sh.hookFreeKB = 132
		sh.hookFreeKBSet = true
		sh.qdCfg["OwdptsplugindEnable"] = "1"
		// Stock directory has binary + .version, but NO start.sh.
		sh.files[liteStockOwdptsBinPath] = []byte("STOCK-ONLY-BIN")
		sh.files[LiteHookDir+"/bin/.version"] = []byte("2.3.16\n")

		tr := &customResultTransport{
			Transport: sh,
			onCmd: func(cmd string) (string, string, int, error, bool) {
				if cmd == backupLiteHookDirCmd() {
					return "", "cp: write error: No space left on device", 1, nil, true
				}
				return "", "", 0, nil, false
			},
		}
		web := &fakeWeb{
			password:   "stock-admin-password",
			configBlob: blob,
			deviceInfo: WebDeviceInfo{Model: "ZXHN E2631", Firmware: "V1.0.0.8B8.8000"},
		}
		deps := Deps{
			NewWeb:     func(Request) WebAPI { return web },
			OpenSSH:    func(context.Context, Request) (Transport, error) { return nil, errors.New("ssh closed") },
			OpenTelnet: func(context.Context, Request) (Transport, error) { return tr, nil },
			Probe:      func(_ context.Context, _ string, port int, _ time.Duration) bool { return port == TelnetPort },
			Sleep:      func(context.Context, time.Duration) error { return nil },
		}
		req := Request{
			Host:        "192.168.5.1",
			ProfileID:   "e2631",
			WebPassword: "stock-admin-password",
			WorkDir:     workDir,
			SSHKeyPath:  filepath.Join(workDir, "keys", "zteplus_ed25519"),
		}
		if _, err := SetupSSH(context.Background(), req, deps, SetupSSHOptions{LockUpgrade: true}, nil); err == nil {
			t.Fatal("expected SetupSSH to fail when hook backup fails")
		}
		if got := string(sh.files[liteStockOwdptsBinPath]); got != "STOCK-ONLY-BIN" {
			t.Fatalf("stock binary after backup failure = %q, want STOCK-ONLY-BIN", got)
		}
		if got := string(sh.files[LiteHookDir+"/bin/.version"]); got != "2.3.16\n" {
			t.Fatalf("stock .version after backup failure = %q, want 2.3.16", got)
		}
	})

	t.Run("fresh_install_retry_failure_leaves_no_hook_dir_or_version", func(t *testing.T) {
		workDir := t.TempDir()
		blob := syntheticE2631ConfigBlob(t, true)
		sh := newLiteFakeShell(4700)
		sh.firmware = "V1.0.0.8B8.8000"
		sh.hookFreeKB = 300
		sh.hookFreeKBSet = true
		sh.qdCfg["OwdptsplugindEnable"] = "0"
		// Fresh device: LiteHookDir does NOT exist initially.

		var startAttempts atomic.Int32
		tr := &customResultTransport{
			Transport: sh,
			onCmd: func(cmd string) (string, string, int, error, bool) {
				if strings.Contains(cmd, LiteHookDir+"/start.sh.tmp") && (strings.HasPrefix(cmd, "curl ") || strings.Contains(cmd, "printf '")) {
					if startAttempts.Add(1) == 1 {
						return "", "", 0, telnet.ErrTimeout, true
					}
					return "", "curl: (23) Failed writing body: Input/output error", 23, nil, true
				}
				return "", "", 0, nil, false
			},
		}
		web := &fakeWeb{
			password:   "stock-admin-password",
			configBlob: blob,
			deviceInfo: WebDeviceInfo{Model: "ZXHN E2631", Firmware: "V1.0.0.8B8.8000"},
		}
		deps := Deps{
			NewWeb:     func(Request) WebAPI { return web },
			OpenSSH:    func(context.Context, Request) (Transport, error) { return nil, errors.New("ssh closed") },
			OpenTelnet: func(context.Context, Request) (Transport, error) { return tr, nil },
			Probe:      func(_ context.Context, _ string, port int, _ time.Duration) bool { return port == TelnetPort },
			Sleep:      func(context.Context, time.Duration) error { return nil },
		}
		req := Request{
			Host:        "192.168.5.1",
			ProfileID:   "e2631",
			WebPassword: "stock-admin-password",
			WorkDir:     workDir,
			SSHKeyPath:  filepath.Join(workDir, "keys", "zteplus_ed25519"),
		}
		if _, err := SetupSSH(context.Background(), req, deps, SetupSSHOptions{LockUpgrade: true}, nil); err == nil {
			t.Fatal("expected SetupSSH to fail on second start.sh attempt")
		}
		for k := range sh.files {
			if strings.HasPrefix(k, LiteHookDir+"/") || strings.HasPrefix(k, liteHookPrevBackupDir+"/") {
				t.Fatalf("fresh install failure left unexpected hook residue %q", k)
			}
		}
	})

	t.Run("stale_hook_backup_clear_failure_aborts_without_overwriting_stock", func(t *testing.T) {
		workDir := t.TempDir()
		blob := syntheticE2631ConfigBlob(t, true)
		sh := newLiteFakeShell(4700)
		sh.firmware = "V1.0.0.8B8.8000"
		sh.hookFreeKB = 132
		sh.hookFreeKBSet = true
		sh.qdCfg["OwdptsplugindEnable"] = "1"
		sh.files[liteStockOwdptsBinPath] = []byte("STOCK-CURRENT-BIN")
		sh.files[LiteHookDir+"/bin/.version"] = []byte("2.3.16\n")
		sh.files[LiteHookDir+"/start.sh"] = []byte("#!/bin/sh\n# current stock\n")
		// Stale leftover snapshot from an unrelated prior run.
		sh.files[liteHookPrevBackupDir+"/bin/owdpts"] = []byte("STALE-OLD-BIN")
		sh.files[liteHookPrevBackupDir+"/bin/.version"] = []byte("1.0.0\n")

		tr := &customResultTransport{
			Transport: sh,
			onCmd: func(cmd string) (string, string, int, error, bool) {
				if cmd == clearLiteHookBackupCmd() {
					return "", "rm: can't remove '/tmp/zteplus-lite-hook.prev': Permission denied", 1, nil, true
				}
				return "", "", 0, nil, false
			},
		}
		web := &fakeWeb{
			password:   "stock-admin-password",
			configBlob: blob,
			deviceInfo: WebDeviceInfo{Model: "ZXHN E2631", Firmware: "V1.0.0.8B8.8000"},
		}
		deps := Deps{
			NewWeb:     func(Request) WebAPI { return web },
			OpenSSH:    func(context.Context, Request) (Transport, error) { return nil, errors.New("ssh closed") },
			OpenTelnet: func(context.Context, Request) (Transport, error) { return tr, nil },
			Probe:      func(_ context.Context, _ string, port int, _ time.Duration) bool { return port == TelnetPort },
			Sleep:      func(context.Context, time.Duration) error { return nil },
		}
		req := Request{
			Host:        "192.168.5.1",
			ProfileID:   "e2631",
			WebPassword: "stock-admin-password",
			WorkDir:     workDir,
			SSHKeyPath:  filepath.Join(workDir, "keys", "zteplus_ed25519"),
		}
		_, err := SetupSSH(context.Background(), req, deps, SetupSSHOptions{LockUpgrade: true}, nil)
		if err == nil || !strings.Contains(err.Error(), "无法清理残留的挂钩临时快照") {
			t.Fatalf("SetupSSH err = %v, want strict stale-backup clear error", err)
		}
		if got := string(sh.files[liteStockOwdptsBinPath]); got != "STOCK-CURRENT-BIN" {
			t.Fatalf("current stock binary = %q, want STOCK-CURRENT-BIN (must not be clobbered by stale backup)", got)
		}
		if got := string(sh.files[LiteHookDir+"/bin/.version"]); got != "2.3.16\n" {
			t.Fatalf("current stock .version = %q, want 2.3.16", got)
		}
	})

	t.Run("preexisting_ssh_without_hook_dir_cleans_new_hook_on_failure", func(t *testing.T) {
		for _, tc := range []struct {
			name                string
			failStopSh          bool
			preExistingMasterSh bool
		}{
			{name: "stop_sh_upload_fails_after_start_sh_timeout", failStopSh: true},
			{name: "ssh_verify_fails_after_start_sh_timeout", failStopSh: false},
			{name: "preexisting_master_scripts_restored_after_failure", failStopSh: true, preExistingMasterSh: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				workDir := t.TempDir()
				blob := syntheticE2631ConfigBlob(t, true)
				sh := newLiteFakeShell(4700)
				sh.firmware = "V1.0.0.8B8.8000"
				sh.hookFreeKB = 300
				sh.hookFreeKBSet = true
				sh.qdCfg["OwdptsplugindEnable"] = "0"
				// Pre-existing LiteSSHDir, but NO LiteHookDir at all.
				sh.files[liteAuthorizedKeysPath] = []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockOldKey old@host\n")
				sh.files[liteSSHStartPath] = []byte("#!/bin/sh\n# existing ssh start\n")
				if tc.preExistingMasterSh {
					sh.files[liteMasterStartPath] = []byte("#!/bin/sh\n# prior master start\n")
					sh.files[liteMasterStopPath] = []byte("#!/bin/sh\n# prior master stop\n")
				}

				var startTimedOut atomic.Bool
				tr := &customResultTransport{
					Transport: sh,
					onCmd: func(cmd string) (string, string, int, error, bool) {
						if strings.Contains(cmd, LiteHookDir+"/start.sh.tmp") && (strings.HasPrefix(cmd, "curl ") || strings.Contains(cmd, "printf '")) {
							if startTimedOut.CompareAndSwap(false, true) {
								return "", "", 0, telnet.ErrTimeout, true
							}
						}
						if tc.failStopSh && strings.Contains(cmd, LiteHookDir+"/stop.sh.tmp") && (strings.HasPrefix(cmd, "curl ") || strings.Contains(cmd, "printf '")) {
							return "", "curl: (23) Failed writing body: Input/output error", 23, nil, true
						}
						return "", "", 0, nil, false
					},
				}
				web := &fakeWeb{
					password:   "stock-admin-password",
					configBlob: blob,
					deviceInfo: WebDeviceInfo{Model: "ZXHN E2631", Firmware: "V1.0.0.8B8.8000"},
				}
				deps := Deps{
					NewWeb:     func(Request) WebAPI { return web },
					OpenSSH:    func(context.Context, Request) (Transport, error) { return nil, errors.New("ssh closed") },
					OpenTelnet: func(context.Context, Request) (Transport, error) { return tr, nil },
					Probe:      func(_ context.Context, _ string, port int, _ time.Duration) bool { return port == TelnetPort },
					Sleep:      func(context.Context, time.Duration) error { return nil },
				}
				req := Request{
					Host:        "192.168.5.1",
					ProfileID:   "e2631",
					WebPassword: "stock-admin-password",
					WorkDir:     workDir,
					SSHKeyPath:  filepath.Join(workDir, "keys", "zteplus_ed25519"),
				}
				if _, err := SetupSSH(context.Background(), req, deps, SetupSSHOptions{LockUpgrade: true}, nil); err == nil {
					t.Fatal("expected SetupSSH to fail")
				}
				if !startTimedOut.Load() {
					t.Fatal("expected start.sh timeout fault to trigger retry path")
				}
				for k := range sh.files {
					if strings.HasPrefix(k, LiteHookDir+"/") || strings.HasPrefix(k, liteHookPrevBackupDir+"/") || strings.HasPrefix(k, liteMasterPrevBackupDir+"/") {
						t.Fatalf("expected newly created hook dir and temp backups removed on rollback, left %q", k)
					}
				}
				if tc.preExistingMasterSh {
					if got := string(sh.files[liteMasterStartPath]); !strings.Contains(got, "prior master start") {
						t.Fatalf("master start.sh = %q, want prior master start restored", got)
					}
					if got := string(sh.files[liteMasterStopPath]); !strings.Contains(got, "prior master stop") {
						t.Fatalf("master stop.sh = %q, want prior master stop restored", got)
					}
				} else {
					if _, ok := sh.files[liteMasterStartPath]; ok {
						t.Fatalf("expected absent master start.sh removed on rollback")
					}
					if _, ok := sh.files[liteMasterStopPath]; ok {
						t.Fatalf("expected absent master stop.sh removed on rollback")
					}
				}
			})
		}
	})
}
