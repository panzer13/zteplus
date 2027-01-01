package workflow

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"zteplus-companion/core/ztecfg"
)

func TestLiteSSHRebindScriptPortable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test runs on Unix")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("requires a POSIX shell")
	}
	dir := t.TempDir()
	for _, sub := range []string{"ssh", "run", "dev/pts", "bin"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"cat", "chmod", "cp", "date", "grep", "ln", "mkdir", "mv", "rm", "rmdir", "sed", "tr", "wc"} {
		p, err := exec.LookPath(name)
		if err != nil {
			t.Skipf("missing %s", name)
		}
		if err := os.Symlink(p, filepath.Join(dir, "bin", name)); err != nil {
			t.Fatal(err)
		}
	}
	rep := strings.NewReplacer(
		"export PATH=/sbin:/bin:/usr/sbin:/usr/bin", "export PATH="+dir+"/bin",
		"/status/zteplus-lite/ssh", dir+"/ssh",
		"/tmp/zteplus-lite/bin", dir+"/run",
		"/var/log", dir,
		"/var/run", dir,
		"/proc/mounts", dir+"/mounts",
		"/dev/null", "/dev/null",
		"/dev", dir+"/dev",
	)
	writeFile := func(rel, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeFile("ssh/start.sh", rep.Replace(liteSSHStartScript))
	writeFile("ssh/stop.sh", rep.Replace(liteSSHStopScript))
	writeFile("mounts", "")
	writeFile("ssh/host_ed25519", "fixture")
	writeFile("ssh/authorized_keys", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@example\n")
	writeFile("ssh/dropbear.xz", "fixture-xz")
	writeFile("run/.dropbear.md5", "deadbeef\n")
	writeFile("run/dropbear", "#!/bin/sh\necho \"launch $*\" >> "+dir+"/launches\n")
	writeFile("addresses", " inet addr:192.168.5.1\n")
	writeFile("bin/md5sum", "#!/bin/sh\necho \"deadbeef  $1\"\n")
	writeFile("bin/ifconfig", "#!/bin/sh\n[ \"$1\" = br0 ] && cat "+dir+"/addresses\n")
	writeFile("bin/pgrep", "#!/bin/sh\nexit 1\n")
	writeFile("bin/setsid", "#!/bin/sh\ncase \"$*\" in\n    *--watch-lan*|*--wait-lan*)\n        _m=\""+dir+"/watcher.$$.alive\"\n        : > \"$_m\"\n        \"$@\"\n        _rc=$?\n        rm -f \"$_m\"\n        exit $_rc\n        ;;\nesac\nexec \"$@\"\n")
	writeFile("bin/sleep", "#!/bin/sh\nif [ \"$1\" = 5 ] && [ ! -e "+dir+"/switched ]; then echo yes > "+dir+"/switched; printf ' inet addr:10.10.1.50\\n' > "+dir+"/addresses; fi\nexit 0\n")

	t.Cleanup(func() {
		_ = os.Remove(filepath.Join(dir, "dropbear-lite-wait"))
		_ = os.Remove(filepath.Join(dir, "dropbear-lite-watch"))
		_ = os.RemoveAll(filepath.Join(dir, "dropbear-lite.lock"))
		quiet := 0
		for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
			matches, _ := filepath.Glob(filepath.Join(dir, "watcher.*.alive"))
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

	cmd := exec.Command(sh, filepath.Join(dir, "ssh/start.sh"))
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + filepath.Join(dir, "bin")}
	if out, err := cmd.CombinedOutput(); err != nil {
		logOut, _ := os.ReadFile(filepath.Join(dir, "zteplus-lite-ssh.log"))
		t.Fatalf("lite start.sh failed: %v %s log=%s", err, out, logOut)
	}
	var launches string
	for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); {
		if b, err := os.ReadFile(filepath.Join(dir, "launches")); err == nil && strings.Contains(string(b), "10.10.1.50:22") {
			launches = string(b)
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !strings.Contains(launches, "-p 192.168.5.1:22 -p 127.0.0.1:22") || !strings.Contains(launches, "-p 10.10.1.50:22 -p 127.0.0.1:22") {
		logOut, _ := os.ReadFile(filepath.Join(dir, "zteplus-lite-ssh.log"))
		t.Fatalf("expected initial 192.168.5.1 bind + 10.10.1.50 AP/bridge rebind, launches=%q log=%s", launches, logOut)
	}
	ipBytes, err := os.ReadFile(filepath.Join(dir, "dropbear-lite-ip"))
	if err != nil || strings.TrimSpace(string(ipBytes)) != "10.10.1.50" {
		t.Fatalf("dropbear-lite-ip = %q (err=%v), want 10.10.1.50", strings.TrimSpace(string(ipBytes)), err)
	}

	// Verify stop.sh terminates the watcher, clears state files, and releases the lock.
	stopCmd := exec.Command(sh, filepath.Join(dir, "ssh/stop.sh"))
	stopCmd.Dir = dir
	stopCmd.Env = []string{"PATH=" + filepath.Join(dir, "bin")}
	if out, err := stopCmd.CombinedOutput(); err != nil {
		t.Fatalf("lite stop.sh failed: %v %s", err, out)
	}
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		if matches, _ := filepath.Glob(filepath.Join(dir, "watcher.*.alive")); len(matches) == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	for _, rel := range []string{"dropbear-lite-watch", "dropbear-lite-wait", "dropbear-lite-ip", "dropbear-lite.pid", "dropbear-lite.lock"} {
		if _, err := os.Stat(filepath.Join(dir, rel)); !os.IsNotExist(err) {
			t.Errorf("expected %s removed after stop.sh, stat err=%v", rel, err)
		}
	}
}

func TestSR6105SharedE1630BoardDisambiguationAndRestoreGuards(t *testing.T) {
	sr6105, ok := ztecfg.ProfileByID("sr6105")
	if !ok {
		t.Fatal("missing sr6105 profile")
	}
	e2631, ok := ztecfg.ProfileByID("e2631")
	if !ok {
		t.Fatal("missing e2631 profile")
	}

	// 1. ResolveContainerProfile distinguishes SR6105 vs E2631 on shared key E2631Key13515211.
	srXML := []byte(`<DB><Tbl name="DevInfo"><Row No="0"><DM name="ModelName" val="ZXSLC SR6105"/><DM name="Description" val="ZTE E2631"/><DM name="ProductClass" val="ZXSLC SR6105"/></Row></Tbl></DB>`)
	srBlob, err := ztecfg.Encode(srXML, sr6105.Keys[0], sr6105.ChunkSize)
	if err != nil {
		t.Fatal(err)
	}
	srC, err := ztecfg.DecodeAuto(srBlob)
	if err != nil {
		t.Fatal(err)
	}
	if prof, ok, fromKey := ResolveContainerProfile("auto", srC); !ok || prof.ID != "sr6105" || fromKey {
		t.Fatalf("ResolveContainerProfile(sr6105) = (%q, %v, fromKey=%v), want (sr6105, true, false)", prof.ID, ok, fromKey)
	}

	e26XML := []byte(`<DB><Tbl name="DevInfo"><Row No="0"><DM name="ModelName" val="ZXHN E2631"/></Row></Tbl></DB>`)
	e26Blob, err := ztecfg.Encode(e26XML, e2631.Keys[0], e2631.ChunkSize)
	if err != nil {
		t.Fatal(err)
	}
	e26C, err := ztecfg.DecodeAuto(e26Blob)
	if err != nil {
		t.Fatal(err)
	}
	if prof, ok, fromKey := ResolveContainerProfile("auto", e26C); !ok || prof.ID != "e2631" || fromKey {
		t.Fatalf("ResolveContainerProfile(e2631) = (%q, %v, fromKey=%v), want (e2631, true, false)", prof.ID, ok, fromKey)
	}

	// 2. probeTransportProfile resolves SR6105 via DevInfo when live boardtype is shared E1630,
	//    keeps E2631 when DevInfo says ZXHN E2631 or is unavailable.
	sharedBT := "type       : E1630\nflag       : 1\ncpuname    : ZX279128R\n"
	shSR := newFakeShell()
	shSR.commands["sendcmd 1 DB p DevInfo 2>/dev/null"] = fakeResult{stdout: `<Tbl name="DevInfo"><Row No="0"><DM name="ModelName" val="ZXSLC SR6105"/><DM name="Description" val="ZTE E2631"/></Row></Tbl>`}
	if got, ok := probeTransportProfile(context.Background(), shSR, sharedBT); !ok || got.ID != "sr6105" {
		t.Fatalf("probeTransportProfile(SR6105 on E1630) = (%q, %v), want (sr6105, true)", got.ID, ok)
	}
	shE26 := newFakeShell()
	shE26.commands["sendcmd 1 DB p DevInfo 2>/dev/null"] = fakeResult{stdout: `<Tbl name="DevInfo"><Row No="0"><DM name="ModelName" val="ZXHN E2631"/></Row></Tbl>`}
	if got, ok := probeTransportProfile(context.Background(), shE26, sharedBT); !ok || got.ID != "e2631" {
		t.Fatalf("probeTransportProfile(E2631 on E1630) = (%q, %v), want (e2631, true)", got.ID, ok)
	}
	if got, ok := probeTransportProfile(context.Background(), nil, sharedBT); !ok || got.ID != "e2631" {
		t.Fatalf("probeTransportProfile(nil transport on E1630) = (%q, %v), want (e2631, true)", got.ID, ok)
	}

	// 3. verifyRestoreBackupIdentity accepts SR6105 backup on live E1630 boardtype,
	//    while still blocking cross-model restores (E2631 <-> SR6105, BE5100 <-> SR6105).
	if err := verifyRestoreBackupIdentity("sr6105", sharedBT, "sr6105", "E2631Key13515211", false, "V1.0.0.6B5.8000", "V1.0.0.6B5.8000"); err != nil {
		t.Fatalf("own SR6105 backup on E1630 boardtype rejected: %v", err)
	}
	if err := verifyRestoreBackupIdentity("sr6105", sharedBT, "e2631", "E2631Key13515211", false, "V1.0.0.6B5.8000", "V1.0.0.6B5.8000"); err == nil {
		t.Fatal("expected E2631 backup rejected on SR6105 target")
	}
	if err := verifyRestoreBackupIdentity("e2631", sharedBT, "sr6105", "E2631Key13515211", false, "V1.0.0.7B6.8000", "V1.0.0.7B6.8000"); err == nil {
		t.Fatal("expected SR6105 backup rejected on E2631 target")
	}
	if err := verifyRestoreBackupIdentity("sr6105", "type : SR7100\n", "sr6105", "E2631Key13515211", false, "V1.0.0.6B5.8000", "V1.0.0.6B5.8000"); err == nil {
		t.Fatal("expected SR6105 restore rejected on SR7100 boardtype")
	}
	if err := verifyRestoreBackupIdentity("be5100", sharedBT, "be5100", "SR7110Key80718010", false, "V1.0.0.4B8.8000", "V1.0.0.4B8.8000"); err == nil {
		t.Fatal("expected BE5100 restore rejected on E1630 boardtype")
	}
}

func TestLiteSSHStopCancelsWaitingStartWithoutResurrection(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test runs on Unix")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("requires a POSIX shell")
	}
	dir := t.TempDir()
	for _, sub := range []string{"ssh", "run", "dev/pts", "bin"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"cat", "chmod", "cp", "date", "grep", "ln", "mkdir", "mv", "rm", "rmdir", "sed", "tr", "wc"} {
		p, err := exec.LookPath(name)
		if err != nil {
			t.Skipf("missing %s", name)
		}
		if err := os.Symlink(p, filepath.Join(dir, "bin", name)); err != nil {
			t.Fatal(err)
		}
	}
	rep := strings.NewReplacer(
		"export PATH=/sbin:/bin:/usr/sbin:/usr/bin", "export PATH="+dir+"/bin",
		"/status/zteplus-lite/ssh", dir+"/ssh",
		"/tmp/zteplus-lite/bin", dir+"/run",
		"/var/log", dir,
		"/var/run", dir,
		"/proc/mounts", dir+"/mounts",
		"/dev/null", "/dev/null",
		"/dev", dir+"/dev",
	)
	writeFile := func(rel, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeFile("ssh/start.sh", rep.Replace(liteSSHStartScript))
	writeFile("ssh/stop.sh", rep.Replace(liteSSHStopScript))
	writeFile("mounts", "")
	writeFile("ssh/host_ed25519", "fixture")
	writeFile("ssh/authorized_keys", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@example\n")
	writeFile("ssh/dropbear.xz", "fixture-xz")
	writeFile("run/.dropbear.md5", "deadbeef\n")
	writeFile("run/dropbear", "#!/bin/sh\necho \"launch $*\" >> "+dir+"/launches\n")
	writeFile("addresses", "")
	writeFile("bin/md5sum", "#!/bin/sh\necho \"deadbeef  $1\"\n")
	writeFile("bin/ifconfig", "#!/bin/sh\n[ \"$1\" = br0 ] && cat "+dir+"/addresses\n")
	writeFile("bin/pgrep", "#!/bin/sh\nexit 1\n")
	writeFile("bin/setsid", "#!/bin/sh\ncase \"$*\" in\n    *--watch-lan*|*--wait-lan*)\n        _m=\""+dir+"/waiter.$$.alive\"\n        : > \"$_m\"\n        \"$@\"\n        _rc=$?\n        rm -f \"$_m\"\n        exit $_rc\n        ;;\nesac\nexec \"$@\"\n")
	// Slow wait ticks slightly so stop.sh runs mid-wait before IP arrives.
	realSleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("missing sleep")
	}
	writeFile("bin/sleep", "#!/bin/sh\nexec "+realSleep+" 0.08\n")

	t.Cleanup(func() {
		_ = os.Remove(filepath.Join(dir, "dropbear-lite-wait"))
		_ = os.Remove(filepath.Join(dir, "dropbear-lite-watch"))
		for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
			if matches, _ := filepath.Glob(filepath.Join(dir, "waiter.*.alive")); len(matches) == 0 {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
	})

	start := time.Now()
	startCmd := exec.Command(sh, filepath.Join(dir, "ssh/start.sh"))
	startCmd.Dir = dir
	startCmd.Env = []string{"PATH=" + filepath.Join(dir, "bin")}
	if out, err := startCmd.CombinedOutput(); err != nil {
		t.Fatalf("start.sh failed when br0 has no IPv4: %v %s", err, out)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("lite start.sh blocked caller for %v waiting for br0 IPv4", elapsed)
	}
	// Wait until background --wait-lan has started (waitfile exists, lock released).
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		if _, err := os.Stat(filepath.Join(dir, "dropbear-lite-wait")); err == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	stopCmd := exec.Command(sh, filepath.Join(dir, "ssh/stop.sh"))
	stopCmd.Dir = dir
	stopCmd.Env = []string{"PATH=" + filepath.Join(dir, "bin")}
	if out, err := stopCmd.CombinedOutput(); err != nil {
		t.Fatalf("stop.sh failed: %v %s", err, out)
	}
	// Now br0 receives an IP after stop.sh succeeded; cancelled waiter must NOT launch Dropbear.
	writeFile("addresses", " inet addr:10.10.1.50\n")
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		if matches, _ := filepath.Glob(filepath.Join(dir, "waiter.*.alive")); len(matches) == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "launches")); err == nil && len(b) > 0 {
		t.Fatalf("dropbear resurrected after stop.sh: %s", b)
	}
}

func TestSR6105PinnedRestoreAndRescueBlockMismatchedE2631AndUnknownBoard(t *testing.T) {
	// 1. Pinned sr6105 RestoreStock (RestoreConfigBin=false) on a real E2631
	//    (boardtype=E1630, DevInfo=ZXHN E2631) must abort BEFORE removing files.
	for _, tier := range []RestoreTier{RestoreStandard, RestoreFull} {
		sh := newLiteFakeShell(4096)
		sh.files[LiteConfigPath] = []byte(`{"sentinel":"keep"}`)
		wrapped := &sr6211DevInfoShell{
			liteFakeShell: sh,
			devInfoXML:    `<Tbl name="DevInfo"><Row No="0"><DM name="ModelName" val="ZXHN E2631"/></Row></Tbl>`,
		}
		deps := Deps{
			OpenSSH: func(context.Context, Request) (Transport, error) { return wrapped, nil },
			Probe:   func(context.Context, string, int, time.Duration) bool { return false },
		}
		_, err := RestoreStock(context.Background(), Request{
			Host:      "192.168.5.1",
			ProfileID: "sr6105",
			WorkDir:   t.TempDir(),
		}, deps, RestoreOptions{
			Tier:        tier,
			ConfirmFull: tier == RestoreFull,
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "e2631") {
			t.Fatalf("RestoreStock(pinned sr6105 on E2631, tier=%s) err=%v, want e2631 mismatch rejection", tier, err)
		}
		if len(sh.files[LiteConfigPath]) == 0 {
			t.Fatalf("RestoreStock(tier=%s) deleted LiteConfigPath despite mismatch", tier)
		}
	}

	// 2. Pinned shared-board RescuePlugins must fail closed in BOTH directions
	//    (sr6105 on E2631, e2631 on SR6105, and unrecognized E1630A).
	for _, tc := range []struct {
		name      string
		profileID string
		boardtype string
		devInfo   string
	}{
		{"pinned_sr6105_on_e2631", "sr6105", "type : E1630\n", `<Tbl name="DevInfo"><Row No="0"><DM name="ModelName" val="ZXHN E2631"/></Row></Tbl>`},
		{"pinned_e2631_on_sr6105", "e2631", "type : E1630\n", `<Tbl name="DevInfo"><Row No="0"><DM name="ModelName" val="ZXSLC SR6105"/></Row></Tbl>`},
		{"unknown_board_e1630a", "sr6105", "type : E1630A\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mutated := false
			tr := scriptedRescue{run: func(cmd string) (string, int) {
				switch {
				case strings.Contains(cmd, "boardtype"):
					return tc.boardtype, 0
				case strings.Contains(cmd, "sendcmd 1 DB p DevInfo"):
					return tc.devInfo, 0
				default:
					mutated = true
					return "", 1
				}
			}}
			_, err := RescuePlugins(context.Background(), Request{
				Host:      "router.test",
				ProfileID: tc.profileID,
			}, Deps{
				OpenSSH: func(context.Context, Request) (Transport, error) { return tr, nil },
			}, PluginDisableAll, nil)
			if err == nil {
				t.Fatalf("RescuePlugins(%s) unexpectedly succeeded", tc.name)
			}
			if mutated {
				t.Fatalf("RescuePlugins(%s) executed mutation commands despite mismatch", tc.name)
			}
		})
	}

	// 3. Pinned sr6105 RestoreStock must still verify DevInfo when boardtype read fails.
	t.Run("restore_rejects_devinfo_mismatch_when_boardtype_fails", func(t *testing.T) {
		mutated := false
		tr := scriptedRescue{run: func(cmd string) (string, int) {
			switch {
			case strings.Contains(cmd, "boardtype"):
				return "", 1
			case strings.Contains(cmd, "sendcmd 1 DB p DevInfo"):
				return `<Tbl name="DevInfo"><Row No="0"><DM name="ModelName" val="ZXHN E2631"/></Row></Tbl>`, 0
			default:
				mutated = true
				return "", 0
			}
		}}
		_, err := RestoreStock(context.Background(), Request{
			Host:      "192.168.5.1",
			ProfileID: "sr6105",
			WorkDir:   t.TempDir(),
		}, Deps{
			OpenSSH: func(context.Context, Request) (Transport, error) { return tr, nil },
			Probe:   func(context.Context, string, int, time.Duration) bool { return false },
		}, RestoreOptions{Tier: RestoreStandard}, nil)
		if err == nil || !strings.Contains(err.Error(), "e2631") {
			t.Fatalf("RestoreStock(boardtype fail on E2631) err=%v, want e2631 mismatch rejection", err)
		}
		if mutated {
			t.Fatal("RestoreStock mutated device despite DevInfo mismatch")
		}
	})
}

func TestLiteSSHFastPathUpgradesLegacyStartScriptMissingWatchLAN(t *testing.T) {
	sh := newLiteFakeShell(4567)
	sh.files[liteDropbearXZPath] = []byte("old-dropbear")
	sh.files[liteSSHStartPath] = []byte("#!/bin/sh\nsync_dev_nodes() { :; }\n# legacy v2.4.0 script without watch-lan\n")
	sh.files[LiteHookDir+"/start.sh"] = []byte(liteHookStartScript)
	probeCmd := "test -s '/status/zteplus-lite/ssh/dropbear.xz' && test -x '/status/zteplus-lite/ssh/start.sh' && grep 'sync_dev_nodes' '/status/zteplus-lite/ssh/start.sh' >/dev/null 2>&1 && grep -- '--watch-lan' '/status/zteplus-lite/ssh/start.sh' >/dev/null 2>&1 && test -x '/owdptsplugin/bin/owdpts/start.sh' && echo ready || echo missing"
	out, _, code, err := sh.Run(context.Background(), probeCmd)
	if err != nil || code != 0 || strings.TrimSpace(out) != "missing" {
		t.Fatalf("legacy sync_dev_nodes-only script probe = (%q, rc=%d, err=%v), want missing", strings.TrimSpace(out), code, err)
	}
	sh.files[liteSSHStartPath] = []byte(liteSSHStartScript)
	out, _, code, err = sh.Run(context.Background(), probeCmd)
	if err != nil || code != 0 || strings.TrimSpace(out) != "ready" {
		t.Fatalf("current liteSSHStartScript probe = (%q, rc=%d, err=%v), want ready", strings.TrimSpace(out), code, err)
	}
}

func TestLiteSSHOnlyEmptyBinDirNotReportedAsPanelInstalled(t *testing.T) {
	// 1) SSH-only upload must no longer pre-create /status/zteplus-lite/bin.
	sh := newLiteFakeShell(4567)
	if err := uploadLiteSSHTree(context.Background(), sh, "192.168.5.1", []byte("dropbear"), "ssh-ed25519 AAAA test", true); err != nil {
		t.Fatalf("uploadLiteSSHTree: %v", err)
	}
	for _, cmd := range sh.seen {
		if strings.Contains(cmd, "mkdir -p "+LiteBinDir) {
			t.Fatalf("uploadLiteSSHTree must not create %s: seen=%q", LiteBinDir, cmd)
		}
	}

	// 2) Real-shell check of litePanelResidueProbeCmd() for legacy routers that already
	//    have an empty /status/zteplus-lite/bin directory left by older SSH-only setup.
	shells := []string{"sh"}
	if dashPath, err := exec.LookPath("dash"); err == nil && dashPath != "" {
		shells = append(shells, dashPath)
	}
	baseCmd := litePanelResidueProbeCmd()
	if framed := len(baseCmd) + 96; framed > 480 {
		t.Fatalf("litePanelResidueProbeCmd framed length = %d, want <= 480", framed)
	}
	for _, shellBin := range shells {
		for _, tc := range []struct {
			name  string
			setup func(t *testing.T, dir string)
			want  string
		}{
			{
				name:  "missing_lite_dir",
				setup: func(t *testing.T, dir string) { _ = os.RemoveAll(dir) },
				want:  "no",
			},
			{
				name: "ssh_only_without_bin",
				setup: func(t *testing.T, dir string) {
					if err := os.MkdirAll(filepath.Join(dir, "ssh"), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, "start.sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
						t.Fatal(err)
					}
				},
				want: "no",
			},
			{
				name: "legacy_ssh_only_with_empty_bin_dir",
				setup: func(t *testing.T, dir string) {
					if err := os.MkdirAll(filepath.Join(dir, "ssh"), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, "start.sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
						t.Fatal(err)
					}
				},
				want: "no",
			},
			{
				name: "bin_contains_binary",
				setup: func(t *testing.T, dir string) {
					if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, "bin", "zteplus-lite.xz"), []byte("xz"), 0o644); err != nil {
						t.Fatal(err)
					}
				},
				want: "yes",
			},
			{
				name: "bin_contains_dotfile",
				setup: func(t *testing.T, dir string) {
					if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, "bin", ".tmp"), []byte("x"), 0o644); err != nil {
						t.Fatal(err)
					}
				},
				want: "yes",
			},
			{
				name: "bin_contains_double_dot_file",
				setup: func(t *testing.T, dir string) {
					if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, "bin", "..tmp"), []byte("x"), 0o644); err != nil {
						t.Fatal(err)
					}
				},
				want: "yes",
			},
			{
				name: "bin_is_symlink",
				setup: func(t *testing.T, dir string) {
					if err := os.Symlink("/nonexistent", filepath.Join(dir, "bin")); err != nil {
						t.Fatal(err)
					}
				},
				want: "yes",
			},
			{
				name: "bin_is_regular_file",
				setup: func(t *testing.T, dir string) {
					if err := os.WriteFile(filepath.Join(dir, "bin"), []byte("x"), 0o644); err != nil {
						t.Fatal(err)
					}
				},
				want: "yes",
			},
			{
				name: "config_json_exists",
				setup: func(t *testing.T, dir string) {
					if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte("{}"), 0o600); err != nil {
						t.Fatal(err)
					}
				},
				want: "yes",
			},
		} {
			t.Run(filepath.Base(shellBin)+"/"+tc.name, func(t *testing.T) {
				dir := filepath.Join(t.TempDir(), "zteplus-lite")
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				tc.setup(t, dir)
				cmd := strings.Replace(baseCmd, LiteDir, shellQuote(dir), 1)
				out, err := exec.Command(shellBin, "-c", cmd).CombinedOutput()
				if err != nil {
					t.Fatalf("%s -c failed: %v, out=%q", shellBin, err, string(out))
				}
				if got := strings.TrimSpace(string(out)); got != tc.want {
					t.Fatalf("probe(%s) = %q, want %q (cmd=%s)", tc.name, got, tc.want, cmd)
				}
			})
		}
	}
}
