package localui

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"zteplus-companion/core/sshclient"
	"zteplus-companion/core/workflow"
	"zteplus-companion/core/ztecfg"
)

func buildSyntheticConfigBin(t *testing.T, withZTEPlus bool) []byte {
	t.Helper()
	prof, ok := ztecfg.ProfileByID("be5100")
	if !ok {
		t.Fatal("missing be5100 profile")
	}
	pluginRows := `<Tbl name="PluginInfo" RowCount="1"><Row No="0"><DM name="PluginName" val="uu"/></Row></Tbl>`
	if withZTEPlus {
		pluginRows = `<Tbl name="PluginInfo" RowCount="2"><Row No="0"><DM name="PluginName" val="uu"/></Row><Row No="1"><DM name="PluginName" val="zteplus"/></Row></Tbl>`
	}
	xml := `<?xml version="1.0"?><DB><Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/></Row></Tbl>` + pluginRows + `</DB>`
	blob, err := ztecfg.Encode([]byte(xml), prof.Keys[0], 65536)
	if err != nil {
		t.Fatalf("encode synthetic config.bin: %v", err)
	}
	return blob
}

func TestMigrationExportAndImportRoundTripAndDedup(t *testing.T) {
	srcDir := t.TempDir()
	cleanBlob := buildSyntheticConfigBin(t, false)
	dirtyBlob := buildSyntheticConfigBin(t, true)

	cleanTrue := true
	cleanFalse := false
	seedBackupDir(t, srcDir, "20260417-100000-stock", cleanBlob, workflow.Manifest{
		SchemaVersion: 1,
		CreatedAt:     time.Date(2026, 4, 17, 10, 0, 0, 0, time.UTC),
		Host:          "192.168.5.1",
		ProfileID:     "be5100",
		CleanStock:    &cleanTrue,
	}, true)
	seedBackupDir(t, srcDir, "20260417-110000-snapshot", dirtyBlob, workflow.Manifest{
		SchemaVersion: 1,
		CreatedAt:     time.Date(2026, 4, 17, 11, 0, 0, 0, time.UTC),
		Host:          "192.168.5.1",
		ProfileID:     "be5100",
		CleanStock:    &cleanFalse,
	}, true)

	kp, err := sshclient.GenerateEd25519Keypair("test-migration")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(srcDir, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := sshclient.WriteKeyFile(filepath.Join(srcDir, "keys", "zteplus_ed25519"), kp.PrivateKeyPEM); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "keys", "zteplus_ed25519.pub"), []byte(kp.PublicKeyLine+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Default export includes only clean stock backups + keys (excludes snapshot).
	zipBytes, manifest, err := ExportMigrationBundle(srcDir, "1.0.0", false)
	if err != nil {
		t.Fatalf("ExportMigrationBundle: %v", err)
	}
	if len(manifest.BackupDirs) != 1 || manifest.BackupDirs[0] != "20260417-100000-stock" {
		t.Fatalf("manifest.BackupDirs = %v, want only clean stock", manifest.BackupDirs)
	}
	if len(manifest.KeyFiles) != 2 {
		t.Fatalf("manifest.KeyFiles = %v, want private+pub", manifest.KeyFiles)
	}

	// Import into fresh workDir.
	dstDir := t.TempDir()
	imp1, err := ImportMigrationBundle(dstDir, zipBytes)
	if err != nil {
		t.Fatalf("ImportMigrationBundle first: %v", err)
	}
	if len(imp1.ImportedBackups) != 1 || len(imp1.ImportedKeys) != 2 {
		t.Fatalf("unexpected first import result: %+v", imp1)
	}

	// Second import of identical bundle must deduplicate without duplicating files.
	imp2, err := ImportMigrationBundle(dstDir, zipBytes)
	if err != nil {
		t.Fatalf("ImportMigrationBundle second: %v", err)
	}
	if len(imp2.ImportedBackups) != 0 || len(imp2.SkippedBackups) != 1 || len(imp2.ImportedKeys) != 0 || len(imp2.SkippedKeys) != 2 {
		t.Fatalf("expected second import to skip identical items, got %+v", imp2)
	}

	// Colliding key with different content must NOT overwrite existing key.
	srcDir2 := t.TempDir()
	kp2, err := sshclient.GenerateEd25519Keypair("other-device")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(srcDir2, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := sshclient.WriteKeyFile(filepath.Join(srcDir2, "keys", "zteplus_ed25519"), kp2.PrivateKeyPEM); err != nil {
		t.Fatal(err)
	}
	zipBytes2, _, err := ExportMigrationBundle(srcDir2, "1.0.0", false)
	if err != nil {
		t.Fatal(err)
	}
	imp3, err := ImportMigrationBundle(dstDir, zipBytes2)
	if err != nil {
		t.Fatalf("ImportMigrationBundle collision: %v", err)
	}
	if len(imp3.ImportedKeys) != 1 || imp3.ImportedKeys[0] == "zteplus_ed25519" {
		t.Fatalf("expected non-colliding imported key name, got %+v", imp3.ImportedKeys)
	}
	// Original key in dstDir must remain untouched.
	origAfter, err := os.ReadFile(filepath.Join(dstDir, "keys", "zteplus_ed25519"))
	if err != nil || string(origAfter) != string(kp.PrivateKeyPEM) {
		t.Fatalf("existing key was overwritten!")
	}
}

func TestImportMigrationBundleRejectsZipSlip(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("backups/../../evil/config.bin")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("evil"))
	_ = zw.Close()

	if _, err := ImportMigrationBundle(t.TempDir(), buf.Bytes()); err == nil {
		t.Fatalf("expected zip-slip path to be rejected")
	}
}

func TestSingleBackupZipExportPreservesDeviceBinding(t *testing.T) {
	srcDir := t.TempDir()
	cleanBlob := buildSyntheticConfigBin(t, false)
	cleanTrue := true
	seedBackupDir(t, srcDir, "20261231-090000-stock", cleanBlob, workflow.Manifest{
		SchemaVersion: 1,
		CreatedAt:     time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC),
		Host:          "192.168.5.1",
		ProfileID:     "be5100",
		Firmware:      "V1.0.0.4B8.8000",
		CleanStock:    &cleanTrue,
		WebBinding:    "sha256:synthetic-device-binding-token",
	}, true)

	// ListBackups exposes both BundleDownloadURL (?format=zip) and legacy raw DownloadURL.
	items, err := ListBackups(srcDir)
	if err != nil || len(items) != 1 {
		t.Fatalf("ListBackups = (%d, %v)", len(items), err)
	}
	if items[0].BundleDownloadURL != "/api/backups/download?path=20261231-090000-stock&format=zip" {
		t.Fatalf("BundleDownloadURL = %q", items[0].BundleDownloadURL)
	}

	srv := newTestServer(t)
	srv.baseWorkDir = srcDir
	h := srv.routes()
	rec := do(t, h, "GET", items[0].BundleDownloadURL, nil, map[string]string{
		"X-ZTEPlus-Token": srv.token,
	})
	if rec.Code != 200 {
		t.Fatalf("single backup zip download = %d: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/zip" {
		t.Fatalf("Content-Type = %q, want application/zip", ct)
	}

	// Import exported single-backup ZIP into a brand-new workDir (simulating Android reinstall).
	dstDir := t.TempDir()
	imp, err := ImportMigrationBundle(dstDir, rec.Body.Bytes())
	if err != nil {
		t.Fatalf("ImportMigrationBundle(single): %v", err)
	}
	if len(imp.ImportedBackups) != 1 || imp.ImportedBackups[0] != "20261231-090000-stock" {
		t.Fatalf("unexpected import result: %+v", imp)
	}
	m, _, verr := workflow.VerifiedBackupConfig(filepath.Join(dstDir, "backups", "20261231-090000-stock"))
	if verr != nil {
		t.Fatalf("re-imported backup failed VerifiedBackupConfig: %v", verr)
	}
	if m.WebBinding != "sha256:synthetic-device-binding-token" {
		t.Fatalf("WebBinding lost across single-backup ZIP round-trip: %q", m.WebBinding)
	}

	// Verify manifest.sha256 is preserved when present and directories missing
	// manifest.json are rejected by ExportSingleBackupBundle.
	shaPath := filepath.Join(srcDir, "backups", "20261231-090000-stock", "manifest.sha256")
	if err := os.WriteFile(shaPath, []byte("deadbeef  manifest.json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec = do(t, h, "GET", items[0].BundleDownloadURL, nil, map[string]string{
		"X-ZTEPlus-Token": srv.token,
	})
	if rec.Code != 200 {
		t.Fatalf("single backup zip with sha256 = %d: %s", rec.Code, rec.Body.String())
	}
	dstDir2 := t.TempDir()
	if _, err := ImportMigrationBundle(dstDir2, rec.Body.Bytes()); err != nil {
		t.Fatalf("ImportMigrationBundle(with sha256): %v", err)
	}
	if _, err := os.Stat(filepath.Join(dstDir2, "backups", "20261231-090000-stock", "manifest.sha256")); err != nil {
		t.Fatalf("manifest.sha256 not preserved across round-trip: %v", err)
	}
	incompleteDir := filepath.Join(srcDir, "backups", "20261231-090001-incomplete")
	if err := os.MkdirAll(incompleteDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(incompleteDir, "config.bin"), cleanBlob, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ExportSingleBackupBundle(srcDir, "20261231-090001-incomplete", "2.4.5"); err == nil {
		t.Fatal("expected ExportSingleBackupBundle to reject backup missing manifest.json")
	}
}

func TestSR7011StockUUPendingBackupSelectableAndMigratable(t *testing.T) {
	prof, ok := ztecfg.ProfileByID("sr7011")
	if !ok {
		t.Fatal("missing sr7011 profile")
	}
	uuXML := `<?xml version="1.0"?><DB>` +
		`<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXSLC SR7011"/></Row></Tbl>` +
		`<Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/></Row></Tbl>` +
		`<Tbl name="QDCfg" RowCount="1"><Row No="0"><DM name="QdUUplugindEnable" val="1"/></Row></Tbl>` +
		`</DB>`
	uuBlob, err := ztecfg.Encode([]byte(uuXML), prof.Keys[0], 65536)
	if err != nil {
		t.Fatal(err)
	}
	dirtyXML := `<?xml version="1.0"?><DB>` +
		`<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXSLC SR7011"/></Row></Tbl>` +
		`<Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="1"/><DM name="Lan_Enable" val="1"/><DM name="Wan_Enable" val="0"/></Row></Tbl>` +
		`<Tbl name="QDCfg" RowCount="1"><Row No="0"><DM name="QdUUplugindEnable" val="1"/></Row></Tbl>` +
		`</DB>`
	dirtyBlob, err := ztecfg.Encode([]byte(dirtyXML), prof.Keys[0], 65536)
	if err != nil {
		t.Fatal(err)
	}

	clean, flags := workflow.InspectConfigBinState([]byte(uuXML), prof)
	if clean || !workflow.IsStockUUPendingOnlyFlags(flags) {
		t.Fatalf("InspectConfigBinState(uu) = (%v, %v), want (false, [qduu_ssh])", clean, flags)
	}

	wd := t.TempDir()
	cleanFalse := false
	seedBackupDir(t, wd, "20261231-100000-snapshot", uuBlob, workflow.Manifest{
		SchemaVersion: 1,
		CreatedAt:     time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC),
		Host:          "192.168.5.1",
		ProfileID:     "sr7011",
		CleanStock:    &cleanFalse,
		ConfigFlags:   []string{"qduu_ssh"},
	}, true)
	seedBackupDir(t, wd, "20261231-110000-snapshot", dirtyBlob, workflow.Manifest{
		SchemaVersion: 1,
		CreatedAt:     time.Date(2026, 12, 31, 11, 0, 0, 0, time.UTC),
		Host:          "192.168.5.1",
		ProfileID:     "sr7011",
		CleanStock:    &cleanFalse,
		ConfigFlags:   []string{"telnet_open", "qduu_ssh"},
	}, true)

	list, err := ListBackups(wd)
	if err != nil || len(list) != 2 {
		t.Fatalf("ListBackups = (%d, %v)", len(list), err)
	}
	byID := map[string]BackupEntry{}
	for _, b := range list {
		byID[b.ID] = b
	}
	if !byID["20261231-100000-snapshot"].StockUUPending {
		t.Fatalf("expected SR7011 qduu_ssh-only backup to have StockUUPending=true: %+v", byID["20261231-100000-snapshot"])
	}
	if byID["20261231-110000-snapshot"].StockUUPending {
		t.Fatalf("expected SR7011 telnet_open+qduu_ssh backup to have StockUUPending=false")
	}

	// discoverLocalResources must include the StockUUPending backup, and skip the telnet_open snapshot.
	rep := discoverLocalResources(wd, "", t.TempDir(), "", "darwin")
	if len(rep.ConfigBins) != 1 || rep.ConfigBins[0].Label != "20261231-100000-snapshot/config.bin" {
		t.Fatalf("discover ConfigBins = %+v, want only 20261231-100000-snapshot/config.bin", rep.ConfigBins)
	}

	// Default migration export (includeSnapshots=false) must include the SR7011 StockUUPending backup only.
	_, manifest, err := ExportMigrationBundle(wd, "2.4.5", false)
	if err != nil {
		t.Fatalf("ExportMigrationBundle: %v", err)
	}
	if len(manifest.BackupDirs) != 1 || manifest.BackupDirs[0] != "20261231-100000-snapshot" {
		t.Fatalf("manifest.BackupDirs = %v, want [20261231-100000-snapshot]", manifest.BackupDirs)
	}
}

func TestMigrationExportIncludesActiveUploadedKeyOnly(t *testing.T) {
	wd := t.TempDir()
	uploadsDir := filepath.Join(wd, "uploads")
	if err := os.MkdirAll(uploadsDir, 0o700); err != nil {
		t.Fatal(err)
	}

	activeKP, err := sshclient.GenerateEd25519Keypair("mobile-active")
	if err != nil {
		t.Fatal(err)
	}
	otherKP, err := sshclient.GenerateEd25519Keypair("mobile-unselected")
	if err != nil {
		t.Fatal(err)
	}
	extDir := t.TempDir()
	extKP, err := sshclient.GenerateEd25519Keypair("external-host-key")
	if err != nil {
		t.Fatal(err)
	}

	activeUpload := filepath.Join(uploadsDir, "20261231-120000-a1b2c3d4-my_router_ed25519")
	otherUpload := filepath.Join(uploadsDir, "20261231-120100-deadbeef-other_ed25519")
	extKey := filepath.Join(extDir, "id_ed25519")
	if err := sshclient.WriteKeyFile(activeUpload, activeKP.PrivateKeyPEM); err != nil {
		t.Fatal(err)
	}
	if err := sshclient.WriteKeyFile(otherUpload, otherKP.PrivateKeyPEM); err != nil {
		t.Fatal(err)
	}
	if err := sshclient.WriteKeyFile(extKey, extKP.PrivateKeyPEM); err != nil {
		t.Fatal(err)
	}

	// Pass activeUpload + external key (external key must be strictly rejected).
	zipBytes, manifest, err := ExportMigrationBundleWithKeys(wd, "2.4.5", false, []string{activeUpload, extKey})
	if err != nil {
		t.Fatalf("ExportMigrationBundleWithKeys: %v", err)
	}
	if len(manifest.KeyFiles) != 1 || manifest.KeyFiles[0] != "my_router_ed25519" {
		t.Fatalf("manifest.KeyFiles = %v, want [my_router_ed25519] (clean name, no unselected/external keys)", manifest.KeyFiles)
	}

	// Import into new mobile workDir -> lands in keys/ and becomes DefaultKey automatically.
	newWD := t.TempDir()
	imp, err := ImportMigrationBundle(newWD, zipBytes)
	if err != nil {
		t.Fatalf("ImportMigrationBundle: %v", err)
	}
	if len(imp.ImportedKeys) != 1 || imp.ImportedKeys[0] != "my_router_ed25519" {
		t.Fatalf("ImportedKeys = %v, want [my_router_ed25519]", imp.ImportedKeys)
	}
	rep := discoverLocalResources(newWD, "", t.TempDir(), "", "android")
	wantKeyPath := filepath.Join(newWD, "keys", "my_router_ed25519")
	if rep.DefaultKey != wantKeyPath {
		t.Fatalf("new phone DefaultKey = %q, want %q", rep.DefaultKey, wantKeyPath)
	}

	// Also verify HTTP /api/migration/export honors active_key_file query param,
	// overrides stale cfg.SSHKeyPath when selecting a different upload, and allows
	// explicitly clearing uploaded-key inclusion via active_key_file=.
	srv := newTestServer(t)
	srv.baseWorkDir = wd
	srv.cfg.SSHKeyPath = otherUpload
	h := srv.routes()
	rec := do(t, h, "GET", "/api/migration/export?active_key_file=20261231-120000-a1b2c3d4-my_router_ed25519", nil, map[string]string{
		"X-ZTEPlus-Token": srv.token,
	})
	if rec.Code != 200 {
		t.Fatalf("HTTP migration export with active_key_file = %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("X-Migration-Keys"); got != "1" {
		t.Fatalf("X-Migration-Keys = %q, want 1 (must not also include stale cfg.SSHKeyPath)", got)
	}
	recClear := do(t, h, "GET", "/api/migration/export?active_key_file=", nil, map[string]string{
		"X-ZTEPlus-Token": srv.token,
	})
	if recClear.Code == 200 {
		t.Fatalf("expected empty migration export when active_key_file= clears stale cfg.SSHKeyPath and no backups exist")
	}
}
