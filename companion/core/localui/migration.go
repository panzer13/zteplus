package localui

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"zteplus-companion/core/ztecfg"
)

const (
	migrationManifestName  = "migration-manifest.json"
	maxMigrationZipBytes   = 16 << 20
	maxMigrationEntries    = 128
	maxMigrationBackupFile = 4 << 20
	maxMigrationKeyFile    = 64 << 10
)

// MigrationManifest records what is stored inside a ZTEPlus-Tool migration zip.
// Router admin passwords (profile.json) are NEVER included.
type MigrationManifest struct {
	SchemaVersion int      `json:"schema_version"`
	CreatedAt     string   `json:"created_at"`
	ToolVersion   string   `json:"tool_version,omitempty"`
	BackupDirs    []string `json:"backup_dirs"`
	KeyFiles      []string `json:"key_files"`
	Notice        string   `json:"notice"`
}

// MigrationImportResult summarizes what was restored from an imported migration zip.
type MigrationImportResult struct {
	ImportedBackups []string `json:"imported_backups"`
	SkippedBackups  []string `json:"skipped_backups,omitempty"`
	ImportedKeys    []string `json:"imported_keys"`
	SkippedKeys     []string `json:"skipped_keys,omitempty"`
	WorkDir         string   `json:"work_dir"`
}

// ExportMigrationBundle builds a portable zip containing ZTEPlus-managed config
// backups and SSH keys from workDir (never profile.json or ~/.ssh keys).
func ExportMigrationBundle(workDir, toolVersion string, includeSnapshots bool) ([]byte, MigrationManifest, error) {
	return ExportMigrationBundleWithKeys(workDir, toolVersion, includeSnapshots, nil)
}

// ExportSingleBackupBundle exports one structured backup folder inside
// <workDir>/backups/<dirName> as a migration-compatible zip preserving
// config.bin, manifest.json (device identity binding), and optional metadata.
func ExportSingleBackupBundle(workDir, dirName, toolVersion string) ([]byte, MigrationManifest, error) {
	if !isSafeSingleSegment(dirName) {
		return nil, MigrationManifest{}, errors.New("非法的备份目录名")
	}
	wd := DefaultWorkDir(workDir)
	backupsRoot := filepath.Join(wd, "backups")
	realRoot, err := filepath.EvalSymlinks(backupsRoot)
	if err != nil {
		return nil, MigrationManifest{}, fmt.Errorf("备份目录不存在: %w", err)
	}
	srcDir := filepath.Join(realRoot, dirName)
	realSrcDir, evalErr := filepath.EvalSymlinks(srcDir)
	if evalErr != nil || !isWithinDir(realRoot, realSrcDir) {
		return nil, MigrationManifest{}, errors.New("未找到指定的备份目录")
	}
	fi, statErr := os.Stat(realSrcDir)
	if statErr != nil || !fi.IsDir() {
		return nil, MigrationManifest{}, errors.New("未找到指定的备份目录")
	}
	cfgInfo, cfgErr := os.Stat(filepath.Join(realSrcDir, "config.bin"))
	if cfgErr != nil || !cfgInfo.Mode().IsRegular() || cfgInfo.Size() <= 0 {
		return nil, MigrationManifest{}, errors.New("该备份目录中不包含 config.bin")
	}
	mfInfo, mfErr := os.Stat(filepath.Join(realSrcDir, "manifest.json"))
	if mfErr != nil || !mfInfo.Mode().IsRegular() || mfInfo.Size() <= 0 {
		return nil, MigrationManifest{}, errors.New("该备份目录缺少同机校验清单 manifest.json")
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	writtenFiles := 0
	var totalBytes int64
	addZipFile := makeMigrationZipAdder(zw, &writtenFiles, &totalBytes)

	manifest := MigrationManifest{
		SchemaVersion: 1,
		CreatedAt:     time.Now().UTC().Format(time.RFC3339),
		ToolVersion:   strings.TrimSpace(toolVersion),
		BackupDirs:    []string{},
		KeyFiles:      []string{},
		Notice:        "内含路由器原厂配置备份与同机校验清单，可用于「导入迁移包」完整还原，请妥善保管，切勿上传至公开网络。",
	}

	added, err := appendBackupDirToZip(realRoot, dirName, true, addZipFile)
	if err != nil {
		_ = zw.Close()
		return nil, MigrationManifest{}, err
	}
	if !added {
		_ = zw.Close()
		return nil, MigrationManifest{}, errors.New("该备份目录中不包含可导出的备份文件")
	}
	manifest.BackupDirs = append(manifest.BackupDirs, dirName)

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		_ = zw.Close()
		return nil, MigrationManifest{}, err
	}
	if err := addZipFile(migrationManifestName, append(manifestBytes, '\n'), 0o600); err != nil {
		_ = zw.Close()
		return nil, MigrationManifest{}, err
	}
	if err := zw.Close(); err != nil {
		return nil, MigrationManifest{}, err
	}
	return buf.Bytes(), manifest, nil
}

func makeMigrationZipAdder(zw *zip.Writer, writtenFiles *int, totalBytes *int64) func(string, []byte, os.FileMode) error {
	return func(zipPath string, data []byte, mode os.FileMode) error {
		if *writtenFiles >= maxMigrationEntries {
			return errors.New("迁移包文件数量超过上限")
		}
		if *totalBytes+int64(len(data)) > maxMigrationZipBytes {
			return errors.New("迁移包体积超过 16 MiB 上限")
		}
		hdr := &zip.FileHeader{
			Name:     zipPath,
			Method:   zip.Deflate,
			Modified: time.Now().UTC(),
		}
		hdr.SetMode(mode)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		if _, err := w.Write(data); err != nil {
			return err
		}
		*writtenFiles++
		*totalBytes += int64(len(data))
		return nil
	}
}

func appendBackupDirToZip(realRoot, dirName string, requireCore bool, addZipFile func(string, []byte, os.FileMode) error) (bool, error) {
	if !isSafeSingleSegment(dirName) {
		return false, nil
	}
	srcDir := filepath.Join(realRoot, dirName)
	realSrcDir, evalErr := filepath.EvalSymlinks(srcDir)
	if evalErr != nil || !isWithinDir(realRoot, realSrcDir) {
		return false, nil
	}
	fi, statErr := os.Stat(realSrcDir)
	if statErr != nil || !fi.IsDir() {
		return false, nil
	}
	addedAny := false
	addedConfig := false
	addedManifest := false
	for _, fname := range []string{"config.bin", "manifest.json", "manifest.sha256", "device.json", "install-record.json"} {
		fp := filepath.Join(realSrcDir, fname)
		realFP, fpErr := filepath.EvalSymlinks(fp)
		if fpErr != nil {
			if requireCore && (fname == "config.bin" || fname == "manifest.json") {
				return false, fmt.Errorf("缺少必需备份文件 %s", fname)
			}
			continue
		}
		if !isWithinDir(realRoot, realFP) {
			if requireCore && (fname == "config.bin" || fname == "manifest.json") {
				return false, fmt.Errorf("备份文件路径非法 %s", fname)
			}
			continue
		}
		info, iErr := os.Stat(realFP)
		if iErr != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxMigrationBackupFile {
			if requireCore && (fname == "config.bin" || fname == "manifest.json") {
				return false, fmt.Errorf("必需备份文件 %s 无效或超过体积限制", fname)
			}
			continue
		}
		raw, rErr := os.ReadFile(realFP)
		if rErr != nil {
			if requireCore && (fname == "config.bin" || fname == "manifest.json") {
				return false, fmt.Errorf("读取 %s 失败: %w", fname, rErr)
			}
			continue
		}
		if err := addZipFile("backups/"+dirName+"/"+fname, raw, 0o600); err != nil {
			return false, err
		}
		addedAny = true
		if fname == "config.bin" {
			addedConfig = true
		} else if fname == "manifest.json" {
			addedManifest = true
		}
	}
	if requireCore && (!addedConfig || !addedManifest) {
		return false, errors.New("备份缺少 config.bin 或 manifest.json，无法导出同机校验包")
	}
	return addedAny, nil
}

// ExportMigrationBundleWithKeys builds a portable zip containing ZTEPlus-managed
// config backups and SSH keys from <workDir>/keys, plus any active uploaded SSH
// private keys explicitly referenced in extraKeyPaths that reside strictly inside
// <workDir>/uploads (never profile.json or ~/.ssh keys).
func ExportMigrationBundleWithKeys(workDir, toolVersion string, includeSnapshots bool, extraKeyPaths []string) ([]byte, MigrationManifest, error) {
	wd := DefaultWorkDir(workDir)
	backups, err := ListBackups(wd)
	if err != nil {
		return nil, MigrationManifest{}, fmt.Errorf("读取配置备份失败: %w", err)
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	writtenFiles := 0
	var totalBytes int64
	addZipFile := makeMigrationZipAdder(zw, &writtenFiles, &totalBytes)

	manifest := MigrationManifest{
		SchemaVersion: 1,
		CreatedAt:     time.Now().UTC().Format(time.RFC3339),
		ToolVersion:   strings.TrimSpace(toolVersion),
		BackupDirs:    []string{},
		KeyFiles:      []string{},
		Notice:        "内含路由器配置备份与 ZTEPlus 专用 SSH 私钥，请妥善保管，切勿上传至公开网络。",
	}

	// 1. Export clean stock backups, SR7011 stock-UU-pending backups, and optionally snapshots.
	backupsRoot := filepath.Join(wd, "backups")
	if realRoot, err := filepath.EvalSymlinks(backupsRoot); err == nil {
		seenDir := map[string]bool{}
		for _, b := range backups {
			if !includeSnapshots && b.CleanStock != nil && !*b.CleanStock && !b.StockUUPending {
				continue
			}
			dirName := strings.TrimSpace(b.DirName)
			if dirName == "" || seenDir[dirName] {
				continue
			}
			addedAny, err := appendBackupDirToZip(realRoot, dirName, false, addZipFile)
			if err != nil {
				_ = zw.Close()
				return nil, MigrationManifest{}, err
			}
			if addedAny {
				seenDir[dirName] = true
				manifest.BackupDirs = append(manifest.BackupDirs, dirName)
			}
		}
	}

	// 2. Export ZTEPlus-managed SSH keys from <workDir>/keys.
	seenKeySHA := map[string]bool{}
	usedKeyNames := map[string]bool{}
	keysRoot := filepath.Join(wd, "keys")
	if realKeysRoot, err := filepath.EvalSymlinks(keysRoot); err == nil {
		if entries, err := os.ReadDir(realKeysRoot); err == nil {
			for _, e := range entries {
				name := e.Name()
				if e.IsDir() || !isSafeSingleSegment(name) {
					continue
				}
				fp := filepath.Join(realKeysRoot, name)
				realFP, evalErr := filepath.EvalSymlinks(fp)
				if evalErr != nil || !isWithinDir(realKeysRoot, realFP) {
					continue
				}
				info, statErr := os.Stat(realFP)
				if statErr != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxMigrationKeyFile {
					continue
				}
				raw, rErr := os.ReadFile(realFP)
				if rErr != nil {
					continue
				}
				var mode os.FileMode
				switch {
				case bytesLookLikePrivateKey(raw):
					mode = 0o600
				case strings.HasSuffix(name, ".pub") && isValidAuthorizedKeyBytes(raw):
					mode = 0o644
				default:
					continue
				}
				if err := addZipFile("keys/"+name, raw, mode); err != nil {
					_ = zw.Close()
					return nil, MigrationManifest{}, err
				}
				seenKeySHA[sha256HexBytes(raw)] = true
				usedKeyNames[strings.ToLower(name)] = true
				manifest.KeyFiles = append(manifest.KeyFiles, name)
			}
		}
	}

	// 2b. Include active manually uploaded SSH private keys located strictly inside
	// <workDir>/uploads (mobile Android/iOS file picker uploads) without sweeping
	// unrelated files from uploads/ or ever reading outside workDir.
	if len(extraKeyPaths) > 0 {
		uploadsRoot := filepath.Join(wd, "uploads")
		if realUploadsRoot, err := filepath.EvalSymlinks(uploadsRoot); err == nil {
			for _, kp := range extraKeyPaths {
				kp = strings.TrimSpace(kp)
				if kp == "" {
					continue
				}
				realFP, evalErr := filepath.EvalSymlinks(kp)
				if evalErr != nil || !isWithinDir(realUploadsRoot, realFP) {
					continue
				}
				info, statErr := os.Stat(realFP)
				if statErr != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxMigrationKeyFile {
					continue
				}
				raw, rErr := os.ReadFile(realFP)
				if rErr != nil || !bytesLookLikePrivateKey(raw) {
					continue
				}
				sha := sha256HexBytes(raw)
				if seenKeySHA[sha] {
					continue
				}
				name := cleanUploadedKeyName(filepath.Base(realFP))
				if !isSafeSingleSegment(name) {
					name = "zteplus_uploaded_key"
				}
				if usedKeyNames[strings.ToLower(name)] {
					baseName := name
					for i := 1; i < 1000; i++ {
						cand := fmt.Sprintf("%s-%d", baseName, i)
						if !usedKeyNames[strings.ToLower(cand)] {
							name = cand
							break
						}
					}
				}
				if err := addZipFile("keys/"+name, raw, 0o600); err != nil {
					_ = zw.Close()
					return nil, MigrationManifest{}, err
				}
				seenKeySHA[sha] = true
				usedKeyNames[strings.ToLower(name)] = true
				manifest.KeyFiles = append(manifest.KeyFiles, name)

				// Include matching .pub inside uploads/ when present and valid.
				pubPath := realFP + ".pub"
				if realPub, pErr := filepath.EvalSymlinks(pubPath); pErr == nil && isWithinDir(realUploadsRoot, realPub) {
					if pInfo, pStat := os.Stat(realPub); pStat == nil && pInfo.Mode().IsRegular() && pInfo.Size() > 0 && pInfo.Size() <= maxMigrationKeyFile {
						if pubRaw, pRead := os.ReadFile(realPub); pRead == nil && isValidAuthorizedKeyBytes(pubRaw) && !seenKeySHA[sha256HexBytes(pubRaw)] {
							pubName := name + ".pub"
							if !usedKeyNames[strings.ToLower(pubName)] {
								if err := addZipFile("keys/"+pubName, pubRaw, 0o644); err != nil {
									_ = zw.Close()
									return nil, MigrationManifest{}, err
								}
								seenKeySHA[sha256HexBytes(pubRaw)] = true
								usedKeyNames[strings.ToLower(pubName)] = true
								manifest.KeyFiles = append(manifest.KeyFiles, pubName)
							}
						}
					}
				}
			}
		}
	}

	if len(manifest.BackupDirs) == 0 && len(manifest.KeyFiles) == 0 {
		_ = zw.Close()
		return nil, MigrationManifest{}, errors.New("当前数据目录中没有可导出的纯净原厂备份或 SSH 私钥")
	}

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		_ = zw.Close()
		return nil, MigrationManifest{}, err
	}
	if err := addZipFile(migrationManifestName, append(manifestBytes, '\n'), 0o600); err != nil {
		_ = zw.Close()
		return nil, MigrationManifest{}, err
	}
	if err := zw.Close(); err != nil {
		return nil, MigrationManifest{}, err
	}
	return buf.Bytes(), manifest, nil
}

// cleanUploadedKeyName strips the handleUpload "<YYYYMMDD>-<HHMMSS>-<8hex>-"
// prefix when present so migrated mobile keys land in keys/ with a clean name.
func cleanUploadedKeyName(base string) string {
	if len(base) > 25 && base[8] == '-' && base[15] == '-' && base[24] == '-' {
		ok := true
		for _, idx := range []int{0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13, 14} {
			if base[idx] < '0' || base[idx] > '9' {
				ok = false
				break
			}
		}
		if ok {
			for idx := 16; idx < 24; idx++ {
				c := base[idx]
				if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
					ok = false
					break
				}
			}
		}
		if ok {
			rest := base[25:]
			if isSafeSingleSegment(rest) {
				return rest
			}
		}
	}
	return base
}

// ImportMigrationBundle validates and imports a ZTEPlus-Tool migration zip into
// workDir/backups and workDir/keys without ever overwriting differing existing
// files or escaping workDir.
func ImportMigrationBundle(workDir string, zipData []byte) (MigrationImportResult, error) {
	wd := DefaultWorkDir(workDir)
	res := MigrationImportResult{
		ImportedBackups: []string{},
		SkippedBackups:  []string{},
		ImportedKeys:    []string{},
		SkippedKeys:     []string{},
		WorkDir:         wd,
	}
	if len(zipData) == 0 {
		return res, errors.New("迁移包为空")
	}
	if len(zipData) > maxMigrationZipBytes {
		return res, errors.New("迁移包超过 16 MiB 大小限制")
	}
	zr, err := zip.NewReader(bytes.NewReader(zipData), int64(len(zipData)))
	if err != nil {
		return res, fmt.Errorf("迁移包不是有效的 ZIP 文件: %w", err)
	}
	if len(zr.File) > maxMigrationEntries {
		return res, errors.New("迁移包内文件数量过多，已拒绝导入")
	}

	type stagedBackup struct {
		files map[string][]byte
	}
	backupsByDir := map[string]*stagedBackup{}
	var backupOrder []string
	type stagedKey struct {
		name string
		data []byte
		mode os.FileMode
	}
	var keys []stagedKey

	var totalUncompressed int64
	readZipEntry := func(f *zip.File, maxSize int64) ([]byte, error) {
		if f.FileInfo().Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("迁移包包含符号链接 %q，已拒绝", f.Name)
		}
		if f.UncompressedSize64 > uint64(maxSize) {
			return nil, fmt.Errorf("迁移包内文件 %q 超过大小限制", f.Name)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		data, err := io.ReadAll(io.LimitReader(rc, maxSize+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > maxSize {
			return nil, fmt.Errorf("迁移包内文件 %q 超过大小限制", f.Name)
		}
		totalUncompressed += int64(len(data))
		if totalUncompressed > maxMigrationZipBytes {
			return nil, errors.New("迁移包解压后总大小超过 16 MiB 限制")
		}
		return data, nil
	}

	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		cleanName := strings.ReplaceAll(f.Name, "\\", "/")
		if strings.HasPrefix(cleanName, "/") || strings.Contains(cleanName, ":") || strings.Contains(cleanName, "..") {
			return res, fmt.Errorf("迁移包包含非法路径 %q", f.Name)
		}
		parts := strings.Split(cleanName, "/")
		switch {
		case cleanName == migrationManifestName:
			if _, err := readZipEntry(f, 256<<10); err != nil {
				return res, err
			}
		case len(parts) == 3 && parts[0] == "backups":
			dirName, fname := parts[1], parts[2]
			if !isSafeSingleSegment(dirName) || !isAllowedBackupBundleFile(fname) {
				continue
			}
			data, err := readZipEntry(f, maxMigrationBackupFile)
			if err != nil {
				return res, err
			}
			sb, ok := backupsByDir[dirName]
			if !ok {
				sb = &stagedBackup{files: map[string][]byte{}}
				backupsByDir[dirName] = sb
				backupOrder = append(backupOrder, dirName)
			}
			sb.files[fname] = data
		case len(parts) == 2 && parts[0] == "keys":
			kname := parts[1]
			if !isSafeSingleSegment(kname) {
				continue
			}
			data, err := readZipEntry(f, maxMigrationKeyFile)
			if err != nil {
				return res, err
			}
			var mode os.FileMode
			switch {
			case bytesLookLikePrivateKey(data):
				mode = 0o600
			case strings.HasSuffix(kname, ".pub") && isValidAuthorizedKeyBytes(data):
				mode = 0o644
			default:
				continue
			}
			keys = append(keys, stagedKey{name: kname, data: data, mode: mode})
		}
	}

	if len(backupsByDir) == 0 && len(keys) == 0 {
		return res, errors.New("迁移包中未找到有效的配置备份或 SSH 密钥")
	}

	// Validate every staged backup's config.bin before touching disk.
	for _, dirName := range backupOrder {
		sb := backupsByDir[dirName]
		blob, ok := sb.files["config.bin"]
		if !ok || len(blob) == 0 {
			delete(backupsByDir, dirName)
			continue
		}
		if _, err := ztecfg.DecodeAuto(blob); err != nil {
			return res, fmt.Errorf("迁移包中的备份 %s/config.bin 校验失败: %w", dirName, err)
		}
	}

	if err := os.MkdirAll(filepath.Join(wd, "backups"), 0o700); err != nil {
		return res, err
	}
	if err := os.MkdirAll(filepath.Join(wd, "keys"), 0o700); err != nil {
		return res, err
	}
	EnsureDataDirNotice(wd)

	// Commit backups safely (skip identical SHA-256, rename on collision).
	for _, dirName := range backupOrder {
		sb, ok := backupsByDir[dirName]
		if !ok {
			continue
		}
		targetDir := filepath.Join(wd, "backups", dirName)
		incomingSHA := sha256HexBytes(sb.files["config.bin"])
		if existingBlob, err := os.ReadFile(filepath.Join(targetDir, "config.bin")); err == nil {
			if sha256HexBytes(existingBlob) == incomingSHA {
				res.SkippedBackups = append(res.SkippedBackups, dirName)
				continue
			}
			targetDir = allocateNonCollidingPath(filepath.Join(wd, "backups"), dirName, "")
		}
		if err := os.MkdirAll(targetDir, 0o700); err != nil {
			return res, err
		}
		for fname, data := range sb.files {
			if err := os.WriteFile(filepath.Join(targetDir, fname), data, 0o600); err != nil {
				return res, err
			}
		}
		res.ImportedBackups = append(res.ImportedBackups, filepath.Base(targetDir))
	}

	// Commit keys safely (skip identical SHA-256, rename on collision).
	keysDir := filepath.Join(wd, "keys")
	for _, k := range keys {
		target := filepath.Join(keysDir, k.name)
		incomingSHA := sha256HexBytes(k.data)
		if existing, err := os.ReadFile(target); err == nil {
			if sha256HexBytes(existing) == incomingSHA {
				res.SkippedKeys = append(res.SkippedKeys, k.name)
				continue
			}
			ext := ""
			base := k.name
			if strings.HasSuffix(k.name, ".pub") {
				ext = ".pub"
				base = strings.TrimSuffix(k.name, ".pub")
			}
			target = allocateNonCollidingPath(keysDir, base, ext)
		}
		if err := os.WriteFile(target, k.data, k.mode); err != nil {
			return res, err
		}
		_ = os.Chmod(target, k.mode)
		res.ImportedKeys = append(res.ImportedKeys, filepath.Base(target))
	}

	if len(res.ImportedBackups) == 0 && len(res.SkippedBackups) == 0 && len(res.ImportedKeys) == 0 && len(res.SkippedKeys) == 0 {
		return res, errors.New("迁移包中未找到有效的配置备份或 SSH 密钥")
	}
	return res, nil
}

func isSafeSingleSegment(seg string) bool {
	if seg == "" || seg == "." || seg == ".." || strings.HasPrefix(seg, ".") {
		return false
	}
	if strings.ContainsAny(seg, `/\:*?"<>|`+"\x00\r\n") {
		return false
	}
	return len(seg) <= 128
}

func isAllowedBackupBundleFile(name string) bool {
	switch name {
	case "config.bin", "manifest.json", "manifest.sha256", "device.json", "install-record.json":
		return true
	default:
		return false
	}
}

func isValidAuthorizedKeyBytes(raw []byte) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false
	}
	_, _, _, _, err := ssh.ParseAuthorizedKey(trimmed)
	return err == nil
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func allocateNonCollidingPath(dir, base, ext string) string {
	for i := 1; i < 1000; i++ {
		cand := filepath.Join(dir, fmt.Sprintf("%s-imported-%d%s", base, i, ext))
		if _, err := os.Stat(cand); os.IsNotExist(err) {
			return cand
		}
	}
	return filepath.Join(dir, fmt.Sprintf("%s-imported-%d%s", base, time.Now().UnixNano(), ext))
}
