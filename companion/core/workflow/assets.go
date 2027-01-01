package workflow

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"io"
)

// The router-side lifecycle scripts are embedded verbatim so the desktop tool is
// a single self-contained binary. They are byte-identical copies of
// src/zteplus/scripts/init.sh and src/zteplus/scripts/zteplus-watchdog-cleanup.sh;
// TestAssetsMatchRouterScripts enforces that parity.

//go:embed assets/init.sh
var initScript []byte

//go:embed assets/zteplus-watchdog-cleanup.sh
var watchdogScript []byte

//go:embed assets/ca-certificates.crt
var caCertBundle []byte

//go:embed assets/dropbear.gz
var dropbearGZ []byte

//go:embed assets/dropbear-arm5.xz
var dropbearARM5XZ []byte

//go:embed assets/dropbear-arm64.xz
var dropbearARM64XZ []byte

const dropbearARM64XZSHA256 = "eb18b4da9f55672bb9e20d4ed2fbaa9a8bd2de84c208d553ce30ab8ac0421716"

// InitScript returns the embedded /Plugin/apps/zteplus/init.sh contents.
func InitScript() []byte { return append([]byte(nil), initScript...) }

// WatchdogScript returns the embedded zteplus-watchdog-cleanup.sh contents.
func WatchdogScript() []byte { return append([]byte(nil), watchdogScript...) }

// CACertBundle returns the Mozilla root CA bundle deployed to
// /Plugin/zteplus/config/ca-certificates.crt (stock BE5100 has no /etc/ssl).
func CACertBundle() []byte { return append([]byte(nil), caCertBundle...) }

// EmbeddedDropbear decompresses the built-in MIT Dropbear 2026.94 ARM ELF
// binary, verifies the ELF magic header, and ensures the uid-0 authorized_keys
// directory is patched to /Plugin/ssh32/dbd for BE5100.
func EmbeddedDropbear() ([]byte, error) {
	if len(dropbearGZ) == 0 {
		return nil, fmt.Errorf("workflow: 内置 dropbear 资产为空")
	}
	gz, err := gzip.NewReader(bytes.NewReader(dropbearGZ))
	if err != nil {
		return nil, fmt.Errorf("workflow: 无法解压内置 dropbear: %w", err)
	}
	defer func() { _ = gz.Close() }()

	raw, err := io.ReadAll(io.LimitReader(gz, maxDropbearBinaryBytes+1))
	if err != nil {
		return nil, fmt.Errorf("workflow: 读取内置 dropbear 失败: %w", err)
	}
	if int64(len(raw)) > maxDropbearBinaryBytes {
		return nil, fmt.Errorf("workflow: 内置 dropbear 超过大小限制")
	}
	if !isELF(raw) {
		return nil, fmt.Errorf("workflow: 内置 dropbear 不是有效的 ELF 可执行文件")
	}
	return patchDropbearAuthKeysDir(raw), nil
}

// EmbeddedDropbearARM5XZ returns a copy of the built-in static ELF32 ARMv5
// soft-float Dropbear 2026.94 XZ stream (used by ZTEPlus-Lite on legacy
// routers such as ZXHN E2631).
func EmbeddedDropbearARM5XZ() ([]byte, error) {
	if len(dropbearARM5XZ) == 0 {
		return nil, fmt.Errorf("workflow: 内置 dropbear-arm5.xz 资产为空")
	}
	if len(dropbearARM5XZ) < 6 ||
		dropbearARM5XZ[0] != 0xfd || dropbearARM5XZ[1] != 0x37 || dropbearARM5XZ[2] != 0x7a ||
		dropbearARM5XZ[3] != 0x58 || dropbearARM5XZ[4] != 0x5a || dropbearARM5XZ[5] != 0x00 {
		return nil, fmt.Errorf("workflow: 内置 dropbear-arm5.xz 不是有效的 XZ 文件")
	}
	return append([]byte(nil), dropbearARM5XZ...), nil
}

// EmbeddedDropbearARM64XZ returns a verified copy of the built-in static
// ELF64 aarch64-linux-musl Dropbear XZ stream (used by ZXSLC SR7011 / BE3600 Pro).
func EmbeddedDropbearARM64XZ() ([]byte, error) {
	if len(dropbearARM64XZ) == 0 {
		return nil, fmt.Errorf("workflow: 内置 dropbear-arm64.xz 资产为空")
	}
	if len(dropbearARM64XZ) < 12 ||
		dropbearARM64XZ[0] != 0xfd || dropbearARM64XZ[1] != 0x37 || dropbearARM64XZ[2] != 0x7a ||
		dropbearARM64XZ[3] != 0x58 || dropbearARM64XZ[4] != 0x5a || dropbearARM64XZ[5] != 0x00 {
		return nil, fmt.Errorf("workflow: 内置 dropbear-arm64.xz 不是有效的 XZ 文件")
	}
	if dropbearARM64XZ[7] != 0x01 {
		return nil, fmt.Errorf("workflow: 内置 dropbear-arm64.xz 不是 CRC32 校验的 XZ 流（header byte 7=0x01）")
	}
	if got := AssetDigest(dropbearARM64XZ); got != dropbearARM64XZSHA256 {
		return nil, fmt.Errorf("workflow: 内置 dropbear-arm64.xz SHA-256 校验不匹配（got %s）", got)
	}
	return append([]byte(nil), dropbearARM64XZ...), nil
}

// AssetDigest returns the hex SHA-256 of an embedded asset.
func AssetDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// controlFile is the PluginInfo control descriptor for a package.
func controlFile(pluginID, version, vendor string) []byte {
	return []byte(fmt.Sprintf(
		"Package: %s\nVersion: %s\nVendor: %s\nArchitecture: all\nStartMode: 1\n"+
			"StartCMD: /apps/apps/%s/start.sh\nStopCMD: /apps/apps/%s/stop.sh\n",
		pluginID, version, vendor, pluginID, pluginID))
}

// startWrapper is the PluginInfo autostart wrapper.
//
// Red line: it must detach init.sh in the host mount namespace (StartMode=1)
// and exit 0 immediately so stock pluginmgr / /bin/pc (single-threaded
// LXCPcStartProgram) never blocks wlan_config, accwebdm or ppp_mgr during boot;
// it never contains a self-execing loop.
func startWrapper(pluginID string) []byte {
	switch pluginID {
	case "ssh32":
		return []byte("#!/bin/sh\n" +
			"export PATH=/sbin:/bin:/usr/sbin:/usr/bin\n" +
			"exec /bin/sh /Plugin/ssh32/start.sh\n")
	default:
		return []byte("#!/bin/sh\n" +
			"# 4B8 PluginInfo autostart wrapper for /Plugin/apps/zteplus\n" +
			"export PATH=/sbin:/bin:/usr/sbin:/usr/bin\n" +
			"APP_DIR=/Plugin/apps/zteplus\n" +
			"BB=/lxc/lxclower/bin/busybox\n" +
			"[ -d /var/log ] || mkdir -p /var/log\n" +
			"echo \"[$(date)] zteplus-wrapper: invoked pid=$$ ppid=$PPID " +
			"mnt=$(readlink /proc/self/ns/mnt 2>/dev/null)\" >> /var/log/zteplus-boot.log\n" +
			"if [ -x \"$BB\" ] && \"$BB\" pgrep -f \"$APP_DIR/init.sh\" >/dev/null 2>&1; then\n" +
			"  exit 0\n" +
			"fi\n" +
			"if [ -x \"$BB\" ] && \"$BB\" setsid /bin/sh -c ':' >/dev/null 2>&1; then\n" +
			"  \"$BB\" setsid /bin/sh \"$APP_DIR/init.sh\" </dev/null >/dev/null 2>&1 &\n" +
			"elif command -v setsid >/dev/null 2>&1; then\n" +
			"  setsid /bin/sh \"$APP_DIR/init.sh\" </dev/null >/dev/null 2>&1 &\n" +
			"else\n" +
			"  /bin/sh \"$APP_DIR/init.sh\" </dev/null >/dev/null 2>&1 &\n" +
			"fi\n" +
			"exit 0\n")
	}
}

// stopWrapper is the PluginInfo stop wrapper.
func stopWrapper(pluginID string) []byte {
	if pluginID == "ssh32" {
		return []byte("#!/bin/sh\n" +
			"export PATH=/sbin:/bin:/usr/sbin:/usr/bin\n" +
			"exec /bin/sh /Plugin/ssh32/stop.sh\n")
	}
	return []byte("#!/bin/sh\n" +
		"# 4B8 PluginInfo stop wrapper for /Plugin/apps/zteplus\n" +
		"export PATH=/sbin:/bin:/usr/sbin:/usr/bin\n" +
		"APP_DIR=/Plugin/apps/zteplus\n" +
		"BUSYBOX=/lxc/lxclower/bin/busybox\n" +
		"if [ -x \"$APP_DIR/zteplus-watchdog-cleanup.sh\" ]; then\n" +
		"  /bin/sh \"$APP_DIR/zteplus-watchdog-cleanup.sh\"\n" +
		"fi\n" +
		"\"$BUSYBOX\" pkill -f '/Plugin/apps/zteplus/[i]nit\\.sh' 2>/dev/null || true\n" +
		"\"$BUSYBOX\" pkill -f '/var/run/zteplus/bin/zteplus' 2>/dev/null || true\n" +
		"exit 0\n")
}

// ssh32StartScript launches key-only Dropbear on the LAN address and sets
// up devpts when the factory /dev can be safely overlaid.
const ssh32StartScript = `#!/bin/sh
# ZTE CSP SSH bootstrap: optional devpts + key-only dropbear on the LAN address.
# Idempotent; safe to run repeatedly. Logs to /var/log/ssh-boot.log.

BASE=/Plugin/ssh32
LOG=/var/log/ssh-boot.log
PIDFILE=/var/run/dropbear.pid
BB=/lxc/lxclower/bin/busybox
WAITFILE=/var/run/ssh32-wait
WATCHFILE=/var/run/ssh32-watch
IPFILE=/var/run/ssh32-ip
LOCKDIR=/var/run/ssh32.lock

[ -d /var/log ] || mkdir -p /var/log

running() {
    if [ -r "$PIDFILE" ]; then
        pid=$(cat "$PIDFILE" 2>/dev/null)
        case "$pid" in
            ''|*[!0-9]*) ;;
            *) [ -d "/proc/$pid" ] && return 0 ;;
        esac
    fi
    if command -v pgrep >/dev/null 2>&1; then
        pgrep -f "$BASE/dropbear" >/dev/null 2>&1
    elif [ -x "$BB" ]; then
        "$BB" pgrep -f "$BASE/dropbear" >/dev/null 2>&1
    else
        return 1
    fi
}

extract_ipv4s() {
    awk '
        $1 == "inet" {
            ip = $2
            sub(/^addr:/, "", ip)
            sub(/\/.*/, "", ip)
            if (ip ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && ip != "0.0.0.0" && ip !~ /^127\./ && !seen[ip]++) {
                out = (out ? out "," : "") ip
                if (++n >= 4) exit
            }
        }
        END { if (out) print out }'
}

detect_lan_ip() {
    { ifconfig br0 2>/dev/null; ip -4 addr show br0 2>/dev/null; } | extract_ipv4s
}

detach() {
    if command -v setsid >/dev/null 2>&1; then
        exec setsid "$@"
    elif [ -x "$BB" ]; then
        exec "$BB" setsid "$@"
    fi
    exec "$@"
}

# PluginInfo can run before the upstream DHCP server assigns br0 an IPv4.
# A new start replaces the token; stop removes it. Never guess a LAN address.
check_waiter() {
    if [ "$(cat "$WAITFILE" 2>/dev/null)" != "$1" ] ||
       [ ! -x "$BASE/dropbear" ] || [ ! -s "$BASE/dbd/authorized_keys" ]; then
        echo "dropbear: deferred start cancelled"
        exit 0
    fi
}

check_watcher() {
    if [ "$(cat "$WATCHFILE" 2>/dev/null)" != "$1" ] ||
       [ ! -x "$BASE/dropbear" ] || [ ! -s "$BASE/dbd/authorized_keys" ]; then
        return 1
    fi
    return 0
}

acquire_lock() {
    _lk=0
    while ! mkdir "$LOCKDIR" 2>/dev/null; do
        _lpid=$(cat "$LOCKDIR/pid" 2>/dev/null)
        case "$_lpid" in
            ''|*[!0-9]*) ;;
            *) [ -d /proc ] && [ ! -d "/proc/$_lpid" ] && rm -rf "$LOCKDIR" 2>/dev/null ;;
        esac
        _lk=$((_lk + 1))
        [ "$_lk" -ge 10 ] && return 1
        sleep 1
    done
    echo "$$" >"$LOCKDIR/pid" 2>/dev/null
    return 0
}

release_lock() {
    rm -rf "$LOCKDIR" 2>/dev/null
}

is_dropbear_pid() {
    _p="$1"
    case "$_p" in ''|*[!0-9]*) return 1 ;; esac
    [ "$_p" = "$$" ] || [ "$_p" = "$PPID" ] && return 1
    [ -r "/proc/$_p/cmdline" ] || return 1
    if command -v tr >/dev/null 2>&1; then
        _args=$(tr '\000' '\n' < "/proc/$_p/cmdline" 2>/dev/null)
    elif [ -x "$BB" ]; then
        _args=$("$BB" tr '\000' '\n' < "/proc/$_p/cmdline" 2>/dev/null)
    else
        grep -aq "$BASE/dropbear" "/proc/$_p/cmdline" 2>/dev/null && grep -aq '[-]P' "/proc/$_p/cmdline" 2>/dev/null
        return $?
    fi
    printf '%s\n' "$_args" | grep -Eq "(^|/)${BASE#/}/dropbear$|(^|/)dropbear$" &&
        printf '%s\n' "$_args" | grep -Eq '^-P$'
}

proc_starttime() {
    [ -r "/proc/$1/stat" ] || return 0
    awk '{sub(/^.*\) /, ""); print $20}' "/proc/$1/stat" 2>/dev/null
}

stop_listener() {
    if [ -r "$PIDFILE" ]; then
        pid=$(cat "$PIDFILE" 2>/dev/null)
        if is_dropbear_pid "$pid"; then
            _st=$(proc_starttime "$pid")
            kill "$pid" 2>/dev/null
            _w=0
            while [ "$_w" -lt 5 ] && is_dropbear_pid "$pid"; do
                _cur_st=$(proc_starttime "$pid")
                [ -n "$_st" ] && [ -n "$_cur_st" ] && [ "$_cur_st" != "$_st" ] && break
                sleep 1
                _w=$((_w + 1))
            done
            if is_dropbear_pid "$pid"; then
                _cur_st=$(proc_starttime "$pid")
                if [ -z "$_st" ] || [ -z "$_cur_st" ] || [ "$_cur_st" = "$_st" ]; then
                    kill -9 "$pid" 2>/dev/null
                    sleep 1
                fi
            fi
        fi
    fi
    rm -f "$PIDFILE"
}

start_dropbear() {
    _lips="$1"
    rm -f "$PIDFILE"
    echo "$_lips" >"$IPFILE" 2>/dev/null
    set -- -r "$BASE/host_ed25519" -D "$BASE/dbd"
    _oldifs=$IFS
    IFS=,
    for _a in $_lips; do
        [ -n "$_a" ] && set -- "$@" -p "$_a:22"
    done
    IFS=$_oldifs
    set -- "$@" -p 127.0.0.1:22 -s -P "$PIDFILE"
    HOME=/root LD_LIBRARY_PATH=/kmodule/lib:/lib detach \
        /lib/ld-linux.so.3 --library-path /kmodule/lib:/lib \
        "$BASE/dropbear" "$@" \
        </dev/null >>"$LOG" 2>&1 &
    echo "dropbear: start requested on $_lips:22 (pid $!)"
}

spawn_watcher() {
    echo "$$" >"$WATCHFILE" 2>/dev/null || return 0
    detach /bin/sh "$BASE/start.sh" --watch-lan "$$" "$1" </dev/null >>"$LOG" 2>&1 &
}

if [ "$1" = "--watch-lan" ]; then
    TOKEN="$2"
    BOUND="$3"
    ROUND=0
    # Watch for 6 minutes (72 x 5s) after boot so AP/bridge DHCP transitions
    # (e.g. factory 192.168.5.1 -> upstream LAN IP) automatically rebind
    # Dropbear without keeping a permanent background shell.
    while [ "$ROUND" -lt 72 ]; do
        sleep 5
        check_watcher "$TOKEN" || exit 0
        CUR=$(detect_lan_ip)
        if [ -n "$CUR" ] && [ "$CUR" != "$BOUND" ]; then
            if acquire_lock; then
                if ! check_watcher "$TOKEN"; then
                    release_lock
                    exit 0
                fi
                CUR=$(detect_lan_ip)
                if [ -n "$CUR" ] && [ "$CUR" != "$BOUND" ]; then
                    echo "[$(date)] dropbear: br0 IPv4 changed ($BOUND -> $CUR); rebinding" >>"$LOG" 2>&1
                    stop_listener
                    start_dropbear "$CUR" >>"$LOG" 2>&1
                    BOUND="$CUR"
                fi
                release_lock
            fi
        fi
        ROUND=$((ROUND + 1))
    done
    [ "$(cat "$WATCHFILE" 2>/dev/null)" = "$TOKEN" ] && rm -f "$WATCHFILE"
    exit 0
fi

if [ "$1" = "--wait-lan" ]; then
    WAIT=0
    while :; do
        sleep 2
        LANIP=$(detect_lan_ip)
        check_waiter "$2"
        [ -n "$LANIP" ] && break
        WAIT=$((WAIT + 1))
        if [ "$WAIT" -ge 90 ]; then
            rm -f "$WAITFILE"
            echo "dropbear: no br0 IPv4 after 180s; SSH not started"
            exit 1
        fi
    done
else
    rm -f "$WAITFILE"
    LANIP=$(detect_lan_ip)
    if [ -z "$LANIP" ]; then
        echo "$$" >"$WAITFILE" || exit 1
        echo "dropbear: deferring start until br0 has IPv4" >>"$LOG"
        detach /bin/sh "$BASE/start.sh" --wait-lan "$$" </dev/null >>"$LOG" 2>&1 &
        exit 0
    fi
fi

sync_dev_nodes() (
    src_dir="$1"
    dst_dir="$2"
    strict="${3:-strict}"
    for s in "$src_dir"/* "$src_dir"/.[!.]* "$src_dir"/..?*; do
        [ -e "$s" ] || [ -L "$s" ] || continue
        name=${s##*/}
        [ "$name" = "pts" ] && continue
        d="$dst_dir/$name"
        if [ -S "$s" ] && [ ! -L "$s" ]; then
            if [ "$strict" = "strict" ]; then
                # Copying a live socket would leave its listener on the hidden inode.
                echo "dev-overlay: aborting on live socket $s"
                return 1
            fi
            continue
        elif [ -d "$s" ] && [ ! -L "$s" ]; then
            [ -L "$d" ] && continue
            # Do not cp a directory onto one concurrently created by devheal.
            if ! mkdir -p "$d" 2>/dev/null; then
                [ -d "$d" ] || { [ "$strict" = "strict" ] && return 1; continue; }
            fi
            if [ -L "$d" ]; then
                [ "$strict" = "strict" ] && return 1
                continue
            fi
            if ! sync_dev_nodes "$s" "$d" "$strict"; then
                [ "$strict" = "strict" ] && return 1
            fi
        elif [ ! -e "$d" ] && [ ! -L "$d" ]; then
            if ! cp -a "$s" "$d" 2>/dev/null; then
                # Tolerate concurrent node creation by devtmpfsd / devheal.
                if [ ! -e "$d" ] && [ ! -L "$d" ]; then
                    if [ "$strict" = "strict" ]; then
                        echo "dev-overlay: copy failed for $s"
                        return 1
                    fi
                fi
            fi
        fi
    done
)

can_overlay_dev() {
    awk '$2 == "/dev" || index($2, "/dev/") == 1 {exit 1}' /proc/mounts
}

{
    echo "[$(date)] ssh-boot: begin"

    # The factory /dev lives on the read-only rootfs and contains static ZTE
    # kernel device nodes (e.g. /dev/boardcfg for LED ioctls, /dev/switch_dev
    # for WAN/LAN link status) that devtmpfs does not auto-create. Pre-populate
    # the singleton devtmpfs superblock before mounting it onto /dev so stock
    # daemons never see missing device nodes.
    if [ ! -d /dev/pts ]; then
        if grep ' /dev devtmpfs ' /proc/mounts >/dev/null 2>&1; then
            mkdir -p /dev/pts 2>/dev/null
        elif can_overlay_dev; then
            DEVTMP="/var/run/.zteplus-devtmp-$$"
            if mkdir "$DEVTMP" 2>/dev/null && mount -t devtmpfs devtmpfs "$DEVTMP" 2>/dev/null; then
                if sync_dev_nodes /dev "$DEVTMP" strict && mkdir -p "$DEVTMP/pts" && can_overlay_dev; then
                    mount -t devtmpfs devtmpfs /dev 2>/dev/null
                else
                    echo "dev-overlay: skipped mounting devtmpfs onto /dev"
                fi
                umount "$DEVTMP" 2>/dev/null
            fi
            rmdir "$DEVTMP" 2>/dev/null
        else
            echo "dev-overlay: skipped (/dev or submount already mounted)"
        fi
        if [ -d /dev/pts ] && mount -t devpts devpts /dev/pts 2>/dev/null; then
            echo "devpts: mounted"
        else
            echo "devpts: unavailable; continuing SSH without PTY setup"
        fi
    fi
    if grep ' /dev devtmpfs ' /proc/mounts >/dev/null 2>&1 && { [ ! -e /dev/boardcfg ] || [ ! -e /dev/switch_dev ]; }; then
        ORIGROOT="/var/run/.zteplus-origroot-$$"
        mkdir -p "$ORIGROOT" 2>/dev/null
        if mount -o bind / "$ORIGROOT" 2>/dev/null; then
            [ -d "$ORIGROOT/dev" ] && sync_dev_nodes "$ORIGROOT/dev" /dev best_effort
            umount "$ORIGROOT" 2>/dev/null
        fi
        rmdir "$ORIGROOT" 2>/dev/null
    fi

    chmod 700 "$BASE/dbd" 2>/dev/null
    chmod 600 "$BASE/dbd/authorized_keys" 2>/dev/null
    if [ ! -s "$BASE/host_ed25519" ]; then
        [ -e "$BASE/dropbearkey" ] || ln -sf dropbear "$BASE/dropbearkey"
        if LD_LIBRARY_PATH=/kmodule/lib:/lib /lib/ld-linux.so.3 --library-path /kmodule/lib:/lib \
            "$BASE/dropbearkey" -t ed25519 -f "$BASE/host_ed25519" >/dev/null 2>>"$LOG"; then
            echo "dropbear: generated host_ed25519"
        fi
    fi
    chmod 600 "$BASE/host_ed25519" 2>/dev/null

    if acquire_lock; then
        if [ "$1" = "--wait-lan" ]; then
            if [ "$(cat "$WAITFILE" 2>/dev/null)" != "$2" ] ||
               [ ! -x "$BASE/dropbear" ] || [ ! -s "$BASE/dbd/authorized_keys" ]; then
                echo "dropbear: deferred start cancelled"
                release_lock
                exit 0
            fi
            rm -f "$WAITFILE"
        fi
        if running; then
            OLDIP=$(cat "$IPFILE" 2>/dev/null)
            if [ -n "$OLDIP" ] && [ "$OLDIP" != "$LANIP" ]; then
                echo "dropbear: br0 IPv4 changed ($OLDIP -> $LANIP); rebinding"
                stop_listener
                start_dropbear "$LANIP"
                spawn_watcher "$LANIP"
            else
                echo "dropbear: already running"
            fi
        else
            start_dropbear "$LANIP"
            spawn_watcher "$LANIP"
        fi
        release_lock
    else
        echo "dropbear: start lock busy; skipped"
    fi
} >>"$LOG" 2>&1
`

// ssh32StopScript is the dropbear runtime stopper, matching deploy/ssh32/stop.sh.
const ssh32StopScript = `#!/bin/sh
# Stop the SSH service started by start.sh and optionally undo the /dev mounts.

BASE=/Plugin/ssh32
BB=/lxc/lxclower/bin/busybox
LOCKDIR=/var/run/ssh32.lock

_lk=0
while ! mkdir "$LOCKDIR" 2>/dev/null; do
    _lpid=$(cat "$LOCKDIR/pid" 2>/dev/null)
    case "$_lpid" in
        ''|*[!0-9]*) ;;
        *) [ -d /proc ] && [ ! -d "/proc/$_lpid" ] && rm -rf "$LOCKDIR" 2>/dev/null ;;
    esac
    _lk=$((_lk + 1))
    [ "$_lk" -ge 10 ] && break
    sleep 1
done
echo "$$" >"$LOCKDIR/pid" 2>/dev/null
rm -f /var/run/ssh32-wait /var/run/ssh32-watch /var/run/ssh32-ip

dropbear_pids() {
    if command -v pgrep >/dev/null 2>&1; then
        pgrep -f "$BASE/dropbear" 2>/dev/null
    elif [ -x "$BB" ]; then
        "$BB" pgrep -f "$BASE/dropbear" 2>/dev/null
    fi
}

for pid in $(dropbear_pids); do
    kill "$pid" 2>/dev/null
done
sleep 1
for pid in $(dropbear_pids); do
    kill -9 "$pid" 2>/dev/null
done
rm -f /var/run/dropbear.pid
rm -rf "$LOCKDIR" 2>/dev/null
echo "dropbear stopped"

if [ "$1" = "--restore-dev" ]; then
    umount /dev/pts 2>/dev/null && echo "devpts unmounted"
    umount /dev 2>/dev/null && echo "devtmpfs unmounted (a reboot also restores the factory /dev)"
fi
`

// starterAdsTxt keeps config.json's adblock list readable before the user
// imports a real list.
const starterAdsTxt = `# zteplus starter adblock list
# One domain per line; wildcard host files are also supported.
# Replace this file with a real list (for example from a rules provider).
`
