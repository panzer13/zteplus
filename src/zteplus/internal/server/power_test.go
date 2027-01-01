package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"zteplus/internal/auth"
	"zteplus/internal/hwprofile"
	"zteplus/internal/mcp"
	"zteplus/internal/model"
	"zteplus/internal/stocktune"
)

type powerStubBackend struct {
	Backend
	pwHash      string
	secret      string
	busyPackage bool
	prepErr     error
	prepAction  string
	pendingUpd  bool
}

func (b *powerStubBackend) PasswordHash() string { return b.pwHash }
func (b *powerStubBackend) SessionSecret() string {
	return b.secret
}
func (b *powerStubBackend) SessionEpoch() int64 { return 1 }
func (b *powerStubBackend) Status() model.Status {
	return model.Status{Model: "BE5100", Kernel: "5.4.196"}
}
func (b *powerStubBackend) Hardware() hwprofile.Profile {
	return hwprofile.Profile{Tier: hwprofile.TierStandard}
}
func (b *powerStubBackend) StockTuningStatus() stocktune.Status {
	return stocktune.Status{}
}
func (b *powerStubBackend) UpdateStatus() UpdateStatus {
	return UpdateStatus{Pending: b.pendingUpd}
}
func (b *powerStubBackend) TryPackageWork() (func(), bool) {
	if b.busyPackage {
		return nil, false
	}
	return func() {}, true
}
func (b *powerStubBackend) PreparePowerAction(action string) error {
	b.prepAction = action
	return b.prepErr
}

func loginPowerSession(t *testing.T, s *Server) (*http.Cookie, string) {
	t.Helper()
	h := s.Handler()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"password":"test-password-123"}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("login=%d %s", w.Code, w.Body.String())
	}
	var out struct {
		CSRF string `json:"csrf_token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	var cookie *http.Cookie
	for _, ck := range w.Result().Cookies() {
		if ck.Name == auth.CookieName {
			cookie = ck
			break
		}
	}
	if cookie == nil || out.CSRF == "" {
		t.Fatalf("missing session cookie or csrf: cookie=%v csrf=%q", cookie, out.CSRF)
	}
	return cookie, out.CSRF
}

func newPowerTestServer(t *testing.T, cfg Config) (*Server, *powerStubBackend, *http.Cookie, string) {
	t.Helper()
	hash, err := auth.HashPassword("test-password-123")
	if err != nil {
		t.Fatal(err)
	}
	stub := &powerStubBackend{
		pwHash: hash,
		secret: strings.Repeat("k", 32),
	}
	cfg.Listen = "127.0.0.1:0"
	cfg.MaxFailures = 5
	cfg.Window = time.Minute
	cfg.Lockout = time.Minute
	s := New(stub, cfg)
	ck, csrf := loginPowerSession(t, s)
	return s, stub, ck, csrf
}

func doPowerReq(s *Server, ck *http.Cookie, csrf, method, path, body string) *httptest.ResponseRecorder {
	var rBody *bytes.Reader
	if body != "" {
		rBody = bytes.NewReader([]byte(body))
	} else {
		rBody = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rBody)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if ck != nil {
		req.AddCookie(ck)
	}
	if csrf != "" {
		req.Header.Set(auth.CSRFHeader, csrf)
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	return w
}

func TestSystemPowerAuthValidationAndUnsupported(t *testing.T) {
	s, _, ck, csrf := newPowerTestServer(t, Config{DevMock: true})

	infoRec := doPowerReq(s, ck, "", http.MethodGet, "/api/v1/system/info", "")
	if infoRec.Code != http.StatusOK {
		t.Fatalf("info=%d %s", infoRec.Code, infoRec.Body.String())
	}
	var info struct {
		Features map[string]bool `json:"features"`
	}
	_ = json.Unmarshal(infoRec.Body.Bytes(), &info)
	if info.Features["service_restart"] || info.Features["system_reboot"] {
		t.Fatalf("expected power features false without callbacks, got %+v", info.Features)
	}

	for _, path := range []string{"/api/v1/system/restart", "/api/v1/system/reboot"} {
		if w := doPowerReq(s, nil, "", http.MethodPost, path, `{"confirm":true}`); w.Code != http.StatusUnauthorized {
			t.Fatalf("%s anon=%d want 401", path, w.Code)
		}
		if w := doPowerReq(s, ck, "", http.MethodPost, path, `{"confirm":true}`); w.Code != http.StatusForbidden {
			t.Fatalf("%s no-csrf=%d want 403", path, w.Code)
		}
		if w := doPowerReq(s, ck, csrf, http.MethodPost, path, `{"confirm":false}`); w.Code != http.StatusBadRequest {
			t.Fatalf("%s confirm=false got %d want 400", path, w.Code)
		}
		if w := doPowerReq(s, ck, csrf, http.MethodPost, path, `{"confirm":true}`); w.Code != http.StatusNotImplemented {
			t.Fatalf("%s unsupported=%d want 501 (%s)", path, w.Code, w.Body.String())
		}
	}
}

func TestSystemPowerGuardsAndRestartTrigger(t *testing.T) {
	var restarts, reboots atomic.Int32
	s, stub, ck, csrf := newPowerTestServer(t, Config{
		Restart: func() { restarts.Add(1) },
		Reboot:  func() { reboots.Add(1) },
	})

	infoRec := doPowerReq(s, ck, "", http.MethodGet, "/api/v1/system/info", "")
	var info struct {
		Features map[string]bool `json:"features"`
	}
	_ = json.Unmarshal(infoRec.Body.Bytes(), &info)
	if !info.Features["service_restart"] || !info.Features["system_reboot"] {
		t.Fatalf("expected power features true, got %+v", info.Features)
	}

	// 1. UpdatePending blocks power action and releases latch.
	stub.pendingUpd = true
	if w := doPowerReq(s, ck, csrf, http.MethodPost, "/api/v1/system/restart", `{"confirm":true}`); w.Code != http.StatusConflict {
		t.Fatalf("pending update restart=%d want 409", w.Code)
	}
	stub.pendingUpd = false

	// 2. backupGate blocks power action and releases latch.
	s.backupGate.Lock()
	if w := doPowerReq(s, ck, csrf, http.MethodPost, "/api/v1/system/reboot", `{"confirm":true}`); w.Code != http.StatusConflict {
		s.backupGate.Unlock()
		t.Fatalf("backupGate reboot=%d want 409", w.Code)
	}
	s.backupGate.Unlock()

	// 3. rpkgGate blocks power action and releases latch.
	s.rpkgGate.Lock()
	if w := doPowerReq(s, ck, csrf, http.MethodPost, "/api/v1/system/reboot", `{"confirm":true}`); w.Code != http.StatusConflict {
		s.rpkgGate.Unlock()
		t.Fatalf("rpkgGate reboot=%d want 409", w.Code)
	}
	s.rpkgGate.Unlock()

	// 4. TryPackageWork blocks power action and releases latch.
	stub.busyPackage = true
	if w := doPowerReq(s, ck, csrf, http.MethodPost, "/api/v1/system/restart", `{"confirm":true}`); w.Code != http.StatusConflict {
		t.Fatalf("busyPackage restart=%d want 409", w.Code)
	}
	stub.busyPackage = false

	// 5. PreparePowerAction error blocks and releases latch.
	stub.prepErr = errors.New("更新进行中")
	if w := doPowerReq(s, ck, csrf, http.MethodPost, "/api/v1/system/restart", `{"confirm":true}`); w.Code != http.StatusConflict {
		t.Fatalf("prepErr restart=%d want 409", w.Code)
	}
	stub.prepErr = nil

	// 6. Accepted restart triggers callback once and rejects duplicate calls.
	w := doPowerReq(s, ck, csrf, http.MethodPost, "/api/v1/system/restart", `{"confirm":true}`)
	if w.Code != http.StatusAccepted {
		t.Fatalf("restart=%d %s want 202", w.Code, w.Body.String())
	}
	if restarts.Load() != 1 || reboots.Load() != 0 || stub.prepAction != "restart" {
		t.Fatalf("restarts=%d reboots=%d prepAction=%q", restarts.Load(), reboots.Load(), stub.prepAction)
	}
	if w2 := doPowerReq(s, ck, csrf, http.MethodPost, "/api/v1/system/reboot", `{"confirm":true}`); w2.Code != http.StatusConflict {
		t.Fatalf("second power call=%d want 409", w2.Code)
	}
	if reboots.Load() != 0 {
		t.Fatalf("reboot callback fired despite pending restart: %d", reboots.Load())
	}
	// Write gates must remain held after 202 acceptance so no concurrent backup/rpkg starts mid-shutdown.
	if s.backupGate.TryLock() {
		s.backupGate.Unlock()
		t.Fatal("backupGate was released after accepted power action")
	}
	if s.rpkgGate.TryLock() {
		s.rpkgGate.Unlock()
		t.Fatal("rpkgGate was released after accepted power action")
	}
}

func TestSystemRebootTriggerAndNotExposedOnMCP(t *testing.T) {
	var reboots atomic.Int32
	s, stub, ck, csrf := newPowerTestServer(t, Config{
		Restart: func() {},
		Reboot:  func() { reboots.Add(1) },
	})
	w := doPowerReq(s, ck, csrf, http.MethodPost, "/api/v1/system/reboot", `{"confirm":true}`)
	if w.Code != http.StatusAccepted {
		t.Fatalf("reboot=%d %s want 202", w.Code, w.Body.String())
	}
	var resp systemPowerResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || !resp.OK || resp.Action != "reboot" {
		t.Fatalf("unexpected reboot body: %s (%v)", w.Body.String(), err)
	}
	if reboots.Load() != 1 || stub.prepAction != "reboot" {
		t.Fatalf("reboots=%d prepAction=%q", reboots.Load(), stub.prepAction)
	}
	// Ensure neither restart nor reboot is exposed as an AI MCP tool.
	_, rawTools, err := s.mcpSrv.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`), mcp.CallContext{AllowWrite: true})
	if err != nil {
		t.Fatalf("mcp tools/list: %v", err)
	}
	var toolResp struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rawTools, &toolResp); err != nil {
		t.Fatalf("unmarshal tools/list: %v (%s)", err, rawTools)
	}
	for _, tool := range toolResp.Result.Tools {
		if strings.Contains(tool.Name, "reboot") || strings.Contains(tool.Name, "restart") {
			t.Fatalf("power action must never be exposed via MCP tool %q", tool.Name)
		}
	}
}
