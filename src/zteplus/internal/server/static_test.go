package server_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"testing"
)

func TestStaticWebAppManifestAndIconsServedUnauthenticatedWithExplicitMIME(t *testing.T) {
	_, _, ts := testServer(t, false)
	defer ts.Close()

	pngMagic := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}
	for _, tc := range []struct {
		path     string
		wantType string
		prefix   []byte
	}{
		{"/manifest.webmanifest", "application/manifest+json; charset=utf-8", []byte("{")},
		{"/apple-touch-icon.png", "image/png", pngMagic},
		{"/icon-192.png", "image/png", pngMagic},
		{"/icon.svg", "image/svg+xml", []byte("<svg")},
		{"/icon-maskable.svg", "image/svg+xml", []byte("<svg")},
	} {
		resp, err := http.Get(ts.URL + tc.path)
		if err != nil {
			t.Fatalf("GET %s: %v", tc.path, err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("read %s: %v", tc.path, err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", tc.path, resp.StatusCode)
		}
		if got := resp.Header.Get("Content-Type"); got != tc.wantType {
			t.Fatalf("GET %s Content-Type = %q, want %q", tc.path, got, tc.wantType)
		}
		if !bytes.HasPrefix(bytes.TrimSpace(body), tc.prefix) {
			t.Fatalf("GET %s body missing expected prefix %q", tc.path, tc.prefix)
		}
		if tc.path == "/manifest.webmanifest" {
			var m struct {
				Display   string `json:"display"`
				ShortName string `json:"short_name"`
				StartURL  string `json:"start_url"`
			}
			if err := json.Unmarshal(body, &m); err != nil {
				t.Fatalf("invalid manifest JSON: %v", err)
			}
			if m.Display != "standalone" || m.StartURL != "/" || m.ShortName == "" {
				t.Fatalf("unexpected manifest fields: %+v", m)
			}
		}
	}
}
