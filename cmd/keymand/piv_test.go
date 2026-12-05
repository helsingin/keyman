package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPIVLocalBoundary(t *testing.T) {
	for _, scenario := range []string{"local-cli", "local-browser", "remote", "dns-rebinding", "cross-origin", "cross-scheme", "cross-site", "null-origin"} {
		t.Run(scenario, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "http://localhost:8080/api/piv/devices/123/keys", nil)
			r.RemoteAddr = "127.0.0.1:1234"
			switch scenario {
			case "local-browser":
				r.Header.Set("Origin", "http://localhost:8080")
				r.Header.Set("Sec-Fetch-Site", "same-origin")
			case "remote":
				r.RemoteAddr = "192.0.2.1:1234"
			case "dns-rebinding":
				r.Host = "attacker.example:8080"
			case "cross-origin":
				r.Header.Set("Origin", "https://attacker.example")
			case "cross-scheme":
				r.Header.Set("Origin", "https://localhost:8080")
			case "cross-site":
				r.Header.Set("Sec-Fetch-Site", "cross-site")
			case "null-origin":
				r.Header.Set("Origin", "null")
			}
			want := scenario == "local-cli" || scenario == "local-browser"
			if localPIVRequest(r) != want {
				t.Fatal("unexpected request authorization")
			}
		})
	}
}

func TestPIVRejectsBeforeHardwareAccess(t *testing.T) {
	for _, tt := range []struct {
		path, method, body string
		enabled            bool
		status             int
	}{
		{"/api/piv/devices", "GET", "", false, 503},
		{"/api/piv/devices/0", "GET", "", true, 400},
		{"/api/piv/devices/123/keys", "DELETE", "", true, 405},
		{"/api/piv/devices/123/reset", "POST", `{}`, true, 400},
		{"/api/piv/devices/123/sign", "POST", `{"digestBase64":"AAAA"}`, true, 400},
		{"/api/piv/devices/123/csr", "POST", `{"unknown":"secret"}`, true, 400},
		{"/api/piv/devices/123/keys", "POST", `{} {}`, true, 400},
	} {
		s := &server{cfg: config{PIVEnabled: tt.enabled}}
		r := httptest.NewRequest(tt.method, "http://localhost:8080"+tt.path, strings.NewReader(tt.body))
		r.RemoteAddr = "127.0.0.1:1234"
		w := httptest.NewRecorder()
		s.handlePIV(w, r)
		if w.Code != tt.status {
			t.Fatalf("%s: %d %s", tt.path, w.Code, w.Body.String())
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("PIV response may be cached")
		}
	}
}
