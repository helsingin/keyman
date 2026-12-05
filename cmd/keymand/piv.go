package main

import (
	"context"
	"crypto"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	pivbackend "github.com/helsingin/keyman/piv"
)

// The PIV API is an opt-in local hardware API. No PIN or management key is
// retained between requests. Do not expose it through a remote reverse proxy.
func (s *server) handlePIV(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.cfg.PIVEnabled {
		writeError(w, http.StatusServiceUnavailable, "Local PIV access is disabled. Start keymand with -piv to enable it.")
		return
	}
	if !localPIVRequest(r) {
		writeError(w, http.StatusForbidden, "PIV requires a local, same-origin request")
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/piv/"), "/")
	if len(parts) < 1 || parts[0] != "devices" || len(parts) > 3 {
		writeError(w, http.StatusNotFound, "unknown PIV route")
		return
	}
	if len(parts) <= 2 && r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if len(parts) == 3 && r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var serial uint64
	if len(parts) >= 2 {
		var err error
		serial, err = strconv.ParseUint(parts[1], 10, 32)
		if err != nil || serial == 0 {
			writeError(w, http.StatusBadRequest, "device serial is required")
			return
		}
	}
	// Prepare requests before touching hardware. Each closure executes once.
	var operation func(*pivbackend.Manager) (any, error)
	ctx := r.Context()
	if len(parts) == 3 {
		var err error
		if parts[2] == "admin" {
			var req pivbackend.AdminRequest
			err = readJSON(r, &req)
			if err == nil {
				operation = func(m *pivbackend.Manager) (any, error) {
					return (pivbackend.Service{Manager: m, Catalog: s.pivCatalog()}).Admin(ctx, req)
				}
			}
		} else {
			operation, err = preparePIVOperation(ctx, parts[2], r)
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	s.pivMu.Lock()
	defer s.pivMu.Unlock()
	if err := ctx.Err(); err != nil {
		return
	}
	if len(parts) == 1 {
		devices, err := pivbackend.Discover(ctx)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, devices)
		return
	}
	m, err := pivbackend.Open(ctx, uint32(serial))
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	defer m.Close()
	var result any
	if operation == nil {
		result, err = (pivbackend.Service{Manager: m, Catalog: s.pivCatalog()}).Inspect(ctx)
	} else {
		result, err = operation(m)
	}
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, pivbackend.ErrOccupied) || errors.Is(err, pivbackend.ErrKeyChanged) {
			status = http.StatusConflict
		}
		writeError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func localPIVRequest(r *http.Request) bool {
	remote, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || !net.ParseIP(remote).IsLoopback() {
		return false
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host != "localhost" && !net.ParseIP(host).IsLoopback() {
		return false
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		if err != nil || u.Host != r.Host || u.Scheme != scheme {
			return false
		}
	}
	return true
}

func preparePIVOperation(ctx context.Context, action string, r *http.Request) (func(*pivbackend.Manager) (any, error), error) {
	switch action {
	case "keys":
		var req struct {
			Slot          string `json:"slot"`
			ManagementKey string `json:"managementKey"`
			pivbackend.GenerateOptions
		}
		if err := readJSON(r, &req); err != nil {
			return nil, err
		}
		key, err := hex.DecodeString(req.ManagementKey)
		if err != nil {
			return nil, errors.New("management key must be hexadecimal")
		}
		return func(m *pivbackend.Manager) (any, error) {
			defer clear(key)
			return m.GenerateKey(ctx, req.Slot, key, req.GenerateOptions)
		}, nil
	case "csr":
		var req struct {
			Slot        string   `json:"slot"`
			Fingerprint string   `json:"fingerprint"`
			PIN         string   `json:"pin"`
			CommonName  string   `json:"commonName"`
			DNSNames    []string `json:"dnsNames"`
		}
		if err := readJSON(r, &req); err != nil {
			return nil, err
		}
		return func(m *pivbackend.Manager) (any, error) {
			text, err := m.CreateCSR(ctx, req.Slot, req.Fingerprint, req.PIN, pkix.Name{CommonName: strings.TrimSpace(req.CommonName)}, cleanedStrings(req.DNSNames))
			return map[string]string{"pem": text}, err
		}, nil
	case "sign":
		var req struct {
			Slot        string `json:"slot"`
			Fingerprint string `json:"fingerprint"`
			PIN         string `json:"pin"`
			Digest      string `json:"digestBase64"`
		}
		if err := readJSON(r, &req); err != nil {
			return nil, err
		}
		digest, err := base64.StdEncoding.DecodeString(req.Digest)
		if err != nil || len(digest) != 48 {
			return nil, errors.New("digestBase64 must encode a 48-byte SHA-384 digest")
		}
		return func(m *pivbackend.Manager) (any, error) {
			signer, err := m.Signer(ctx, req.Slot, req.Fingerprint, req.PIN)
			if err != nil {
				return nil, err
			}
			sig, err := signer.Sign(nil, digest, crypto.SHA384)
			return map[string]string{"signatureBase64": base64.StdEncoding.EncodeToString(sig)}, err
		}, nil
	case "certificates":
		var req struct {
			Slot          string `json:"slot"`
			Fingerprint   string `json:"fingerprint"`
			ManagementKey string `json:"managementKey"`
			PEM           string `json:"pem"`
		}
		if err := readJSON(r, &req); err != nil {
			return nil, err
		}
		key, err := hex.DecodeString(req.ManagementKey)
		if err != nil {
			return nil, errors.New("management key must be hexadecimal")
		}
		return func(m *pivbackend.Manager) (any, error) {
			defer clear(key)
			err := m.ImportCertificate(ctx, req.Slot, req.Fingerprint, key, []byte(req.PEM))
			return map[string]string{"slot": req.Slot}, err
		}, nil
	default:
		return nil, errors.New("unknown PIV operation")
	}
}

func (s *server) pivCatalog() pivbackend.Catalog {
	path := s.cfg.PIVState
	if path == "" {
		path = pivbackend.DefaultCatalogPath()
	}
	return pivbackend.Catalog{Path: path}
}
