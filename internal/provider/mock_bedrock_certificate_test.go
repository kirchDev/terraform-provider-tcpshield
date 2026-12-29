package provider

import (
	"crypto/x509"
	"encoding/pem"
	"maps"
	"net/http"
	"path"
	"strconv"
	"strings"
)

// The October 2026 certificate endpoints are covered by the published API
// schema, without a live account. Never retain the upload body in mock state.
func (m *mockTCPShield) createCertificate(w http.ResponseWriter, r *http.Request) {
	b := decodeBody(r)
	key := collectionKey(r.URL.Path)
	m.nextID++
	attrs := defaultsFor(key, m.nextID)
	attrs["type"] = b["type"]
	attrs["renewal_failing"] = false
	attrs["last_error"] = ""
	attrs["last_attempt_at"] = nil
	switch b["type"] {
	case "managed":
		name, _ := b["hostname"].(string)
		if name == "" || b["certificate"] != nil || b["private_key"] != nil || b["chain"] != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		name = strings.ToLower(name)
		names := []string{name}
		if b["scope"] != "hostname_only" {
			if strings.HasSuffix(name, ".example.com") {
				name = "example.com"
			}
			names = []string{name, "*." + name}
		}
		attrs["display_name"] = name
		attrs["names"] = names
		attrs["status"] = "pending_dns"
		attrs["challenge_name"] = "_acme-challenge." + name
		attrs["delegation_target"] = "token.validation.example.net"
		attrs["not_before"] = nil
		attrs["not_after"] = nil
	case "uploaded":
		cert, _ := b["certificate"].(string)
		block, _ := pem.Decode([]byte(cert))
		if block == nil || b["private_key"] == nil || b["hostname"] != nil || b["scope"] != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil || len(leaf.DNSNames) == 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		attrs["names"] = leaf.DNSNames
		attrs["display_name"] = leaf.DNSNames[0]
		attrs["status"] = "active"
		attrs["issuer"] = "Mock CA"
		attrs["not_before"] = "2026-10-11T00:00:00Z"
		attrs["not_after"] = "2027-01-11T00:00:00Z"
	default:
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	for _, it := range m.items {
		if it.collection == key && it.attrs["display_name"] == attrs["display_name"] {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "Already covered"})
			return
		}
	}
	m.items[m.nextID] = &mockItem{collection: key, attrs: attrs}
	if m.omitCertificateData {
		writeJSON(w, http.StatusOK, map[string]any{"status": 0, "message": "Created"})
		return
	}
	data := maps.Clone(attrs)
	data["id"] = m.nextID
	if b["type"] == "uploaded" {
		data["chain_warning"] = "Untrusted root"
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": 0, "data": data})
}

func (m *mockTCPShield) checkCertificate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(path.Base(path.Dir(r.URL.Path)), 10, 64)
	it := m.items[id]
	if err != nil || it == nil || it.collection != collectionKey(path.Dir(path.Dir(r.URL.Path))) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost || it.attrs["type"] != "managed" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	it.attrs["status"] = "active"
	it.attrs["issuer"] = "Mock CA"
	it.attrs["not_before"] = "2026-10-11T00:00:00Z"
	it.attrs["not_after"] = "2027-01-11T00:00:00Z"
	it.attrs["last_attempt_at"] = "2026-10-11T00:00:00Z"
	if m.omitCertificateData {
		writeJSON(w, http.StatusOK, map[string]any{"status": 0, "message": "Check complete"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": 0, "data": m.view(id, it, false)})
}
