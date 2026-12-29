package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/idna"

	"github.com/kirchDev/terraform-provider-tcpshield/internal/client"
)

// Never copy a mutation body into state or diagnostics. Messages, errors and
// even successful responses could echo the upload. A missing status is not
// positive confirmation. It requires readback before accepting the change.
type certificateMutation struct {
	id           int64
	kind         string
	names        []string
	confirmed    bool
	chainWarning bool
}

func decodeCertificateMutation(raw json.RawMessage) (certificateMutation, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return certificateMutation{}, true
	}
	if raw[0] == '[' {
		var list []json.RawMessage
		if json.Unmarshal(raw, &list) != nil || len(list) > 1 {
			return certificateMutation{}, false
		}
		if len(list) == 0 {
			return certificateMutation{}, true
		}
		raw = list[0]
	}
	if raw[0] != '{' {
		id, ok := client.CreatedID(raw)
		return certificateMutation{id: id}, ok
	}
	type fields struct {
		ID      json.RawMessage `json:"id"`
		Type    string          `json:"type"`
		Names   []string        `json:"names"`
		Error   json.RawMessage `json:"error"`
		Errors  json.RawMessage `json:"errors"`
		Success json.RawMessage `json:"success"`
	}
	var reply struct {
		fields
		Status json.RawMessage `json:"status"`
		Data   struct {
			fields
			Status       string `json:"status"` // Certificate lifecycle, never a numeric mutation status.
			ChainWarning string `json:"chain_warning"`
		} `json:"data"`
	}
	if json.Unmarshal(raw, &reply) != nil || (reply.Status != nil && string(reply.Status) != "0") {
		return certificateMutation{}, false
	}
	result := certificateMutation{confirmed: reply.Status != nil, chainWarning: reply.Data.ChainWarning != ""}
	for _, part := range []fields{reply.fields, reply.Data.fields} {
		if (part.Success != nil && string(part.Success) != "true") ||
			(part.Error != nil && string(part.Error) != "null" && string(part.Error) != `""`) ||
			(part.Errors != nil && string(part.Errors) != "null" && string(part.Errors) != "[]") {
			return certificateMutation{}, false
		}
		if part.Type != "" {
			if result.kind != "" && result.kind != part.Type {
				return certificateMutation{}, false
			}
			result.kind = part.Type
		}
		if len(part.Names) > 0 {
			if len(result.names) > 0 && !sameCertificateNames(result.names, part.Names) {
				return certificateMutation{}, false
			}
			result.names = part.Names
		}
		if part.ID == nil {
			continue
		}
		id, ok := client.CreatedID(part.ID)
		if !ok || part.ID[0] == '{' || part.ID[0] == '[' || (result.id != 0 && result.id != id) {
			return certificateMutation{}, false
		}
		result.id = id
	}
	return result, true
}

// A name is unique within a network, but matching a name alone could adopt
// an older certificate. Snapshot the ids before the only POST and require
// the same type and complete set of DNS names on recovery and readback.
func listCertificates(ctx context.Context, c *client.Client, networkID int64) ([]apiBedrockCertificate, error) {
	raw, err := c.Do(ctx, http.MethodGet, networkPath(networkID, "/bedrockCertificates"), nil)
	if err != nil {
		return nil, err
	}
	var list []apiBedrockCertificate
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	seen := make(map[int64]bool, len(list))
	for _, cert := range list {
		if cert.ID <= 0 || seen[cert.ID] {
			return nil, errors.New("TCPShield returned a missing or duplicate certificate id")
		}
		seen[cert.ID] = true
	}
	return list, nil
}

func normalizedNames(names []string) []string {
	out := make([]string, len(names))
	for i, name := range names {
		// Compare U-labels and their DNS ASCII form without dropping a
		// wildcard or changing which registrable domain was requested.
		host, wildcard := strings.CutPrefix(strings.TrimSuffix(name, "."), "*.")
		ascii, err := idna.Lookup.ToASCII(host)
		if err != nil || ascii == "" {
			return nil
		}
		if wildcard {
			ascii = "*." + ascii
		}
		out[i] = ascii
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func sameCertificateNames(a, b []string) bool {
	names := normalizedNames(a)
	return len(names) > 0 && slices.Equal(names, normalizedNames(b))
}

func (req certificateRequest) matches(cert apiBedrockCertificate) bool {
	return cert.Type == req.kind && sameCertificateNames(req.names, cert.Names)
}

var errCertificateIdentity = errors.New("TCPShield did not confirm a unique new certificate with the requested type and DNS names")

func (req certificateRequest) listedMatch(ctx context.Context, c *client.Client, networkID int64) (apiBedrockCertificate, error) {
	var match apiBedrockCertificate
	after, err := listCertificates(ctx, c, networkID)
	if err != nil {
		return match, err
	}
	for _, cert := range after {
		if req.matches(cert) {
			if match.ID != 0 {
				return apiBedrockCertificate{}, errCertificateIdentity
			}
			match = cert
		}
	}
	if match.ID == 0 {
		return match, errCertificateIdentity
	}
	return match, nil
}

func (req certificateRequest) createdID(ctx context.Context, c *client.Client, networkID int64, result certificateMutation, before []apiBedrockCertificate) (int64, error) {
	if (result.kind != "" && result.kind != req.kind) || (len(result.names) > 0 && !sameCertificateNames(req.names, result.names)) {
		return 0, errCertificateIdentity
	}
	id := result.id
	if id == 0 {
		match, err := req.listedMatch(ctx, c, networkID)
		if err != nil {
			return 0, err
		}
		id = match.ID
	}
	for _, cert := range before {
		if cert.ID == id || req.matches(cert) {
			return 0, errCertificateIdentity
		}
	}
	return id, nil
}

// A new id can be visible before its names. Only retry GET on that exact id,
// never a mismatched identity or the POST. A list-derived id always needs a
// full match in the detail as independent evidence.
func (req certificateRequest) readCreated(ctx context.Context, c *client.Client, networkID, id int64, result certificateMutation) (apiBedrockCertificate, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	for attempt := 0; ; attempt++ {
		cert, err := readCertificate(ctx, c, networkID, id)
		if err == nil && req.matches(cert) {
			return cert, false, nil
		}
		if err != nil && !client.NotFound(err) {
			return cert, false, err
		}
		if result.id == 0 || (err == nil && (cert.Type != req.kind || len(cert.Names) != 0)) {
			return cert, false, errCertificateIdentity
		}
		if attempt == 2 {
			if err != nil {
				return cert, false, err
			}
			// A matching detail id and type alone are insufficient. The full
			// name set must have been reported for this id by TCPShield.
			if result.kind == req.kind && sameCertificateNames(req.names, result.names) {
				cert.Names = result.names
			} else {
				match, err := req.listedMatch(ctx, c, networkID)
				if err != nil {
					return cert, false, err
				}
				if match.ID != id {
					return cert, false, errCertificateIdentity
				}
				cert.Names = match.Names
			}
			return cert, true, nil
		}
		select {
		case <-ctx.Done():
			return cert, false, ctx.Err()
		case <-time.After(time.Duration(attempt+1) * 100 * time.Millisecond):
		}
	}
}
