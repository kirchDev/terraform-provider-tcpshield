package provider

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kirchDev/terraform-provider-tcpshield/internal/client"
)

func TestCertificateProtocolCapabilities(t *testing.T) {
	server, err := testAccProtoV6ProviderFactories()["tcpshield"]()
	if err != nil {
		t.Fatal(err)
	}
	schemas, err := server.GetProviderSchema(t.Context(), &tfprotov6.GetProviderSchemaRequest{})
	if err != nil || len(schemas.Diagnostics) > 0 {
		t.Fatalf("schema: %v, %v", err, schemas.Diagnostics)
	}
	const name = "tcpshield_bedrock_certificate"
	schema := schemas.ResourceSchemas[name]
	writeOnly := map[string]bool{}
	for _, a := range schema.Block.Attributes {
		if a.WriteOnly {
			writeOnly[a.Name] = true
			if !a.Sensitive || !a.Optional || a.Computed || a.Required {
				t.Errorf("unsafe write-only schema: %s", a.Name)
			}
		}
	}
	if len(writeOnly) != 3 || !writeOnly["private_key_wo"] || !writeOnly["certificate_wo"] || !writeOnly["chain_wo"] {
		t.Errorf("unexpected write-only schema: %v", writeOnly)
	}
	for _, a := range schemas.DataSourceSchemas[name].Block.Attributes {
		if writeOnly[a.Name] || a.Name == "private_key" || a.Name == "chain_warning" {
			t.Errorf("unexpected data source field: %s", a.Name)
		}
	}

	for _, tt := range []struct {
		name    string
		enabled bool
		args    map[string]any
		want    string
	}{
		{"managed with old client", false, map[string]any{"type": "managed", "hostname": "example.org"}, ""},
		{"unknown managed hostname", false, map[string]any{"type": "managed", "hostname": tftypes.UnknownValue}, ""},
		{"unknown type", true, map[string]any{"type": tftypes.UnknownValue}, ""},
		{"upload with old client", false, map[string]any{"type": "uploaded", "certificate_wo": "example-leaf", "private_key_wo": "example-key"}, "WriteOnly Attribute Not Allowed"},
		{"upload with new client", true, map[string]any{"type": "uploaded", "certificate_wo": tftypes.UnknownValue, "private_key_wo": tftypes.UnknownValue}, ""},
		{"imported upload without PEM", false, map[string]any{"type": "uploaded"}, ""},
		{"missing managed hostname", true, map[string]any{"type": "managed"}, "Invalid managed certificate hostname"},
		{"unexpected key", true, map[string]any{"type": "managed", "hostname": "example.org", "private_key_wo": "example-key"}, "Unexpected upload arguments"},
		{"unexpected hostname", true, map[string]any{"type": "uploaded", "hostname": "example.org"}, "Unexpected managed certificate arguments"},
		{"partial upload", true, map[string]any{"type": "uploaded", "private_key_wo": "example-key"}, "Incomplete certificate upload"},
		{"invalid version", true, map[string]any{"type": "uploaded", "upload_version": int64(0)}, "Invalid Attribute"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			typ := schema.ValueType().(tftypes.Object)
			fields := map[string]tftypes.Value{}
			tt.args["network_id"] = int64(42)
			for k, at := range typ.AttributeTypes {
				fields[k] = tftypes.NewValue(at, tt.args[k])
			}
			value, err := tfprotov6.NewDynamicValue(typ, tftypes.NewValue(typ, fields))
			if err != nil {
				t.Fatal(err)
			}
			resp, err := server.ValidateResourceConfig(t.Context(), &tfprotov6.ValidateResourceConfigRequest{
				TypeName: name, Config: &value, ClientCapabilities: &tfprotov6.ValidateResourceConfigClientCapabilities{WriteOnlyAttributesAllowed: tt.enabled},
			})
			if err != nil {
				t.Fatal(err)
			}
			var messages string
			for _, d := range resp.Diagnostics {
				if strings.Contains(d.Summary+d.Detail, "example-key") {
					t.Error("PEM input leaked in validation")
				}
				if d.Severity == tfprotov6.DiagnosticSeverityError {
					messages += d.Summary + "\n"
				}
			}
			if (tt.want == "" && messages != "") || !strings.Contains(messages, tt.want) {
				t.Errorf("expected %q, got %q", tt.want, messages)
			}
		})
	}
}

func TestCertificateName(t *testing.T) {
	for _, host := range []string{"", "localhost", "*.example.com", "co.uk", "com", "127.0.0.1", "::1", "a..example.com", "bad name.com", "-a.example.com", "b.example.com/", "foo:443", strings.Repeat("x", 64) + ".com"} {
		if _, err := certificateName(host, "hostname_only"); err == nil {
			t.Errorf("accepted invalid hostname %q", host)
		}
	}
	for _, tt := range []struct{ host, scope, want string }{
		{"PLAY.Example.co.uk.", "apex_wildcard", "example.co.uk"},
		{"play.Example.org", "hostname_only", "play.example.org"},
		{"bücher.example", "hostname_only", "xn--bcher-kva.example"},
	} {
		if got, err := certificateName(tt.host, tt.scope); err != nil || got != tt.want {
			t.Errorf("%s: got %q, %v", tt.host, got, err)
		}
	}
}

func TestValidateUpload(t *testing.T) {
	cert, key := testCertificate(t, "example.org")
	_, otherKey := testCertificate(t, "other.example.org")
	badNames, badKey := testLeaf(t, x509.Certificate{DNSNames: []string{"example.org", "invalid dns name"}})
	for _, tt := range []struct {
		name, cert, key, chain string
		offset                 time.Duration
		valid                  bool
	}{
		{"valid", cert, key, "", 0, true},
		{"intermediate blocks", cert, key, cert + cert, 0, true},
		{"mismatch", cert, otherKey, "", 0, false},
		{"unverifiable DNS names", badNames, badKey, "", 0, false},
		{"multiple leaves", cert + cert, key, "", 0, false},
		{"multiple keys", cert, key + key, "", 0, false},
		{"expired", cert, key, "", 2 * time.Hour, false},
		{"not yet valid", cert, key, "", -2 * time.Hour, false},
		{"malformed leaf", "not a certificate", key, "", 0, false},
		{"malformed chain", cert, key, "not a certificate", 0, false},
		{"private key in chain", cert, key, key, 0, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := validateUpload(tt.cert, tt.key, tt.chain, time.Now().Add(tt.offset))
			if (err == nil) != tt.valid {
				t.Errorf("unexpected result: %v", err)
			}
		})
	}
	cfg := certificateResourceModel{bedrockCertificateModel: bedrockCertificateModel{Type: types.StringValue("uploaded")},
		CertificateWO: types.StringValue(cert), PrivateKeyWO: types.StringValue(key), ChainWO: types.StringValue(strings.Repeat("\n", maxCertificateBody/2))}
	if _, err := cfg.request(types.StringNull()); err == nil || !strings.Contains(err.Error(), "1 MiB") {
		t.Error("missing encoded request size check")
	}
}

func TestCertificateUploadPurpose(t *testing.T) {
	for _, tt := range []struct {
		name    string
		ca      bool
		eku     []x509.ExtKeyUsage
		wantErr string
	}{
		{"unrestricted self-signed leaf", false, nil, ""},
		{"any purpose", false, []x509.ExtKeyUsage{x509.ExtKeyUsageAny}, ""},
		{"server and client", false, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, ""},
		{"CA key", true, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, "CA private key"},
		{"client only", false, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, "excludes TLS server authentication"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cert, key := testLeaf(t, x509.Certificate{DNSNames: []string{"test.example.org"}, BasicConstraintsValid: true, IsCA: tt.ca, ExtKeyUsage: tt.eku})
			names, err := validateUpload(cert, key, "", time.Now())
			if (err == nil) != (tt.wantErr == "") || (err != nil && !strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("unexpected validation result: %v", err)
			}
			if err == nil && (len(names) != 1 || names[0] != "test.example.org") {
				t.Error("missing DNS name")
			}
		})
	}
}

func createTestCertificate(t *testing.T, endpoint string, model certificateResourceModel) resource.CreateResponse {
	t.Helper()
	r := &bedrockCertificateResource{resourceBase{client: client.New(endpoint, "test", "test")}}
	var schema resource.SchemaResponse
	r.Schema(t.Context(), resource.SchemaRequest{}, &schema)
	config := tfsdk.Plan{Schema: schema.Schema}
	if diags := config.Set(t.Context(), &model); diags.HasError() {
		t.Fatal("failed to build config")
	}
	model.CertificateWO, model.PrivateKeyWO, model.ChainWO = types.StringNull(), types.StringNull(), types.StringNull()
	plan := tfsdk.Plan{Schema: schema.Schema}
	if diags := plan.Set(t.Context(), &model); diags.HasError() {
		t.Fatal("failed to build plan")
	}
	resp := resource.CreateResponse{State: tfsdk.State{Schema: schema.Schema, Raw: tftypes.NewValue(plan.Raw.Type(), nil)}}
	r.Create(t.Context(), resource.CreateRequest{Plan: plan, Config: tfsdk.Config{Schema: schema.Schema, Raw: config.Raw}}, &resp)
	return resp
}

func TestCertificateCreateRedactionAndReadBack(t *testing.T) {
	cert, key := testCertificate(t, "test.example.org")
	const leaked = "sensitive-server-echo"
	for _, tt := range []struct {
		name     string
		code     int
		response string
		readCode int
		wantErr  string
	}{
		{"chain warning", 200, `{"status":0,"data":{"id":17,"chain_warning":"sensitive-server-echo","status":"failed"}}`, 200, ""},
		{"read failure", 200, `{"status":0,"data":{"id":17}}`, 404, "404"},
		{"missing id", 200, `{"status":0,"data":{}}`, 0, "did not confirm"},
		{"error in envelope", 200, `{"status":1,"data":{"id":17}}`, 0, "did not confirm"},
		{"malformed", 200, leaked, 0, "did not confirm"},
		{"invalid", 400, "", 0, "400"},
		{"plan", 403, "", 0, "network owner's plan"},
		{"conflict", 409, "", 0, "already covers"},
		{"possible quota", 429, "", 0, "temporary rate limit"},
		{"rate limit", 429, "120", 0, "Wait 2m0s"},
		{"unsafe retry header", 429, leaked, 0, "temporary rate limit"},
		{"server error", 500, "", 0, "500"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var posts, reads atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET /networks/42/bedrockCertificates":
					writeJSON(w, http.StatusOK, []any{})
				case "POST /networks/42/bedrockCertificates":
					posts.Add(1)
					body := decodeBody(r)
					if len(body) != 4 || body["type"] != "uploaded" || body["certificate"] != cert || body["private_key"] != key || body["chain"] != cert {
						t.Error("unexpected upload fields")
					}
					if tt.code != 200 {
						if tt.code == http.StatusTooManyRequests {
							w.Header().Set("Retry-After", tt.response)
						}
						writeJSON(w, tt.code, map[string]any{"error": leaked + key})
						return
					}
					w.WriteHeader(tt.code)
					_, _ = w.Write([]byte(tt.response))
				case "GET /networks/42/bedrockCertificates/17":
					reads.Add(1)
					writeJSON(w, tt.readCode, map[string]any{"id": 17, "status": "active", "type": "uploaded", "display_name": "test.example.org", "names": []string{"test.example.org"}})
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(404)
				}
			}))
			defer srv.Close()
			resp := createTestCertificate(t, srv.URL, certificateResourceModel{
				bedrockCertificateModel: bedrockCertificateModel{Type: types.StringValue("uploaded"), NetworkID: types.Int64Value(42), Names: types.ListNull(types.StringType)},
				UploadVersion:           types.Int64Value(7), CertificateWO: types.StringValue(cert), PrivateKeyWO: types.StringValue(key), ChainWO: types.StringValue(cert),
			})
			wantReads := map[int]int32{200: 1, 404: 3}[tt.readCode]
			if posts.Load() != 1 || reads.Load() != wantReads {
				t.Errorf("unexpected request count: %d writes, %d reads", posts.Load(), reads.Load())
			}
			var summaries string
			for _, d := range resp.Diagnostics {
				summaries += d.Summary() + " " + d.Detail()
			}
			if strings.Contains(summaries, leaked) || strings.Contains(summaries, "-----BEGIN ") || strings.Contains(resp.State.Raw.String(), "-----BEGIN ") {
				t.Fatal("sensitive values in diagnostics or state")
			}
			if tt.wantErr == "" {
				if resp.Diagnostics.HasError() || resp.Diagnostics.WarningsCount() != 1 {
					t.Errorf("wanted one chain warning, got %s", summaries)
				}
			} else if !resp.Diagnostics.HasError() || !strings.Contains(summaries, tt.wantErr) {
				t.Errorf("expected %q in %s", tt.wantErr, summaries)
			}
			if tt.readCode == 404 && (!resp.State.Raw.IsNull() || !strings.Contains(summaries, "42/17/7")) {
				t.Error("unverified upload id must be recoverable by import without tainting it")
			}
			if tt.readCode == 200 {
				var state certificateResourceModel
				if diags := resp.State.Get(t.Context(), &state); diags.HasError() || state.NetworkID.ValueInt64() != 42 || state.ID.ValueInt64() != 17 || state.UploadVersion.ValueInt64() != 7 {
					t.Fatal("missing certificate identity after POST")
				}
				if state.Status.ValueString() != "active" {
					t.Error("state came from write response")
				}
			}
		})
	}
}

func TestWaitForCertificate(t *testing.T) {
	for _, tt := range []struct {
		name, kind string
		statuses   []string
		postCode   int
		wantErr    string
	}{
		{"already active", "managed", []string{"active"}, 0, ""},
		{"upload", "uploaded", []string{"active"}, 0, "only managed"},
		{"pending", "managed", []string{"pending_dns", "issuing", "active"}, 200, ""},
		{"already issuing", "managed", []string{"issuing", "active"}, 0, ""},
		{"checked recently", "managed", []string{"pending_dns", "pending_dns", "active"}, 429, ""},
		{"issuance failed", "managed", []string{"pending_dns", "failed"}, 200, "failed"},
		{"retry failure", "managed", []string{"failed", "issuing", "active"}, 200, ""},
		{"worker offline", "managed", []string{"pending_dns"}, 503, "503"},
		{"permission denied", "managed", []string{"pending_dns"}, 403, "403"},
		{"unknown status", "managed", []string{"new_status"}, 0, "unrecognized"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var gets, posts atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET /networks/42/bedrockCertificates/1":
					n := int(gets.Add(1)) - 1
					if n >= len(tt.statuses) {
						t.Error("too many reads")
						w.WriteHeader(404)
						return
					}
					writeJSON(w, 200, map[string]any{"type": tt.kind, "status": tt.statuses[n], "id": 1})
				case "POST /networks/42/bedrockCertificates/1/check":
					if posts.Add(1) > 1 || tt.postCode == 0 || r.ContentLength > 0 {
						t.Error("unexpected or repeated check")
						w.WriteHeader(400)
						return
					}
					writeJSON(w, tt.postCode, map[string]any{"status": 0, "data": map[string]any{"id": 1}})
				default:
					t.Error("unexpected request")
					w.WriteHeader(404)
				}
			}))
			defer srv.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			err := waitForCertificate(ctx, client.New(srv.URL, "test", "test"), 42, 1, time.Millisecond)
			if (tt.wantErr == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("expected %q, got %v", tt.wantErr, err)
			}
			if int(gets.Load()) != len(tt.statuses) || (posts.Load() == 1) != (tt.postCode != 0) {
				t.Error("unexpected number of reads/checks")
			}
		})
	}
}

func TestCertificateWaitCancellation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"id": 1, "type": "managed", "status": "issuing"})
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	err := waitForCertificate(ctx, client.New(srv.URL, "test", "test"), 42, 1, time.Hour)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("expected timeout, got %v", err)
	}
}

func TestCertificateReadRejectsUnexpectedIdentity(t *testing.T) {
	for _, reply := range []string{`{"type":"managed","status":"active","id":9}`, `{"id":1}`, `null`, `{}`} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, reply) }))
		_, err := readCertificate(t.Context(), client.New(srv.URL, "test", "test"), 42, 1)
		srv.Close()
		if err == nil || client.NotFound(err) {
			t.Errorf("unexpected result for %q: %v", reply, err)
		}
	}
}

func TestCertificatePayloadIsLimitedToItsMode(t *testing.T) {
	m := certificateResourceModel{bedrockCertificateModel: bedrockCertificateModel{Type: types.StringValue("managed")},
		Hostname: types.StringValue("play.example.com"), PrivateKeyWO: types.StringValue("unrelated")}
	request, err := m.request(types.StringValue("hostname_only"))
	var b map[string]string
	if err != nil || json.Unmarshal(request.payload, &b) != nil || len(b) != 3 || b["type"] != "managed" || b["hostname"] != "play.example.com" || b["scope"] != "hostname_only" {
		t.Error("malformed managed request")
	}
}

func TestCertificateImportRejectsMalformedIDs(t *testing.T) {
	for _, id := range []string{"", "42", "42/", "42/-1", "0/2", "x/2", "42/123/0", "42/123/bad", "42/123/7/9"} {
		var resp resource.ImportStateResponse
		importCertificateIDs(t.Context(), resource.ImportStateRequest{ID: id}, &resp, false)
		if !resp.Diagnostics.HasError() {
			t.Errorf("accepted invalid import id %q", id)
		}
	}
	var resp resource.ImportStateResponse
	importCertificateIDs(t.Context(), resource.ImportStateRequest{ID: "42/123/7"}, &resp, true)
	if !resp.Diagnostics.HasError() {
		t.Error("accepted a rotation counter on a validation wait")
	}
}
