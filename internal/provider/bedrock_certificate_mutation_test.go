package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/kirchDev/terraform-provider-tcpshield/internal/client"
)

func TestCertificateMutationReply(t *testing.T) {
	for reply, want := range map[string]int64{
		``:                                 0,
		`null`:                             0,
		`[]`:                               0,
		`{}`:                               0,
		`{"message":"created"}`:            0,
		`{"success":true}`:                 0,
		`{"status":0,"message":"ok"}`:      0,
		`{"id":11}`:                        11,
		`[{"id":"12"}]`:                    12,
		`{"status":0,"data":{"id":"13"}}`:  13,
		`{"data":{"id":9007199254740993}}`: 9007199254740993,
		`14`:                               14,
	} {
		result, ok := decodeCertificateMutation([]byte(reply))
		if !ok || result.id != want || result.confirmed != strings.Contains(reply, `"status":0`) {
			t.Errorf("unexpected result for %q: %+v", reply, result)
		}
	}
	for _, reply := range []string{
		`not json`, `{"status":1,"data":{"id":1}}`, `{"status":0,"error":"denied"}`,
		`{"error":{"field":"bad"}}`, `{"status":0,"id":2,"data":{"id":1}}`, `[{"id":1},{"id":2}]`,
		`{"status":0,"data":{"id":-1}}`, `{"id":0}`, `{"id":1.5}`, `{"id":null}`, `{"id":[1]}`,
		`{"success":false}`, `{"success":false,"status":0,"id":1}`, `{"errors":["denied"]}`,
		`{"data":{"error":"denied"}}`, `{"data":{"success":false,"id":1}}`,
		`{"data":{"status":1}}`,
		`{"id":17,"type":"managed","data":{"type":"uploaded"}}`,
		`{"id":17,"names":["example.net"],"data":{"names":["example.com"]}}`,
	} {
		if _, ok := decodeCertificateMutation([]byte(reply)); ok {
			t.Errorf("accepted invalid or ambiguous response %q", reply)
		}
	}
}

func TestCertificateRefreshIdentity(t *testing.T) {
	const kind = "managed"
	priorNames := []string{"xn--bcher-kva.example", "*.xn--bcher-kva.example"}
	for _, tt := range []struct {
		name, kind    string
		names         []string
		wantErr, warn bool
	}{
		{"missing names", kind, nil, false, true},
		{"equivalent IDN", kind, []string{"*.BÜCHER.example.", "bücher.example"}, false, false},
		{"changed wildcard", kind, []string{"bücher.example"}, true, false},
		{"unrelated domain", kind, []string{"example.org", "*.example.org"}, true, false},
		{"invalid domain", kind, []string{"*.", ""}, true, false},
		{"changed type", "uploaded", priorNames, true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := certificateResourceModel{bedrockCertificateModel: bedrockCertificateModel{
				ID: types.Int64Value(17), NetworkID: types.Int64Value(42), Type: types.StringValue(kind), Names: stringList(priorNames),
			}, Hostname: types.StringValue("bücher.example"), Scope: types.StringValue("apex_wildcard")}
			var diags diag.Diagnostics
			m.refreshExisting(t.Context(), apiBedrockCertificate{ID: 17, Names: tt.names, Type: tt.kind, Status: "pending_dns"}, &diags)
			if diags.HasError() != tt.wantErr || (diags.WarningsCount() > 0) != tt.warn {
				t.Fatalf("unexpected diagnostics: %v", diags)
			}
			if m.Type.ValueString() != kind || ((tt.warn || tt.wantErr) && !m.Names.Equal(stringList(priorNames))) {
				t.Error("lost original certificate identity")
			}
		})
	}
}

func TestCertificateRefreshImportedNames(t *testing.T) {
	const legacy = "mc_1.example.com"
	leaf, key := testCertificate(t, legacy)
	upload := certificateResourceModel{bedrockCertificateModel: bedrockCertificateModel{Type: types.StringValue("uploaded")},
		CertificateWO: types.StringValue(leaf), PrivateKeyWO: types.StringValue(key)}
	if _, err := upload.request(types.StringNull()); err == nil {
		t.Fatal("new upload accepted a name that cannot be verified with IDNA")
	}
	mixed := []string{legacy, "*.example.com"}
	for _, tt := range []struct {
		name, kind    string
		id            int64
		before, after []string
		ok            bool
	}{
		{"same set", "uploaded", 17, mixed, []string{"*.example.com", "MC_1.EXAMPLE.COM."}, true},
		{"same IDN in mixed set", "uploaded", 17, []string{legacy, "bücher.example"}, []string{"bücher.example", legacy}, true},
		{"changed IDN spelling in mixed set", "uploaded", 17, []string{legacy, "bücher.example"}, []string{legacy, "xn--bcher-kva.example"}, false},
		{"changed raw name", "uploaded", 17, mixed, []string{"mc_2.example.com", "*.example.com"}, false},
		{"dropped wildcard", "uploaded", 17, mixed, []string{legacy, "example.com"}, false},
		{"dropped name", "uploaded", 17, mixed, []string{legacy}, false},
		{"empty entry", "uploaded", 17, []string{legacy, ""}, []string{legacy, ""}, false},
		{"empty label", "uploaded", 17, []string{"mc_1..example"}, []string{"mc_1..example"}, false},
		{"blank entry", "uploaded", 17, []string{" "}, []string{" "}, false},
		{"different id", "uploaded", 18, mixed, mixed, false},
		{"managed", "managed", 17, mixed, mixed, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := certificateResourceModel{bedrockCertificateModel: bedrockCertificateModel{
				ID: types.Int64Value(17), NetworkID: types.Int64Value(42), Type: types.StringValue(tt.kind), Names: stringList(tt.before),
			}}
			cert := apiBedrockCertificate{ID: tt.id, Type: tt.kind, Names: tt.after, Status: "active"}
			var diags diag.Diagnostics
			m.refreshExisting(t.Context(), cert, &diags)
			if diags.HasError() == tt.ok || diags.WarningsCount() != 0 {
				t.Fatalf("unexpected refresh diagnostics: %v", diags)
			}
			if !tt.ok && (m.ID.ValueInt64() != 17 || !m.Names.Equal(stringList(tt.before))) {
				t.Error("failed refresh changed the stored identity")
			}
			// Raw names cannot prove the identity of a newly created certificate.
			req := certificateRequest{kind: tt.kind, names: tt.before}
			if req.matches(cert) {
				t.Error("invalid names established a new certificate identity")
			}
		})
	}
}

func TestCertificateReadbackCancellation(t *testing.T) {
	var calls atomic.Int32
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("unexpected %s", r.Method)
		}
		calls.Add(1)
		writeJSON(w, http.StatusOK, map[string]any{"id": 17, "type": "managed", "status": "pending_dns"})
		cancel()
	}))
	defer srv.Close()
	req := certificateRequest{kind: "managed", names: []string{"example.org"}}
	_, _, err := req.readCreated(ctx, client.New(srv.URL, "test", "test"), 42, 17, certificateMutation{id: 17})
	if !errors.Is(err, context.Canceled) || calls.Load() != 1 {
		t.Errorf("expected cancellation after one GET, got %v after %d calls", err, calls.Load())
	}
}

func TestCertificateCreateIdentity(t *testing.T) {
	const (
		created    = `{"id":17,"names":["*.EXAMPLE.ORG","example.org"],"type":"managed","status":"pending_dns","display_name":"example.org"}`
		unrelated  = `{"id":28,"names":["other.example.org"],"type":"managed","status":"active"}`
		partial    = `{"id":17,"names":["example.org"],"type":"managed","status":"active"}`
		otherKind  = `{"id":17,"names":["example.org","*.example.org"],"type":"uploaded","status":"active"}`
		ack        = `{"status":0,"message":"Created"}`
		withID     = `{"status":0,"data":{"id":"17"}}`
		collection = "/networks/42/bedrockCertificates"
	)
	for _, tt := range []struct {
		name, before, reply, after, read string
		ok                               bool
	}{
		{"new exact DNS set among unrelated results", "[]", ack, "[" + unrelated + "," + created + "]", created, true},
		{"empty success body", "null", "", "[" + created + "]", created, true},
		{"empty object", "[]", `{}`, "[" + created + "]", created, true},
		{"message only", "[]", `{"message":"Created"}`, "[" + created + "]", created, true},
		{"data without id", "[]", `{"data":{"display_name":"example.org","type":"managed"}}`, "[" + created + "]", created, true},
		{"success flag", "[]", `{"success":true}`, "[" + created + "]", created, true},
		{"success flag without match", "[]", `{"success":true}`, "[" + unrelated + "]", "", false},
		{"no success flag", "[]", `{"success":false,"message":"server-echo"}`, "", "", false},
		{"error without status", "[]", `{"error":"server-echo"}`, "", "", false},
		{"wrong type in reply", "[]", `{"data":{"type":"uploaded","id":17}}`, "", "", false},
		{"wrong names in reply", "[]", `{"data":{"id":17,"names":["other.org"]}}`, "", "", false},
		{"explicit string id", "[" + unrelated + "]", withID, "", created, true},
		{"preexisting matching certificate", "[" + created + "]", ack, "[" + created + "]", "", false},
		{"preexisting id in response", "[" + created + "]", withID, "", "", false},
		{"concurrent matching results", "[]", ack, "[" + created + "," + strings.Replace(created, "17", "18", 1) + "]", "", false},
		{"duplicate list id", "[]", ack, "[" + created + "," + created + "]", "", false},
		{"incomplete names", "[]", ack, "[" + partial + "]", "", false},
		{"different type", "[]", ack, "[" + otherKind + "]", "", false},
		{"inconsistent lookup", "[]", ack, "[" + created + "]", otherKind, false},
		{"different id on read", "[]", withID, "", unrelated, false},
		{"ambiguous detail", "[]", withID, "", "[" + created + "," + unrelated + "]", false},
		{"different names on read", "[]", withID, "", partial, false},
		{"API error in successful HTTP response", "[]", `{"status":1,"error":"server-echo","data":{"id":17}}`, "", "", false},
		{"unusable baseline", `[{"id":0}]`, "", "", "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var lists, posts, reads atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var response string
				switch r.Method + " " + r.URL.Path {
				case "GET " + collection:
					if lists.Add(1) == 1 {
						response = tt.before
					} else {
						response = tt.after
					}
				case "POST " + collection:
					posts.Add(1)
					response = tt.reply
				case "GET " + collection + "/17":
					reads.Add(1)
					response = tt.read
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(404)
					return
				}
				_, _ = fmt.Fprint(w, response)
			}))
			defer srv.Close()
			resp := createTestCertificate(t, srv.URL, certificateResourceModel{
				bedrockCertificateModel: bedrockCertificateModel{Type: types.StringValue("managed"), NetworkID: types.Int64Value(42), Names: types.ListNull(types.StringType)},
				Hostname:                types.StringValue("play.example.org"), Scope: types.StringValue("apex_wildcard"),
			})
			if resp.Diagnostics.HasError() == tt.ok || resp.State.Raw.IsNull() == tt.ok {
				t.Fatalf("unexpected ownership or diagnostics: %v", resp.Diagnostics)
			}
			for _, d := range resp.Diagnostics {
				if strings.Contains(d.Summary()+d.Detail(), "server-echo") {
					t.Error("API error text leaked")
				}
			}
			if tt.ok {
				var state certificateResourceModel
				if resp.State.Get(t.Context(), &state).HasError() || state.ID.ValueInt64() != 17 {
					t.Error("missing recovered certificate id")
				}
			}
			wantPosts, wantLists, wantReads := int32(1), int32(1), int32(0)
			if tt.before == `[{"id":0}]` {
				wantPosts = 0
			}
			if tt.after != "" {
				wantLists++
			}
			if tt.read != "" {
				wantReads++
			}
			if posts.Load() != wantPosts || lists.Load() != wantLists || reads.Load() != wantReads {
				t.Errorf("unexpected requests: lists=%d writes=%d reads=%d", lists.Load(), posts.Load(), reads.Load())
			}
		})
	}
}

func TestCertificateDelayedIdentity(t *testing.T) {
	const (
		collection = "/networks/42/bedrockCertificates"
		missing    = `{"id":17,"type":"managed","status":"pending_dns","display_name":"example.org","names":[]}`
		full       = `{"id":17,"type":"managed","status":"pending_dns","display_name":"example.org","names":["example.org","*.example.org"]}`
		foreign    = `{"id":17,"type":"managed","status":"pending_dns","names":["foreign.example.org"]}`
		withID     = `{"status":0,"data":{"id":17}}`
		withNames  = `{"status":0,"data":` + full + `}`
	)
	for _, tt := range []struct {
		name, reply, after string
		details            []string
		wantErr, warn      bool
	}{
		{"appears on second GET", withID, "", []string{missing, full}, false, false},
		{"appears on third GET", withID, "", []string{missing, missing, full}, false, false},
		{"initial 404", withID, "", []string{"404", full}, false, false},
		{"omitted by detail only", withID, "[" + full + "]", []string{missing, missing, missing}, false, true},
		{"confirmed in creation response", withNames, "", []string{missing, missing, missing}, false, true},
		{"missing everywhere", withID, "[" + missing + "]", []string{missing, missing, missing}, true, false},
		{"unconfirmed against list", withID, "[" + foreign + "]", []string{missing, missing, missing}, true, false},
		{"different names appear", withNames, "", []string{missing, foreign}, true, false},
		{"different type", withNames, "", []string{strings.Replace(missing, "managed", "uploaded", 1)}, true, false},
		{"different id", withNames, "", []string{strings.Replace(missing, "17", "18", 1)}, true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var lists, posts, reads atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var response string
				switch r.Method + " " + r.URL.Path {
				case "GET " + collection:
					response = "[]"
					if lists.Add(1) > 1 {
						response = tt.after
					}
				case "POST " + collection:
					posts.Add(1)
					response = tt.reply
				case "GET " + collection + "/17":
					i := int(reads.Add(1)) - 1
					if i >= len(tt.details) {
						t.Error("exceeded readback budget")
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					response = tt.details[i]
					if response == "404" {
						w.WriteHeader(http.StatusNotFound)
						return
					}
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				_, _ = fmt.Fprint(w, response)
			}))
			defer srv.Close()
			resp := createTestCertificate(t, srv.URL, certificateResourceModel{
				bedrockCertificateModel: bedrockCertificateModel{Type: types.StringValue("managed"), NetworkID: types.Int64Value(42), Names: types.ListNull(types.StringType)},
				Hostname:                types.StringValue("play.example.org"), Scope: types.StringValue("apex_wildcard"),
			})
			if resp.Diagnostics.HasError() != tt.wantErr || resp.State.Raw.IsNull() != tt.wantErr || (resp.Diagnostics.WarningsCount() > 0) != tt.warn {
				t.Fatalf("unexpected state or diagnostics: %v", resp.Diagnostics)
			}
			if tt.wantErr {
				if !strings.Contains(resp.Diagnostics[0].Detail(), "import") || !strings.Contains(resp.Diagnostics[0].Detail(), "42/17") {
					t.Errorf("missing recovery instructions: %v", resp.Diagnostics)
				}
			} else {
				var state certificateResourceModel
				if resp.State.Get(t.Context(), &state).HasError() || state.ID.ValueInt64() != 17 || len(state.Names.Elements()) != 2 {
					t.Error("missing verified identity")
				}
			}
			wantLists := int32(1)
			if tt.after != "" {
				wantLists++
			}
			if lists.Load() != wantLists || posts.Load() != 1 || int(reads.Load()) != len(tt.details) {
				t.Errorf("unexpected requests: lists=%d POSTs=%d reads=%d", lists.Load(), posts.Load(), reads.Load())
			}
		})
	}
}

func TestCertificateDeleteConfirmation(t *testing.T) {
	for _, tt := range []struct {
		name    string
		code    int
		reply   string
		getCode int
		wantErr bool
	}{
		{"confirmed", 200, `{"status":0}`, 0, false},
		{"already absent", 404, "", 0, false},
		{"no response", 204, "", 404, false},
		{"empty object", 200, `{}`, 404, false},
		{"message only", 200, `{"message":"deleted"}`, 404, false},
		{"unverified success flag", 200, `{"success":true}`, 200, true},
		{"id alone", 200, `{"id":17}`, 200, true},
		{"still present", 200, `{"message":"deleted"}`, 200, true},
		{"no permission to check", 200, `{}`, 403, true},
		{"explicit error", 200, `{"status":1,"error":"server-echo"}`, 0, true},
		{"explicit failure", 200, `{"success":false}`, 0, true},
		{"wrong id", 200, `{"status":0,"data":{"id":18}}`, 0, true},
		{"rate limit", 429, `{"error":"server-echo"}`, 0, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var deletes, reads atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/networks/42/bedrockCertificates/17" {
					t.Errorf("unexpected path %s", r.URL.Path)
				}
				switch r.Method {
				case http.MethodDelete:
					if deletes.Add(1) > 1 {
						t.Error("repeated DELETE")
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					w.WriteHeader(tt.code)
					_, _ = fmt.Fprint(w, tt.reply)
				case http.MethodGet:
					reads.Add(1)
					if tt.getCode == 0 {
						t.Error("unexpected GET")
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					w.WriteHeader(tt.getCode)
					// Even an empty HTTP 200 must not count as a 404.
					_, _ = fmt.Fprint(w, `[]`)
				default:
					t.Errorf("unexpected method %s", r.Method)
				}
			}))
			defer srv.Close()
			r := &bedrockCertificateResource{resourceBase{client: client.New(srv.URL, "test", "test")}}
			var schema resource.SchemaResponse
			r.Schema(t.Context(), resource.SchemaRequest{}, &schema)
			state := tfsdk.State{Schema: schema.Schema}
			model := certificateResourceModel{bedrockCertificateModel: bedrockCertificateModel{
				NetworkID: types.Int64Value(42), ID: types.Int64Value(17), Names: types.ListNull(types.StringType),
			}}
			if diags := state.Set(t.Context(), &model); diags.HasError() {
				t.Fatal(diags)
			}
			var resp resource.DeleteResponse
			r.Delete(t.Context(), resource.DeleteRequest{State: state}, &resp)
			if resp.Diagnostics.HasError() != tt.wantErr || strings.Contains(fmt.Sprint(resp.Diagnostics), "server-echo") ||
				deletes.Load() != 1 || (reads.Load() == 1) != (tt.getCode != 0) {
				t.Errorf("unexpected outcome: DELETEs=%d GETs=%d, %v", deletes.Load(), reads.Load(), resp.Diagnostics)
			}
		})
	}
}

func TestCertificateCheckReply(t *testing.T) {
	for _, tt := range []struct {
		reply string
		ok    bool
	}{
		{`{"status":0,"message":"Check complete"}`, true},
		{"", true},
		{`{"status":1,"error":"server-echo"}`, false},
		{`{"status":0,"data":{"id":13}}`, false},
	} {
		t.Run(tt.reply, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = fmt.Fprint(w, tt.reply)
			}))
			defer srv.Close()
			_, err := checkCertificateDNS(t.Context(), client.New(srv.URL, "test", "test"), 42, 17)
			if (err == nil) != tt.ok || (err != nil && strings.Contains(err.Error(), "server-echo")) {
				t.Errorf("unexpected validation result: %v", err)
			}
		})
	}
}

func TestCertificateCheckRateLimitHonorsDeadline(t *testing.T) {
	var gets, posts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts.Add(1)
			w.Header().Set("Retry-After", "90")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		gets.Add(1)
		writeJSON(w, http.StatusOK, map[string]any{"id": 17, "type": "managed", "status": "pending_dns"})
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	err := waitForCertificate(ctx, client.New(srv.URL, "test", "test"), 42, 17, time.Millisecond)
	if !errors.Is(err, context.DeadlineExceeded) || gets.Load() != 1 || posts.Load() != 1 {
		t.Errorf("wanted one GET, one POST and a timeout, got %d, %d, %v", gets.Load(), posts.Load(), err)
	}
}

func TestCertificateUploadRequiresPositivePlannedVersion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("version validation must precede all requests")
		w.WriteHeader(400)
	}))
	defer srv.Close()
	cert, key := testCertificate(t, "test.example.org")
	for _, version := range []types.Int64{types.Int64Null(), types.Int64Unknown(), types.Int64Value(0), types.Int64Value(-1)} {
		resp := createTestCertificate(t, srv.URL, certificateResourceModel{
			bedrockCertificateModel: bedrockCertificateModel{Type: types.StringValue("uploaded"), NetworkID: types.Int64Value(42), Names: types.ListNull(types.StringType)},
			CertificateWO:           types.StringValue(cert), PrivateKeyWO: types.StringValue(key), UploadVersion: version,
		})
		if !resp.Diagnostics.HasError() || !strings.Contains(resp.Diagnostics[0].Detail(), "positive upload_version") {
			t.Error("missing upload_version diagnostic")
		}
	}
}
