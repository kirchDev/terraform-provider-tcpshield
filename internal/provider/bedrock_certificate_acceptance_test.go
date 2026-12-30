package provider

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
	"github.com/hashicorp/terraform-plugin-testing/tfversion"
)

const certificateAddress = "tcpshield_bedrock_certificate.test"

func TestAccMockBedrockManagedCertificate(t *testing.T) {
	m := newMockTCPShield(t)
	cfg := func(host, scope string) string {
		return fmt.Sprintf(`
resource "tcpshield_bedrock_certificate" "test" {
  network_id = 42
  type       = "managed"
  hostname   = %q
  %s
}
data "tcpshield_bedrock_certificate" "item" {
  network_id = 42
  id         = tcpshield_bedrock_certificate.test.id
}
data "tcpshield_bedrock_certificates" "all" {
  network_id = 42
  depends_on = [tcpshield_bedrock_certificate.test]
}
data "tcpshield_bedrock_certificate_suggestions" "free" { network_id = 42 }
`, host, scope)
	}
	imported := liveImport(certificateAddress, []string{"network_id"})
	imported.ImportStateVerifyIgnore = []string{"hostname"} // server returns the covered apex
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{Config: cfg("co.uk", ""), ExpectError: regexp.MustCompile("Invalid managed certificate hostname")},
			{Config: cfg("play.example.com", ""), Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(certificateAddress, "status", "pending_dns"),
				resource.TestCheckResourceAttr(certificateAddress, "scope", "apex_wildcard"),
				resource.TestCheckResourceAttr(certificateAddress, "hostname", "play.example.com"),
				resource.TestCheckResourceAttr(certificateAddress, "display_name", "example.com"),
				resource.TestCheckResourceAttr(certificateAddress, "challenge_name", "_acme-challenge.example.com"),
				resource.TestCheckResourceAttr(certificateAddress, "delegation_target", "token.validation.example.net"),
				resource.TestCheckNoResourceAttr(certificateAddress, "not_after"),
				resource.TestCheckNoResourceAttr(certificateAddress, "upload_version"),
				resource.TestCheckResourceAttr("data.tcpshield_bedrock_certificate.item", "names.1", "*.example.com"),
				resource.TestCheckResourceAttr("data.tcpshield_bedrock_certificates.all", "certificates.0.status", "pending_dns"),
				resource.TestCheckResourceAttr("data.tcpshield_bedrock_certificate_suggestions.free", "suggestions.0.apex", "example.org"),
				resource.TestCheckResourceAttr("data.tcpshield_bedrock_certificate_suggestions.free", "suggestions.0.from.1", "java.example.org"),
			)},
			imported,
			{Config: cfg("example.com", ""), ConfigPlanChecks: actionCheck(plancheck.ResourceActionUpdate,
				plancheck.ExpectKnownValue(certificateAddress, tfjsonpath.New("challenge_name"), knownvalue.StringExact("_acme-challenge.example.com")),
				plancheck.ExpectKnownValue(certificateAddress, tfjsonpath.New("delegation_target"), knownvalue.StringExact("token.validation.example.net"))),
				Check: resource.TestCheckResourceAttr(certificateAddress, "id", "1001")},
			{Config: cfg("play.example.com", `scope = "hostname_only"`), ConfigPlanChecks: actionCheck(plancheck.ResourceActionDestroyBeforeCreate,
				plancheck.ExpectUnknownValue(certificateAddress, tfjsonpath.New("challenge_name")),
				plancheck.ExpectUnknownValue(certificateAddress, tfjsonpath.New("delegation_target"))),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(certificateAddress, "id", "1002"),
					resource.TestCheckResourceAttr(certificateAddress, "names.#", "1"),
					resource.TestCheckResourceAttr(certificateAddress, "display_name", "play.example.com"),
				)},
			liveImport(certificateAddress, []string{"network_id"}),
			{Config: cfg("next.example.com", `scope = "hostname_only"`), ConfigPlanChecks: actionCheck(plancheck.ResourceActionDestroyBeforeCreate)},
		},
	})
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, request := range m.requests {
		if strings.HasSuffix(request, "/check") {
			t.Fatal("certificate ownership triggered DNS validation")
		}
	}
	if len(m.items) > 0 {
		t.Fatal("certificate leaked after destroy")
	}
}

func TestAccMockBedrockCertificateReadback(t *testing.T) {
	const (
		collection = "/networks/42/bedrockCertificates"
		detail     = collection + "/1001"
		cfg        = `
resource "tcpshield_bedrock_certificate" "test" {
  network_id = 42
  type       = "managed"
  hostname   = "play.example.com"
}
`
	)
	for _, tt := range []struct {
		name, reply string
		hideNames   bool
		wantErr     bool
	}{
		{"message only", `{"message":"Created"}`, false, false},
		{"pending without names on GET", "", true, false},
		{"id alone without names", `{"data":{"id":1001}}`, true, true},
		{"conflicting names", `{"data":{"id":1001,"type":"managed","names":["foreign.example.org"]}}`, false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := newMockTCPShield(t)
			// Change only the response. The mock still stores the certificate,
			// refuses duplicate creates and tracks every mutation and read.
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				rec := httptest.NewRecorder()
				m.ServeHTTP(rec, r)
				raw := rec.Body.Bytes()
				if rec.Code == http.StatusOK {
					switch r.Method {
					case http.MethodPost:
						if tt.reply != "" {
							raw = []byte(tt.reply)
						}
					case http.MethodGet:
						if tt.hideNames {
							raw = bytes.ReplaceAll(raw, []byte(`"names":["example.com","*.example.com"]`), []byte(`"names":[]`))
						}
					case http.MethodDelete:
						raw = []byte(`{"message":"Deleted"}`)
					}
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(rec.Code)
				_, _ = w.Write(raw)
			}))
			defer srv.Close()
			t.Setenv("TCPSHIELD_ENDPOINT", srv.URL)
			steps := []resource.TestStep{
				{Config: cfg, Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(certificateAddress, "id", "1001"),
					resource.TestCheckResourceAttr(certificateAddress, "status", "pending_dns"),
					resource.TestCheckResourceAttr(certificateAddress, "names.#", "2"),
					resource.TestCheckResourceAttr(certificateAddress, "challenge_name", "_acme-challenge.example.com"),
				)},
				{Config: cfg, ConfigPlanChecks: actionCheck(plancheck.ResourceActionNoop),
					Check: resource.TestCheckResourceAttr(certificateAddress, "names.1", "*.example.com")},
			}
			if tt.wantErr {
				steps = []resource.TestStep{{Config: cfg, ExpectError: regexp.MustCompile(`(?s)import.*42/1001`)}}
			}
			resource.Test(t, resource.TestCase{
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
				Steps:                    steps,
			})
			m.mu.Lock()
			defer m.mu.Unlock()
			if countRequest(m.requests, "POST "+collection) != 1 {
				t.Errorf("unexpected create requests: %v", m.requests)
			}
			// An uncertain id must never enter a tainted state that the CLI
			// would delete, even during the test harness's own cleanup.
			if tt.wantErr {
				if m.items[1001] == nil || countRequest(m.requests, "DELETE "+detail) != 0 {
					t.Errorf("unconfirmed certificate was deleted: %v", m.requests)
				}
			} else if countRequest(m.requests, "DELETE "+detail) != 1 || m.requests[len(m.requests)-1] != "GET "+detail {
				t.Errorf("missing deletion confirmation: %v", m.requests)
			}
		})
	}
}

func TestAccMockBedrockCertificateValidation(t *testing.T) {
	m := newMockTCPShield(t)
	m.omitCertificateData = true
	const addr = "tcpshield_bedrock_certificate_validation.test"
	const cert = `
resource "tcpshield_bedrock_certificate" "test" {
  network_id = 42
  type       = "managed"
  hostname   = "example.com"
}
`
	const wait = `
resource "tcpshield_bedrock_certificate_validation" "test" {
  network_id     = 42
  certificate_id = tcpshield_bedrock_certificate.test.id
}
data "tcpshield_bedrock_certificate" "validated" {
  network_id = 42
  id         = tcpshield_bedrock_certificate_validation.test.id
}
`
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{Config: cert + wait, Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttrPair(addr, "id", certificateAddress, "id"),
				resource.TestCheckResourceAttr(addr, "timeout_seconds", "600"),
				resource.TestCheckResourceAttr("data.tcpshield_bedrock_certificate.validated", "status", "active"),
				resource.TestCheckResourceAttr("data.tcpshield_bedrock_certificate.validated", "issuer", "Mock CA"),
			)},
			liveImport(addr, []string{"network_id"}),
			{Config: cert + strings.Replace(wait, "network_id     = 42", "network_id     = 42\n  timeout_seconds = 20", 1),
				Check: resource.TestCheckResourceAttr(addr, "timeout_seconds", "20")},
			{Config: cert, Check: resource.TestCheckResourceAttr(certificateAddress, "status", "active")},
			{Config: cert + wait, Check: resource.TestCheckResourceAttr(addr, "id", "1001")},
		},
	})
	m.mu.Lock()
	defer m.mu.Unlock()
	if countRequest(m.requests, "POST /networks/42/bedrockCertificates/1001/check") != 1 || countRequest(m.requests, "DELETE /networks/42/bedrockCertificates/1001") != 1 {
		t.Errorf("wrong number of checks or deletes: %v", m.requests)
	}
}

// Test certificates live only in memory and in the test CLI's ephemeral inputs.
func testCertificate(t *testing.T, name string) (string, string) {
	t.Helper()
	return testLeaf(t, x509.Certificate{DNSNames: []string{name}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
}

func testLeaf(t *testing.T, cert x509.Certificate) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert.SerialNumber = big.NewInt(1)
	cert.NotBefore = time.Now().Add(-time.Hour)
	cert.NotAfter = time.Now().Add(time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, &cert, &cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}))
}

type noPEMInPlan struct{}

func (noPEMInPlan) CheckPlan(_ context.Context, req plancheck.CheckPlanRequest, resp *plancheck.CheckPlanResponse) {
	b, err := json.Marshal(req.Plan)
	if err != nil || bytes.Contains(b, []byte("-----BEGIN ")) {
		resp.Error = errors.New("could not verify absence of PEM data from the saved plan")
	}
}

func actionCheck(action plancheck.ResourceActionType, checks ...plancheck.PlanCheck) resource.ConfigPlanChecks {
	return resource.ConfigPlanChecks{PreApply: append([]plancheck.PlanCheck{
		plancheck.ExpectResourceAction(certificateAddress, action), noPEMInPlan{},
	}, checks...)}
}

func TestAccMockBedrockUploadedCertificate(t *testing.T) {
	m := newMockTCPShield(t)
	cert, key := testCertificate(t, "uploaded.example.com")
	cert2, key2 := testCertificate(t, "rotated.example.com")
	t.Setenv("TF_VAR_leaf", cert)
	t.Setenv("TF_VAR_key", key)
	const inputs = `
variable "leaf" {
  type = string
  sensitive = true
  ephemeral = true
}
variable "key" {
  type = string
  sensitive = true
  ephemeral = true
}
`
	cfg := func(version int, material bool) string {
		args := ""
		if material {
			args = "certificate_wo = var.leaf\n  private_key_wo = var.key"
		}
		return inputs + fmt.Sprintf(`
resource "tcpshield_bedrock_certificate" "test" {
  network_id = 42
  type = "uploaded"
  upload_version = %d
  %s
}
`, version, args)
	}
	noMaterial := resource.ComposeAggregateTestCheckFunc(
		resource.TestCheckNoResourceAttr(certificateAddress, "certificate_wo"),
		resource.TestCheckNoResourceAttr(certificateAddress, "private_key_wo"),
		resource.TestCheckNoResourceAttr(certificateAddress, "chain_wo"),
		resource.TestCheckNoResourceAttr(certificateAddress, "hostname"),
		resource.TestCheckNoResourceAttr(certificateAddress, "scope"),
		resource.TestCheckResourceAttr(certificateAddress, "status", "active"),
	)
	imported := liveImport(certificateAddress, []string{"network_id"})
	imported.ImportStateVerifyIgnore = []string{"upload_version"}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		TerraformVersionChecks:   []tfversion.TerraformVersionCheck{tfversion.SkipBelow(tfversion.Version1_11_0)},
		Steps: []resource.TestStep{
			{Config: cfg(1, false), ExpectError: regexp.MustCompile("Invalid Bedrock certificate upload")},
			{Config: cfg(1, true), ConfigPlanChecks: actionCheck(plancheck.ResourceActionCreate), Check: resource.ComposeAggregateTestCheckFunc(noMaterial,
				resource.TestCheckResourceAttr(certificateAddress, "names.0", "uploaded.example.com"))},
			imported,
			{Config: cfg(1, false), ConfigPlanChecks: actionCheck(plancheck.ResourceActionNoop), Check: resource.TestCheckResourceAttr(certificateAddress, "id", "1001")},
			{Config: cfg(1, true), PreConfig: func() { t.Setenv("TF_VAR_leaf", cert2); t.Setenv("TF_VAR_key", key2) },
				ConfigPlanChecks: actionCheck(plancheck.ResourceActionNoop)},
			{Config: cfg(8, false), ExpectError: regexp.MustCompile("Invalid Bedrock certificate upload")},
			{Config: cfg(8, true), PreConfig: func() {
				m.mu.Lock()
				m.omitCertificateData = true
				m.mu.Unlock()
			}, ConfigPlanChecks: actionCheck(plancheck.ResourceActionDestroyBeforeCreate), Check: resource.ComposeAggregateTestCheckFunc(noMaterial,
				resource.TestCheckResourceAttr(certificateAddress, "names.0", "rotated.example.com"),
				resource.TestCheckResourceAttr(certificateAddress, "upload_version", "8"))},
			{ResourceName: certificateAddress, ImportState: true, ImportStateId: "42/1002/8", ImportStateVerify: true},
			{Config: cfg(8, false), ConfigPlanChecks: actionCheck(plancheck.ResourceActionNoop)},
		},
	})
	m.mu.Lock()
	defer m.mu.Unlock()
	if countRequest(m.requests, "POST /networks/42/bedrockCertificates") != 2 || len(m.items) != 0 || slices.Contains(m.requests, "POST /networks/42/bedrockCertificates/1001/check") {
		t.Errorf("unexpected upload lifecycle: %v", m.requests)
	}
}

func TestAccMockBedrockImportBaseline(t *testing.T) {
	for _, tt := range []struct {
		name, kind, config, importID string
		names                        []string
	}{
		{"adopt uploaded counter", "uploaded", "upload_version = 7", "42/902", []string{"example.com"}},
		{"preserve uploaded counter", "uploaded", "upload_version = 7", "42/902/7", []string{"example.com"}},
		{"uploaded underscore", "uploaded", "upload_version = 7", "42/902/7", []string{"mc_1.example.com"}},
		{"uploaded reserved hyphens", "uploaded", "upload_version = 7", "42/902/7", []string{"r3---sn.example.com"}},
		{"uploaded underscore without counter", "uploaded", "upload_version = 7", "42/902", []string{"mc_1.example.com"}},
		{"uploaded without counter", "uploaded", "", "42/902", []string{"example.com"}},
		{"adopt wildcard hostname", "managed", `hostname = "play.example.com"`, "42/902", []string{"example.com", "*.example.com"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := newMockTCPShield(t)
			m.items[902] = &mockItem{collection: "/networks/42/bedrockCertificate", attrs: map[string]any{
				"type": tt.kind, "names": tt.names, "display_name": tt.names[0], "status": "active",
			}}
			cfg := fmt.Sprintf(`
resource "tcpshield_bedrock_certificate" "test" {
  network_id = 42
  type = %q
  %s
}
`, tt.kind, tt.config)
			check := resource.TestCheckResourceAttr(certificateAddress, "id", "902")
			stable := resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectKnownValue(certificateAddress, tfjsonpath.New("id"), knownvalue.Int64Exact(902)),
				plancheck.ExpectKnownValue(certificateAddress, tfjsonpath.New("display_name"), knownvalue.StringExact(tt.names[0])),
				plancheck.ExpectKnownValue(certificateAddress, tfjsonpath.New("names").AtSliceIndex(0), knownvalue.StringExact(tt.names[0])),
			}}
			if tt.kind == "uploaded" {
				version := "7"
				if tt.config == "" {
					version = "1"
				}
				check = resource.ComposeAggregateTestCheckFunc(check, resource.TestCheckResourceAttr(certificateAddress, "upload_version", version))
			}
			resource.Test(t, resource.TestCase{
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
				Steps: []resource.TestStep{
					{ResourceName: certificateAddress, Config: cfg, ImportState: true, ImportStateId: tt.importID, ImportStatePersist: true},
					{Config: cfg, Check: check, ConfigPlanChecks: stable},
					{Config: cfg, ConfigPlanChecks: actionCheck(plancheck.ResourceActionNoop)},
				},
			})
			m.mu.Lock()
			defer m.mu.Unlock()
			for _, r := range m.requests {
				if strings.HasPrefix(r, "POST ") {
					t.Fatalf("import unexpectedly created a new certificate: %v", m.requests)
				}
			}
		})
	}
}

func TestAccMockBedrockImportedUploadNameDrift(t *testing.T) {
	m := newMockTCPShield(t)
	m.items[902] = &mockItem{collection: "/networks/42/bedrockCertificate", attrs: map[string]any{
		"type": "uploaded", "names": []string{"mc_1.example.com", "play.example.com"}, "display_name": "mc_1.example.com", "status": "active",
	}}
	setNames := func(names ...string) func() {
		return func() {
			m.mu.Lock()
			defer m.mu.Unlock()
			m.items[902].attrs["names"] = names
		}
	}
	const cfg = `
resource "tcpshield_bedrock_certificate" "test" {
  network_id     = 42
  type           = "uploaded"
  upload_version = 7
}
`
	drift := regexp.MustCompile("Unexpected Bedrock certificate")
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{ResourceName: certificateAddress, Config: cfg, ImportState: true, ImportStateId: "42/902/7", ImportStatePersist: true},
			{Config: cfg, ConfigPlanChecks: actionCheck(plancheck.ResourceActionNoop)},
			{Config: cfg, PlanOnly: true, PreConfig: setNames("mc_2.example.com", "play.example.com"), ExpectError: drift},
			{Config: cfg, PlanOnly: true, PreConfig: setNames("mc_1.example.com", "other.example.com"), ExpectError: drift},
			{Config: cfg, PreConfig: setNames("play.example.com", "MC_1.example.com."), ConfigPlanChecks: actionCheck(plancheck.ResourceActionNoop),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(certificateAddress, "id", "902"),
					resource.TestCheckResourceAttr(certificateAddress, "upload_version", "7"),
					resource.TestCheckResourceAttr(certificateAddress, "names.1", "MC_1.example.com."),
				)},
		},
	})
	m.mu.Lock()
	defer m.mu.Unlock()
	if countRequest(m.requests, "DELETE /networks/42/bedrockCertificates/902") != 1 || countRequest(m.requests, "POST /networks/42/bedrockCertificates") != 0 {
		t.Errorf("expected only the final test cleanup, got %v", m.requests)
	}
}

func TestAccMockBedrockIncompleteImport(t *testing.T) {
	m := newMockTCPShield(t)
	m.items[902] = &mockItem{collection: "/networks/42/bedrockCertificate", attrs: map[string]any{
		"type": "managed", "names": []string{}, "display_name": "xn--bcher-kva.example", "status": "pending_dns",
	}}
	const cfg = `
resource "tcpshield_bedrock_certificate" "test" {
  network_id = 42
  type = "managed"
  hostname = "xn--bcher-kva.example"
  scope = "apex_wildcard"
}
`
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{ResourceName: certificateAddress, Config: cfg, ImportState: true, ImportStateId: "42/902",
				ExpectError: regexp.MustCompile("Cannot determine managed certificate scope")},
			{ResourceName: certificateAddress, Config: cfg, ImportState: true, ImportStateId: "42/902",
				PreConfig: func() {
					m.mu.Lock()
					defer m.mu.Unlock()
					m.items[902].attrs["names"] = []string{"other.example"}
				},
				ExpectError: regexp.MustCompile("Cannot determine managed certificate scope")},
			{ResourceName: certificateAddress, Config: cfg, ImportState: true, ImportStateId: "42/902",
				PreConfig: func() {
					m.mu.Lock()
					defer m.mu.Unlock()
					m.items[902].attrs["display_name"] = "mc_1.example.com"
					m.items[902].attrs["names"] = []string{"mc_1.example.com"}
				},
				ExpectError: regexp.MustCompile("Cannot determine managed certificate scope")},
			{ResourceName: certificateAddress, Config: cfg, ImportState: true, ImportStateId: "42/902", ImportStatePersist: true,
				PreConfig: func() {
					m.mu.Lock()
					defer m.mu.Unlock()
					m.items[902].attrs["display_name"] = "xn--bcher-kva.example"
					m.items[902].attrs["names"] = []string{"bücher.example", "*.BÜCHER.example."}
				}},
			{Config: cfg, ConfigPlanChecks: actionCheck(plancheck.ResourceActionNoop)},
		},
	})
	m.mu.Lock()
	defer m.mu.Unlock()
	if countRequest(m.requests, "DELETE /networks/42/bedrockCertificates/902") != 1 || countRequest(m.requests, "POST /networks/42/bedrockCertificates") != 0 {
		t.Errorf("expected only the final test cleanup, got %v", m.requests)
	}
}

func TestAccMockBedrockTaintedUploadWithoutMaterial(t *testing.T) {
	m := newMockTCPShield(t)
	m.items[902] = &mockItem{collection: "/networks/42/bedrockCertificate", attrs: map[string]any{
		"type": "uploaded", "names": []string{"example.com"}, "display_name": "example.com", "status": "active",
	}}
	const cfg = `
resource "tcpshield_bedrock_certificate" "test" {
  network_id = 42
  type = "uploaded"
  upload_version = 7
}
`
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{ResourceName: certificateAddress, Config: cfg, ImportState: true, ImportStateId: "42/902/7", ImportStatePersist: true},
			{Config: cfg, Taint: []string{certificateAddress}, PlanOnly: true, ExpectError: regexp.MustCompile("Invalid Bedrock certificate upload")},
		},
	})
	m.mu.Lock()
	defer m.mu.Unlock()
	if countRequest(m.requests, "DELETE /networks/42/bedrockCertificates/902") != 1 || countRequest(m.requests, "POST /networks/42/bedrockCertificates") != 0 {
		t.Errorf("expected only the final test cleanup, got %v", m.requests)
	}
}

func TestAccMockBedrockCertificateDrift(t *testing.T) {
	m := newMockTCPShield(t)
	const cfg = `
resource "tcpshield_bedrock_certificate" "test" {
  network_id = 42
  type = "managed"
  hostname = "example.com"
}
`
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{Config: cfg, Check: resource.TestCheckResourceAttr(certificateAddress, "status", "pending_dns")},
			{Config: cfg, PreConfig: func() {
				m.mu.Lock()
				defer m.mu.Unlock()
				cert := m.items[1001].attrs
				cert["status"] = "active"
				cert["renewal_failing"] = true
				cert["last_error"] = "DNS record missing"
				cert["last_attempt_at"] = "2026-10-12T00:00:00Z"
				cert["not_after"] = "2027-01-11T00:00:00Z"
			}, ConfigPlanChecks: actionCheck(plancheck.ResourceActionNoop), Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(certificateAddress, "status", "active"),
				resource.TestCheckResourceAttr(certificateAddress, "renewal_failing", "true"),
				resource.TestCheckResourceAttr(certificateAddress, "last_error", "DNS record missing"),
				resource.TestCheckResourceAttr(certificateAddress, "last_attempt_at", "2026-10-12T00:00:00Z"),
				resource.TestCheckResourceAttr(certificateAddress, "not_after", "2027-01-11T00:00:00Z"),
			)},
			{Config: cfg, PreConfig: func() {
				m.mu.Lock()
				delete(m.items, 1001)
				m.mu.Unlock()
			}, ConfigPlanChecks: actionCheck(plancheck.ResourceActionCreate), Check: resource.TestCheckResourceAttr(certificateAddress, "id", "1002")},
		},
	})
}
