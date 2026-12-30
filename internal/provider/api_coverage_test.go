package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"

	"github.com/kirchDev/terraform-provider-tcpshield/internal/client"
)

const tunnelAddr = "tcpshield_bedrock_tunnel.t"

func signalingConfig(name, arg string) string {
	return fmt.Sprintf(`
resource "tcpshield_bedrock_tunnel" "t" {
  network_id     = 4
  backend_set_id = 5
  name           = %q
  location       = "ANY"
  %s
}
data "tcpshield_bedrock_tunnel" "t" {
  network_id = 4
  id         = tcpshield_bedrock_tunnel.t.id
  depends_on = [tcpshield_bedrock_tunnel.t]
}
data "tcpshield_bedrock_tunnels" "all" {
  network_id = 4
  depends_on = [tcpshield_bedrock_tunnel.t]
}
`, name, arg)
}

func TestAccMockBedrockHTTPSSignaling(t *testing.T) {
	m := newMockTCPShield(t)
	m.omitSignalingDetail = true // The panel gets the setting from the list.
	m.items[999] = &mockItem{collection: "/networks/6/bedrockTunnel", attrs: map[string]any{"https_signaling": true}}
	cfg := signalingConfig
	const addr = tunnelAddr
	check := func(value string) resource.TestCheckFunc {
		return resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttr(addr, "https_signaling", value),
			resource.TestCheckResourceAttr(addr, "https_signaling_observed", value),
			resource.TestCheckResourceAttr("data."+addr, "https_signaling", value),
			resource.TestCheckResourceAttr("data.tcpshield_bedrock_tunnels.all", "tunnels.0.https_signaling", value))
	}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{Config: cfg("omitted", ""), Check: resource.TestCheckNoResourceAttr(addr, "https_signaling")},
			{Config: cfg("enabled", "https_signaling = true"), Check: check("true")},
			liveImport(addr, []string{"network_id"}),
			{Config: cfg("keep", ""), Check: check("true")},
			{Config: cfg("disabled", "https_signaling = false"), Check: check("false")},
			liveImport(addr, []string{"network_id"}),
			{Config: cfg("still disabled", ""), Check: check("false")},
			{PreConfig: func() {
				m.mu.Lock()
				delete(m.items, 999)
				m.mu.Unlock()
			},
				Config: strings.ReplaceAll(cfg("explicit", "https_signaling = false"), "= 4", "= 6"), Check: check("false")},
		},
	})
	m.mu.Lock()
	defer m.mu.Unlock()
	if !slices.Equal(m.signaling, []any{nil, true, true, false, false, false}) {
		t.Errorf("wrong https_signaling requests: %v", m.signaling)
	}
}

func TestAccMockBedrockUnreportedSignaling(t *testing.T) {
	for _, setting := range []string{"true", "false"} {
		t.Run(setting, func(t *testing.T) {
			m := newMockTCPShield(t)
			m.omitSignalingDetail, m.omitSignalingList = true, true
			cfg := signalingConfig("bedrock", "https_signaling = "+setting)
			rename := signalingConfig("renamed", "https_signaling = "+setting)
			noop := resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction(tunnelAddr, plancheck.ResourceActionNoop),
			}}
			check := resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(tunnelAddr, "id", "1001"),
				resource.TestCheckResourceAttr(tunnelAddr, "allocated_cname", "1001.bedrock.tcpshield.com"),
				resource.TestCheckResourceAttr(tunnelAddr, "https_signaling", setting),
				resource.TestCheckNoResourceAttr(tunnelAddr, "https_signaling_observed"),
				resource.TestCheckNoResourceAttr("data."+tunnelAddr, "https_signaling"),
				resource.TestCheckNoResourceAttr("data.tcpshield_bedrock_tunnels.all", "tunnels.0.https_signaling"),
			)
			resource.Test(t, resource.TestCase{
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
				Steps: []resource.TestStep{
					{Config: cfg, Check: check},
					{Config: cfg, Check: check, ConfigPlanChecks: noop},
					{Config: rename, Check: check, ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(tunnelAddr, plancheck.ResourceActionUpdate),
					}}},
					{Config: rename, Check: check, ConfigPlanChecks: noop},
					{Config: signalingConfig("another rename", ""), ExpectError: regexp.MustCompile("Cannot preserve HTTPS signaling")},
				},
			})
			m.mu.Lock()
			defer m.mu.Unlock()
			want := setting == "true"
			if !slices.Equal(m.signaling, []any{want, want}) || countRequest(m.requests, "PATCH /networks/4/bedrockTunnels/1001") != 1 ||
				countRequest(m.requests, "DELETE /networks/4/bedrockTunnels/1001") != 1 {
				t.Errorf("unexpected replacement or update: %v", m.requests)
			}
		})
	}
}

func TestAccMockBedrockConflictingSignaling(t *testing.T) {
	m := newMockTCPShield(t)
	m.ignoreSignaling = true
	cfg := signalingConfig("bedrock", "https_signaling = true")
	update := resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
		plancheck.ExpectResourceAction(tunnelAddr, plancheck.ResourceActionUpdate),
	}}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{Config: cfg, ExpectNonEmptyPlan: true, Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(tunnelAddr, "id", "1001"),
				resource.TestCheckResourceAttr(tunnelAddr, "https_signaling_observed", "false"),
			)},
			{Config: cfg, ConfigPlanChecks: update, ExpectError: regexp.MustCompile("HTTPS signaling was not confirmed")},
			{Config: cfg, ConfigPlanChecks: update, PreConfig: func() {
				m.mu.Lock()
				m.ignoreSignaling = false
				m.mu.Unlock()
			}, Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(tunnelAddr, "id", "1001"),
				resource.TestCheckResourceAttr(tunnelAddr, "https_signaling_observed", "true"),
			)},
		},
	})
	m.mu.Lock()
	defer m.mu.Unlock()
	if countRequest(m.requests, "POST /networks/4/bedrockTunnels") != 1 || countRequest(m.requests, "PATCH /networks/4/bedrockTunnels/1001") != 2 {
		t.Errorf("setting drift replaced the tunnel: %v", m.requests)
	}
}

type changeSignalingAfterPlan struct{ mock *mockTCPShield }

func (c changeSignalingAfterPlan) CheckPlan(_ context.Context, _ plancheck.CheckPlanRequest, _ *plancheck.CheckPlanResponse) {
	c.mock.mu.Lock()
	defer c.mock.mu.Unlock()
	c.mock.items[1001].attrs["https_signaling"] = true
}

func TestAccMockBedrockSignalingChangedInPanel(t *testing.T) {
	m := newMockTCPShield(t)
	rename := signalingConfig("renamed", "")
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{Config: signalingConfig("bedrock", "https_signaling = false")},
			{Config: rename, ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				changeSignalingAfterPlan{m},
			}}, ExpectError: regexp.MustCompile("HTTPS signaling changed")},
			{Config: rename, Check: resource.TestCheckResourceAttr(tunnelAddr, "https_signaling_observed", "true")},
			{Config: signalingConfig("again", ""), PreConfig: func() {
				m.mu.Lock()
				m.omitSignalingDetail, m.omitSignalingList = true, true
				m.mu.Unlock()
			}, ExpectError: regexp.MustCompile("Cannot preserve HTTPS signaling")},
		},
	})
	m.mu.Lock()
	defer m.mu.Unlock()
	if !slices.Equal(m.signaling, []any{false, true}) {
		t.Errorf("stale or unconfirmed signaling reached PATCH: %v", m.signaling)
	}
}

func TestAccMockBedrockImportUnreportedSignaling(t *testing.T) {
	m := newMockTCPShield(t)
	m.omitSignalingDetail, m.omitSignalingList = true, true
	m.items[101] = &mockItem{collection: "/networks/4/bedrockTunnel", attrs: map[string]any{
		"name": "bedrock", "backend_set_id": 5, "location": "ANY", "https_signaling": true,
	}}
	cfg := signalingConfig("bedrock", "")
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{Config: cfg, ResourceName: tunnelAddr, ImportState: true, ImportStateId: "4/101", ImportStatePersist: true},
			{Config: cfg, Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckNoResourceAttr(tunnelAddr, "https_signaling"),
				resource.TestCheckNoResourceAttr(tunnelAddr, "https_signaling_observed"),
			)},
		},
	})
}

func TestAccMockBedrockSignalingUpdateWithoutEcho(t *testing.T) {
	m := newMockTCPShield(t)
	m.omitSignalingDetail, m.omitSignalingList = true, true
	enabled := signalingConfig("bedrock", "https_signaling = true")
	requestOnly := resource.ComposeAggregateTestCheckFunc(
		resource.TestCheckResourceAttr(tunnelAddr, "https_signaling", "true"),
		resource.TestCheckNoResourceAttr(tunnelAddr, "https_signaling_observed"),
	)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{Config: signalingConfig("bedrock", "")},
			{Config: enabled, Check: requestOnly},
			{Config: enabled, Check: requestOnly, ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction(tunnelAddr, plancheck.ResourceActionNoop),
			}}},
			{Config: signalingConfig("renamed", ""), ExpectError: regexp.MustCompile("Cannot preserve HTTPS signaling")},
			// A later observation takes precedence over the stored request.
			{Config: enabled, PreConfig: func() {
				m.mu.Lock()
				m.items[1001].attrs["https_signaling"] = false
				m.omitSignalingList = false
				m.mu.Unlock()
			}, ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction(tunnelAddr, plancheck.ResourceActionUpdate),
			}}, Check: resource.TestCheckResourceAttr(tunnelAddr, "https_signaling_observed", "true")},
			{Config: signalingConfig("renamed", ""), Check: resource.TestCheckResourceAttr(tunnelAddr, "https_signaling_observed", "true")},
		},
	})
	m.mu.Lock()
	defer m.mu.Unlock()
	if !slices.Equal(m.signaling, []any{nil, true, true, true}) {
		t.Errorf("unexpected writes after a missing echo: %v", m.signaling)
	}
}

func TestAccMockBedrockSignalingDisappearsAfterPatch(t *testing.T) {
	m := newMockTCPShield(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			m.mu.Lock()
			m.omitSignalingDetail, m.omitSignalingList = true, true
			m.mu.Unlock()
		}
		m.ServeHTTP(w, r)
	}))
	defer srv.Close()
	t.Setenv("TCPSHIELD_ENDPOINT", srv.URL)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{Config: signalingConfig("bedrock", "https_signaling = true")},
			{Config: signalingConfig("rename", ""), ExpectError: regexp.MustCompile(signalingUnconfirmed)},
			{Config: signalingConfig("another rename", ""), ExpectError: regexp.MustCompile("Cannot preserve HTTPS signaling")},
		},
	})
	m.mu.Lock()
	defer m.mu.Unlock()
	if !slices.Equal(m.signaling, []any{true, true}) {
		t.Errorf("unconfirmed implicit setting was repeated: %v", m.signaling)
	}
}

func TestBedrockSignalingByID(t *testing.T) {
	for _, tt := range []struct {
		name, detail, list string
		want               types.Bool
		wantErr            bool
	}{
		{"detail wins", "false", "", types.BoolValue(false), false},
		{"other id first", "null", `[{"id":7,"https_signaling":false},{"id":42,"https_signaling":true}]`, types.BoolValue(true), false},
		{"unrecognized extension", `"disabled"`, `[{"id":42,"https_signaling":0}]`, types.BoolNull(), false},
		{"only another tunnel", "", `[{"id":7,"https_signaling":true}]`, types.BoolNull(), true},
		{"duplicate id", "", `[{"id":42,"https_signaling":true},{"id":42,"https_signaling":false}]`, types.BoolNull(), true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/networks/4/bedrockTunnels" || tt.list == "" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(404)
					return
				}
				_, _ = fmt.Fprint(w, tt.list)
			}))
			defer srv.Close()
			tunnel := apiBedrockTunnel{ID: 42, HTTPSSignaling: json.RawMessage(tt.detail)}
			err := tunnel.resolveSignaling(t.Context(), client.New(srv.URL, "test", "test"), 4)
			if (err != nil) != tt.wantErr || !tunnel.signaling().Equal(tt.want) {
				t.Errorf("unexpected observation: %v, %v", tunnel.signaling(), err)
			}
		})
	}
}

func TestAccMockFirewallLookups(t *testing.T) {
	m := newMockTCPShield(t)
	const cfg = `
resource "tcpshield_firewall_rule" "ip" {
  network_id = 9
  cidr = "203.0.113.1/32"
  whitelist = true
}
resource "tcpshield_asn_firewall_rule" "asn" {
  network_id = 9
  asn = 64496
}
resource "tcpshield_country_firewall_rule" "country" {
  network_id = 9
  country_id = 1
}
data "tcpshield_firewall_rule" "ip" {
  network_id = 9
  id = tcpshield_firewall_rule.ip.id
}
data "tcpshield_asn_firewall_rule" "asn" {
  network_id = 9
  id = tcpshield_asn_firewall_rule.asn.id
}
data "tcpshield_country_firewall_rule" "country" {
  network_id = 9
  id = tcpshield_country_firewall_rule.country.id
}
`
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{Config: cfg, Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("data.tcpshield_firewall_rule.ip", "cidr", "203.0.113.1/32"),
				resource.TestCheckResourceAttr("data.tcpshield_firewall_rule.ip", "whitelist", "true"),
				resource.TestCheckResourceAttr("data.tcpshield_asn_firewall_rule.asn", "asn", "64496"),
				resource.TestCheckResourceAttr("data.tcpshield_asn_firewall_rule.asn", "whitelist", "false"),
				resource.TestCheckResourceAttr("data.tcpshield_country_firewall_rule.country", "country_code", "AD"),
				resource.TestCheckResourceAttr("data.tcpshield_country_firewall_rule.country", "country_name", "Andorra"),
				resource.TestCheckResourceAttrPair("data.tcpshield_country_firewall_rule.country", "updated_at", "tcpshield_country_firewall_rule.country", "updated_at"),
			)},
			{Config: cfg + `
data "tcpshield_firewall_rule" "other" {
  network_id = 10
  id = tcpshield_firewall_rule.ip.id
}
`, ExpectError: regexp.MustCompile("Firewall entry not found")},
		},
	})
	m.mu.Lock()
	defer m.mu.Unlock()
	if !slices.Contains(m.requests, "GET /networks/10/firewall") {
		t.Error("firewall lookup did not use the requested network's list")
	}
}

func TestAccMockSentryRuleFilterChange(t *testing.T) {
	newMockTCPShield(t)
	cfg := func(end, filter int) string {
		return fmt.Sprintf(`
resource "tcpshield_sentry_tunnel_firewall_rule" "r" {
  tunnel_id = 19
  start_port = 25565
  end_port = %d
  filter_id = %d
  is_active = false
}
data "tcpshield_sentry_tunnel_firewall_rule" "r" {
  id = tcpshield_sentry_tunnel_firewall_rule.r.id
  depends_on = [tcpshield_sentry_tunnel_firewall_rule.r]
}
data "tcpshield_sentry_tunnel_firewall_rules" "all" {
  tunnel_id = 19
  depends_on = [tcpshield_sentry_tunnel_firewall_rule.r]
}
`, end, filter)
	}
	const addr = "tcpshield_sentry_tunnel_firewall_rule.r"
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			{Config: cfg(25564, 9), ExpectError: regexp.MustCompile("Invalid port range")},
			{Config: cfg(25565, 9), Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("data."+addr, "internal_name", "mc"),
				resource.TestCheckResourceAttr("data."+addr, "is_active", "false"),
				resource.TestCheckResourceAttr("data."+addr, "filter_id", "9"),
			)},
			{Config: cfg(25566, 10), Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(addr, "human_name", "TCP Generic"),
				resource.TestCheckResourceAttr("data."+addr, "internal_name", "tcp"),
				resource.TestCheckResourceAttr("data."+addr, "end_port", "25566"),
				resource.TestCheckResourceAttr("data."+addr, "updated_at", "2026-10-12T00:00:00Z"),
				resource.TestCheckResourceAttr("data.tcpshield_sentry_tunnel_firewall_rules.all", "rules.0.human_name", "TCP Generic"),
			)},
			liveImport(addr, []string{"tunnel_id"}),
		},
	})
}

func TestDomainCheckDoesNotHidePermissionFailures(t *testing.T) {
	for _, msg := range []string{"Failed to verify domain.", "Permission denied", "Invalid API key"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": msg})
		}))
		d := dataSourceBase{client: client.New(srv.URL, "test", "test")}
		ok, response, err := checkCall(t.Context(), &d, http.MethodPost, "/networks/1/domains/preverify", body{"domain_name": "example.org"})
		srv.Close()
		if ok || (err == nil) != (msg == "Failed to verify domain.") || (err != nil) != response.IsNull() {
			t.Errorf("%q: got %v, %v, %v", msg, ok, response, err)
		}
	}
}

func TestAnalyticsPreserveJSONAndKnownFields(t *testing.T) {
	for _, metric := range []string{"uniqueUsers", "mitigatedCount", "bounceRate"} {
		m := analyticsModel{Metric: types.StringValue(metric)}
		m.fill(json.RawMessage(`{"value":9007199254740993}`))
		if m.JSON.ValueString() != `{"value":9007199254740993}` || m.Value.ValueBigFloat().Text('f', 0) != "9007199254740993" {
			t.Error("count lost precision")
		}
		m.fill(json.RawMessage(`{"value":0}`))
		if m.Value.IsNull() || m.Value.ValueBigFloat().Sign() != 0 {
			t.Error("lost zero result")
		}
		m.fill(json.RawMessage(`{"unexpected":true}`))
		if !m.Value.IsNull() || m.JSON.ValueString() != `{"unexpected":true}` {
			t.Error("unfamiliar shape should keep only json")
		}
	}
	m := analyticsModel{Metric: types.StringValue("topDomains")}
	for _, raw := range []string{`{"key":"example.org","value":12}`, `[{"key":"example.org","value":12}]`} {
		m.fill(json.RawMessage(raw))
		if m.JSON.ValueString() != raw || len(m.TopDomains) != 1 || m.TopDomains[0].Key.ValueString() != "example.org" || m.TopDomains[0].Value.ValueBigFloat().Text('f', 0) != "12" {
			t.Errorf("missing topDomains fields for %s", raw)
		}
	}
	m.fill(json.RawMessage("[]"))
	if m.TopDomains == nil || len(m.TopDomains) != 0 {
		t.Error("empty list should stay empty")
	}
	m.fill(json.RawMessage(`{"unrecognized":true}`))
	if m.TopDomains != nil {
		t.Error("unexpected topDomains result for unknown shape")
	}
	var tunnel sentryTunnelAnalyticsModel
	tunnel.fill(json.RawMessage(`[{"ingress":[{"value":0.25,"time":"2026-10-11T00:00:00Z"}],"egress":[],"max":0.25}]`))
	if len(tunnel.Ingress) != 1 || tunnel.Egress == nil || len(tunnel.Egress) != 0 || tunnel.Max.ValueBigFloat().Text('f', 2) != "0.25" {
		t.Error("missing Sentry analytics fields")
	}
	tunnel.fill(json.RawMessage(`{"unexpected":[] }`))
	if !tunnel.Max.IsNull() || tunnel.Ingress != nil || tunnel.Egress != nil || tunnel.JSON.ValueString() != `{"unexpected":[]}` {
		t.Error("missing fallback JSON")
	}
}

func TestSentryUserAndCounterValues(t *testing.T) {
	var diags diag.Diagnostics
	yes, no := true, false
	users := tunnelUsers([]apiTunnelUser{{Verified: &yes}, {Verified: &no}, {}}, &diags)
	if diags.HasError() {
		t.Fatal(diags)
	}
	for i, want := range []types.Bool{types.BoolValue(true), types.BoolValue(false), types.BoolNull()} {
		got := users.Elements()[i].(types.Object).Attributes()["verified"]
		if !got.Equal(want) {
			t.Errorf("verified[%d]=%v, want %v", i, got, want)
		}
	}
	if got := counter(math.MaxUint64).ValueBigFloat().Text('f', 0); got != "18446744073709551615" {
		t.Errorf("max counter rounded to %s", got)
	}
}
