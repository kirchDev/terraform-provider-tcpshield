package provider

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"

	"github.com/kirchDev/terraform-provider-tcpshield/internal/client"
)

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
