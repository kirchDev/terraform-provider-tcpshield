package provider

import (
	"maps"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func TestTunnelSignalingUpdate(t *testing.T) {
	on, off := types.BoolValue(true), types.BoolValue(false)
	null, unknown := types.BoolNull(), types.BoolUnknown()
	for _, tt := range []struct {
		name                   string
		config, planned, prior types.Bool
		wantRequest            types.Bool
		wantRefresh            bool
	}{
		{"ignored enable during rename", on, off, off, null, true},
		{"ignored disable during rename", off, on, on, null, true},
		{"enable", on, on, off, on, false},
		{"disable", off, off, on, off, false},
		{"first explicit true", on, on, null, on, false},
		{"first explicit false", off, off, null, off, false},
		{"keep explicit true without an echo", on, on, on, on, true},
		{"keep explicit false without an echo", off, off, off, off, true},
		{"remove true", null, on, on, null, true},
		{"remove false", null, off, off, null, true},
		{"never set", null, unknown, null, null, true},
		{"null plan", on, null, null, null, true},
		{"unknown plan", off, unknown, on, null, true},
		{"unknown config", unknown, off, on, null, true},
		{"unknown prior", on, on, unknown, null, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			request, refresh := tunnelSignalingUpdate(tt.config, tt.planned, tt.prior)
			if !request.Equal(tt.wantRequest) || refresh != tt.wantRefresh {
				t.Errorf("got request %s, refresh %t, want request %s, refresh %t",
					request, refresh, tt.wantRequest, tt.wantRefresh)
			}
		})
	}
}

func TestTunnelSignalingRefresh(t *testing.T) {
	on, off, null := types.BoolValue(true), types.BoolValue(false), types.BoolNull()
	for _, tt := range []struct {
		name                             string
		request, observed, current, want types.Bool
	}{
		{"unconfirmed true", on, null, null, on},
		{"unconfirmed false", off, null, null, off},
		{"no request or observation", null, null, null, null},
		{"lost observation", on, on, null, null},
		{"fresh false", null, off, off, off},
		{"panel change beats request", on, on, off, off},
		{"new observation beats unconfirmed request", off, null, on, on},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := tunnelSignalingRefresh(tt.request, tt.observed, tt.current)
			if !got.Equal(tt.want) {
				t.Errorf("got %s, want %s", got, tt.want)
			}
		})
	}
}

// Build the same three framework values that Update decodes. Only the name
// and, in the explicit-change cases, the planned signaling value change.
func tunnelUpdateRequest(t *testing.T, config, planned, prior, observed types.Bool) resource.UpdateRequest {
	t.Helper()
	s := bedrockTunnelSchema()
	m := bedrockTunnelResourceModel{
		bedrockTunnelModel: bedrockTunnelModel{
			NetworkID: types.Int64Value(4), ID: types.Int64Value(17),
			Name: types.StringValue("original"), BackendSetID: types.Int64Value(5),
			Location: types.StringValue("ANY"), ProxyProtocol: types.Int64Value(0),
			HTTPSSignaling: prior,
		},
		ObservedSignaling: observed,
	}
	state := tfsdk.State{Schema: s}
	if diags := state.Set(t.Context(), &m); diags.HasError() {
		t.Fatal(diags)
	}
	m.Name = types.StringValue("renamed")
	m.HTTPSSignaling, m.ObservedSignaling = planned, types.BoolUnknown()
	plan := tfsdk.Plan{Schema: s}
	if diags := plan.Set(t.Context(), &m); diags.HasError() {
		t.Fatal(diags)
	}
	m.ID, m.HTTPSSignaling, m.ObservedSignaling = types.Int64Null(), config, types.BoolNull()
	input := tfsdk.Plan{Schema: s}
	if diags := input.Set(t.Context(), &m); diags.HasError() {
		t.Fatal(diags)
	}
	return resource.UpdateRequest{Config: tfsdk.Config{Schema: s, Raw: input.Raw}, Plan: plan, State: state}
}

func TestBedrockTunnelUpdateFields(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		prior, other := types.BoolValue(enabled), types.BoolValue(!enabled)
		// Unspecified model values are null, including an omitted request.
		for _, tt := range []struct {
			name                      string
			config, planned, observed types.Bool
			current, request          types.Bool
			refresh                   bool
			stop                      string
		}{
			{
				name: "ignored difference", config: other, planned: prior,
				observed: prior, current: prior, refresh: true,
			},
			{
				name: "removed input", planned: prior,
				observed: prior, current: prior, refresh: true,
			},
			{
				name: "unchanged explicit", config: prior, planned: prior,
				observed: prior, current: prior, request: prior, refresh: true,
			},
			{
				name: "unconfirmed explicit", config: prior, planned: prior,
				request: prior, refresh: true,
			},
			{
				name: "planned change", config: other, planned: other,
				observed: prior, request: other,
			},
			{
				name: "change unconfirmed request", config: other, planned: other,
				request: other,
			},
			{
				name: "ignored without confirmation", config: other, planned: prior,
				refresh: true, stop: "Cannot preserve HTTPS signaling",
			},
			{
				name: "removed without confirmation", planned: prior,
				refresh: true, stop: "Cannot preserve HTTPS signaling",
			},
			{
				name: "lost observation", config: prior, planned: prior, observed: prior,
				request: prior, refresh: true, stop: "Cannot preserve HTTPS signaling",
			},
			{
				name: "panel change", config: prior, planned: prior, observed: prior,
				current: other, request: prior, refresh: true, stop: "HTTPS signaling changed",
			},
			{
				name: "ignored with panel change", config: other, planned: prior,
				observed: prior, current: other, refresh: true, stop: "HTTPS signaling changed",
			},
		} {
			t.Run(prior.String()+"/"+tt.name, func(t *testing.T) {
				req := tunnelUpdateRequest(t, tt.config, tt.planned, prior, tt.observed)
				var diags diag.Diagnostics
				u := decodeTunnelUpdate(t.Context(), req, &diags)
				if diags.HasError() || u.refresh != tt.refresh || !u.requested.Equal(tt.request) {
					t.Fatalf("refresh %t, request %s, diagnostics %v", u.refresh, u.requested, diags)
				}
				fields, sent := u.patch(tt.current, true, &diags)
				if tt.stop != "" {
					if fields != nil || !sent.IsNull() || !diags.HasError() || diags[0].Summary() != tt.stop {
						t.Fatalf("expected %q without a payload, got %v, %v", tt.stop, fields, diags)
					}
					detail := diags[0].Detail()
					if !strings.Contains(detail, "No PATCH was sent") || strings.Contains(detail, "value in state") != tt.observed.IsNull() {
						t.Errorf("unexpected recovery advice: %s", detail)
					}
					return
				}
				want := body{
					"name": "renamed", "backend_set_id": int64(5), "location": "ANY",
					"proxy_protocol": int64(0), "https_signaling": tt.planned.ValueBool(),
				}
				if len(diags) != 0 || !sent.Equal(tt.planned) || !maps.Equal(fields, want) {
					t.Fatalf("got %v, sent %s, diagnostics %v, want %v", fields, sent, diags, want)
				}
			})
		}
	}
}

func TestBedrockTunnelUpdateWithoutReportedValue(t *testing.T) {
	null := types.BoolNull()
	req := tunnelUpdateRequest(t, null, types.BoolUnknown(), null, null)
	var diags diag.Diagnostics
	u := decodeTunnelUpdate(t.Context(), req, &diags)
	if len(diags) != 0 || !u.refresh {
		t.Fatalf("expected a fresh lookup, got %v", diags)
	}
	fields, sent := u.patch(null, false, &diags)
	_, present := fields["https_signaling"]
	if fields == nil || present || !sent.IsNull() || diags.HasError() || diags.WarningsCount() != 1 {
		t.Fatalf("expected omission with a warning, got %v, %v", fields, diags)
	}
	diags = nil
	if fields, _ := u.patch(null, true, &diags); fields != nil || !diags.HasError() {
		t.Fatalf("a previous observation must block the update, got %v, %v", fields, diags)
	}
}
