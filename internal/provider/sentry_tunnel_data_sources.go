package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/kirchDev/terraform-provider-tcpshield/internal/client"
)

func tunnelAddressDSAttr() schema.ListNestedAttribute {
	return dsList("Addresses allocated to the tunnel.", map[string]schema.Attribute{
		"ip_address_public":       dsStr("Public IP clients connect to."),
		"ip_address_private":      dsStr("Private tunnel IP on TCPShield's side."),
		"peer_ip_address_private": dsStr("Private tunnel IP of the origin."),
		"location":                dsStr("Location of the address."),
	})
}

func tunnelUserDSAttr() schema.ListNestedAttribute {
	return dsList("Users and permission ids associated with the tunnel.", map[string]schema.Attribute{
		"tunnel_id":     dsInt("Associated tunnel id."),
		"user_id":       dsInt("User id."),
		"permission_id": dsInt("Permission id."),
		"verified":      dsBool("Verification status, or null when unavailable."),
	})
}

func sentryTunnelDSAttrs() map[string]schema.Attribute {
	return map[string]schema.Attribute{
		"id":                         dsInt("Numeric tunnel id."),
		"name":                       dsStr("Tunnel name."),
		"endpoint_peer":              dsStr("Public address of the origin's tunnel endpoint."),
		"bind_port":                  dsInt("Port the tunnel binds on TCPShield's side."),
		"location":                   dsStr("Location key."),
		"endpoint_public_key":        dsStr("Public key of the origin's endpoint."),
		"endpoint_private_key":       dsSensitiveStr("Private key generated for the origin's endpoint."),
		"tunnel_addresses":           tunnelAddressDSAttr(),
		"tunnel_users":               tunnelUserDSAttr(),
		"current_bandwidth_usage":    dsNumber("Current bandwidth usage in bytes."),
		"month_bandwidth_usage":      dsNumber("Bandwidth used this month in bytes."),
		"cumulative_bandwidth_usage": dsNumber("Total bandwidth used in bytes."),
		"ingress":                    dsNumber("Ingress in bytes."),
		"egress":                     dsNumber("Egress in bytes."),
		"created_at":                 dsStr("Creation timestamp."),
		"updated_at":                 dsStr("Last update timestamp, when available."),
	}
}

// Keep changing usage counters on data sources. TCPShield uses the full
// unsigned 64-bit range, which is representable by Terraform's number type.
type sentryTunnelDSModel struct {
	sentryTunnelModel
	CurrentBandwidthUsage    types.Number `tfsdk:"current_bandwidth_usage"`
	MonthBandwidthUsage      types.Number `tfsdk:"month_bandwidth_usage"`
	CumulativeBandwidthUsage types.Number `tfsdk:"cumulative_bandwidth_usage"`
	Ingress                  types.Number `tfsdk:"ingress"`
	Egress                   types.Number `tfsdk:"egress"`
}

func counter(n uint64) types.Number { return types.NumberValue(new(big.Float).SetUint64(n)) }

func (m *sentryTunnelDSModel) fill(t apiSentryTunnel, diags *diagsT) {
	m.sentryTunnelModel.fill(t, diags)
	m.CurrentBandwidthUsage = counter(t.CurrentBandwidthUsage)
	m.MonthBandwidthUsage = counter(t.MonthBandwidthUsage)
	m.CumulativeBandwidthUsage = counter(t.CumulativeBandwidthUsage)
	m.Ingress = counter(t.Ingress)
	m.Egress = counter(t.Egress)
}

// NewSentryTunnelDataSource reads one Sentry tunnel, usage counters included.
func NewSentryTunnelDataSource() datasource.DataSource { return &sentryTunnelDataSource{} }

type sentryTunnelDataSource struct{ dataSourceBase }

func (d *sentryTunnelDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_sentry_tunnel"
}

func (d *sentryTunnelDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Reads a single Sentry tunnel, including its bandwidth counters.",
		Attributes:          with(sentryTunnelDSAttrs(), map[string]schema.Attribute{"id": dsRequiredInt("Numeric tunnel id.")}),
	}
}

func (d *sentryTunnelDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var cfg sentryTunnelDSModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	t, err := readSentryTunnel(ctx, d.client, cfg.ID.ValueInt64())
	if err != nil {
		resp.Diagnostics.AddError("Error reading Sentry tunnel", err.Error())
		return
	}
	cfg.fill(t, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &cfg)...)
}

// NewSentryTunnelsDataSource lists every Sentry tunnel on the account.
func NewSentryTunnelsDataSource() datasource.DataSource { return &sentryTunnelsDataSource{} }

type sentryTunnelsDataSource struct{ dataSourceBase }

type sentryTunnelsModel struct {
	Tunnels []sentryTunnelDSModel `tfsdk:"tunnels"`
}

func (d *sentryTunnelsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_sentry_tunnels"
}

func (d *sentryTunnelsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Lists every Sentry tunnel on the account.",
		Attributes:          map[string]schema.Attribute{"tunnels": dsList("The tunnels.", sentryTunnelDSAttrs())},
	}
}

func (d *sentryTunnelsDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	var list []apiSentryTunnel
	if err := d.client.Get(ctx, "/tunnels", &list); err != nil {
		resp.Diagnostics.AddError("Error listing Sentry tunnels", err.Error())
		return
	}
	out := sentryTunnelsModel{Tunnels: make([]sentryTunnelDSModel, len(list))}
	for i, t := range list {
		out.Tunnels[i].fill(t, &resp.Diagnostics)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &out)...)
}

// NewSentryTunnelLocationsDataSource lists the Sentry tunnel locations.
func NewSentryTunnelLocationsDataSource() datasource.DataSource {
	return &sentryTunnelLocationsDataSource{}
}

type sentryTunnelLocationsDataSource struct{ dataSourceBase }

type sentryTunnelLocationsModel struct {
	Locations types.Map  `tfsdk:"locations"`
	Keys      types.List `tfsdk:"keys"`
}

func (d *sentryTunnelLocationsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_sentry_tunnel_locations"
}

func (d *sentryTunnelLocationsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Lists the locations a Sentry tunnel can be placed in.",
		Attributes: map[string]schema.Attribute{
			"locations": schema.MapAttribute{
				MarkdownDescription: "Location key → display name, e.g. `ANY = \"Anycast\"`.",
				Computed:            true,
				ElementType:         types.StringType,
			},
			"keys": dsStrList("The location keys, sorted."),
		},
	}
}

func (d *sentryTunnelLocationsDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m map[string]string
	raw, err := d.client.Do(ctx, http.MethodGet, "/tunnels/locations", nil)
	if err == nil {
		err = decodeLocations(raw, &m)
	}
	if err != nil {
		resp.Diagnostics.AddError("Error listing Sentry tunnel locations", err.Error())
		return
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	locs, diags := types.MapValueFrom(ctx, types.StringType, m)
	resp.Diagnostics.Append(diags...)
	out := sentryTunnelLocationsModel{Locations: locs, Keys: stringList(keys)}
	resp.Diagnostics.Append(resp.State.Set(ctx, &out)...)
}

// decodeLocations accepts the live shape (an object) and the documented one (an
// array of such objects), merging the latter.
func decodeLocations(raw json.RawMessage, out *map[string]string) error {
	*out = map[string]string{}
	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "[") {
		var list []map[string]string
		if err := json.Unmarshal(raw, &list); err != nil {
			return err
		}
		for _, m := range list {
			for k, v := range m {
				(*out)[k] = v
			}
		}
		return nil
	}
	return json.Unmarshal(raw, out)
}

// NewSentryTunnelBindPortDataSource asks TCPShield for a free bind port.
func NewSentryTunnelBindPortDataSource() datasource.DataSource {
	return &sentryTunnelBindPortDataSource{}
}

type sentryTunnelBindPortDataSource struct{ dataSourceBase }

type sentryTunnelBindPortModel struct {
	Port types.Int64 `tfsdk:"port"`
}

func (d *sentryTunnelBindPortDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_sentry_tunnel_bind_port"
}

func (d *sentryTunnelBindPortDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Asks TCPShield for a free Sentry tunnel bind port. The answer changes on every read, so feeding it " +
			"straight into `tcpshield_sentry_tunnel.bind_port` needs `lifecycle { ignore_changes = [bind_port] }` — " +
			"otherwise every plan proposes a new port.",
		Attributes: map[string]schema.Attribute{"port": dsInt("A currently free bind port.")},
	}
}

func (d *sentryTunnelBindPortDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	raw, err := d.client.Do(ctx, http.MethodGet, "/tunnels/getBindPort", nil)
	if err != nil {
		resp.Diagnostics.AddError("Error fetching bind port", err.Error())
		return
	}
	port, err := strconv.ParseInt(strings.Trim(strings.TrimSpace(string(raw)), `"`), 10, 64)
	if err != nil {
		resp.Diagnostics.AddError("Unexpected bind port response", fmt.Sprintf("%q is not a port: %v", raw, err))
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &sentryTunnelBindPortModel{Port: types.Int64Value(port)})...)
}

// NewSentryTunnelSetupScriptDataSource returns the install script of a tunnel.
func NewSentryTunnelSetupScriptDataSource() datasource.DataSource {
	return &sentryTunnelSetupScriptDataSource{}
}

type sentryTunnelSetupScriptDataSource struct{ dataSourceBase }

type sentryTunnelSetupScriptModel struct {
	TunnelID types.Int64  `tfsdk:"tunnel_id"`
	Script   types.String `tfsdk:"script"`
}

func (d *sentryTunnelSetupScriptDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_sentry_tunnel_setup_script"
}

func (d *sentryTunnelSetupScriptDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "The shell script that installs a Sentry tunnel's endpoint on the origin — e.g. for cloud-init `user_data`. " +
			"It can contain private material. The script is marked sensitive and stored in state.",
		Attributes: map[string]schema.Attribute{
			"tunnel_id": dsRequiredInt("Sentry tunnel id."),
			"script":    dsSensitiveStr("The setup script."),
		},
	}
}

func (d *sentryTunnelSetupScriptDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var cfg sentryTunnelSetupScriptModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	raw, err := d.client.Do(ctx, http.MethodGet, fmt.Sprintf("/tunnels/%d/setupScript", cfg.TunnelID.ValueInt64()), nil)
	if err != nil {
		resp.Diagnostics.AddError("Error fetching setup script", err.Error())
		return
	}
	cfg.Script = types.StringValue(setupScript(raw))
	resp.Diagnostics.Append(resp.State.Set(ctx, &cfg)...)
}

// setupScript unwraps {"data": "<script>"} (also inside a one-element array);
// anything else is taken as the script itself.
func setupScript(raw json.RawMessage) string {
	var wrapped struct {
		Data string `json:"data"`
	}
	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "[") {
		var list []json.RawMessage
		if json.Unmarshal(raw, &list) == nil && len(list) == 1 {
			raw = list[0]
		}
	}
	if json.Unmarshal(raw, &wrapped) == nil && wrapped.Data != "" {
		return wrapped.Data
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	return trimmed
}

// NewSentryTunnelAnalyticsDataSource reads a tunnel's bandwidth time series.
func NewSentryTunnelAnalyticsDataSource() datasource.DataSource {
	return &sentryTunnelAnalyticsDataSource{}
}

type sentryTunnelAnalyticsDataSource struct{ dataSourceBase }

type sentryTunnelAnalyticsModel struct {
	TunnelID types.Int64        `tfsdk:"tunnel_id"`
	JSON     types.String       `tfsdk:"json"`
	Ingress  []sentryPointModel `tfsdk:"ingress"`
	Egress   []sentryPointModel `tfsdk:"egress"`
	Max      types.Number       `tfsdk:"max"`
}

type sentryPointModel struct {
	Time  types.String `tfsdk:"time"`
	Value types.Number `tfsdk:"value"`
}

type apiSentryPoint struct {
	Time  *string     `json:"time"`
	Value json.Number `json:"value"`
}

func sentryPoints(in []apiSentryPoint) []sentryPointModel {
	if in == nil {
		return nil
	}
	out := make([]sentryPointModel, len(in))
	for i, p := range in {
		out[i] = sentryPointModel{Time: types.StringPointerValue(p.Time), Value: metricNumber(p.Value)}
	}
	return out
}

func sentryPointList(desc string) schema.ListNestedAttribute {
	return dsList(desc, map[string]schema.Attribute{
		"time":  dsStr("Timestamp of the sample."),
		"value": dsNumber("Recorded bandwidth value."),
	})
}

func (d *sentryTunnelAnalyticsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_sentry_tunnel_analytics"
}

func (d *sentryTunnelAnalyticsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Reads a Sentry tunnel's ingress/egress time series.",
		Attributes: map[string]schema.Attribute{
			"tunnel_id": dsRequiredInt("Sentry tunnel id."),
			"json":      dsStr("Complete analytics response as normalised JSON."),
			"ingress":   sentryPointList("Inbound bandwidth samples, when available."),
			"egress":    sentryPointList("Outbound bandwidth samples, when available."),
			"max":       dsNumber("Maximum recorded value, when available."),
		},
	}
}

func (d *sentryTunnelAnalyticsDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var cfg sentryTunnelAnalyticsModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	raw, err := d.client.Do(ctx, http.MethodGet, fmt.Sprintf("/tunnels/%d/analytics", cfg.TunnelID.ValueInt64()), nil)
	if err != nil {
		resp.Diagnostics.AddError("Error reading Sentry tunnel analytics", err.Error())
		return
	}
	cfg.fill(raw)
	resp.Diagnostics.Append(resp.State.Set(ctx, &cfg)...)
}

func (m *sentryTunnelAnalyticsModel) fill(raw json.RawMessage) {
	m.JSON = jsonValue(raw)
	m.Ingress, m.Egress, m.Max = nil, nil, types.NumberNull()
	var result struct {
		Ingress []apiSentryPoint `json:"ingress"`
		Egress  []apiSentryPoint `json:"egress"`
		Max     json.Number      `json:"max"`
	}
	if client.DecodeOne(raw, &result) == nil {
		m.Ingress = sentryPoints(result.Ingress)
		m.Egress = sentryPoints(result.Egress)
		m.Max = metricNumber(result.Max)
	}
}

// NewSentryTunnelFiltersDataSource lists the protocol filters a Sentry tunnel
// firewall rule can use.
func NewSentryTunnelFiltersDataSource() datasource.DataSource {
	return &sentryTunnelFiltersDataSource{}
}

type sentryTunnelFiltersDataSource struct{ dataSourceBase }

func sentryRuleDSAttrs() map[string]schema.Attribute {
	return map[string]schema.Attribute{
		"id":            dsInt("Numeric rule id."),
		"start_port":    dsInt("First port of the range, when present."),
		"end_port":      dsInt("Last port of the range, when present."),
		"filter_id":     dsInt("Protocol filter id, when present."),
		"is_active":     dsBool("Whether the rule is active, when present."),
		"internal_name": dsStr("Internal name of the filter."),
		"human_name":    dsStr("Display name of the filter."),
		"created_at":    dsStr("Creation timestamp."),
		"updated_at":    dsStr("Last update timestamp, when available."),
	}
}

type sentryTunnelFiltersModel struct {
	Filters []sentryFirewallRuleDetails `tfsdk:"filters"`
}

func (d *sentryTunnelFiltersDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_sentry_tunnel_filters"
}

func (d *sentryTunnelFiltersDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Lists the protocol filters available to Sentry tunnel firewall rules (Minecraft Java, FiveM, TCP Generic, …).",
		Attributes: map[string]schema.Attribute{
			"filters": dsList("The filters. The API can omit rule-specific fields in this catalog.", with(sentryRuleDSAttrs(), map[string]schema.Attribute{
				"id": dsInt("Filter id, for `tcpshield_sentry_tunnel_firewall_rule.filter_id`."),
			})),
		},
	}
}

func (d *sentryTunnelFiltersDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	var list []apiSentryFirewallRule
	if err := d.client.Get(ctx, "/tunnelFilters", &list); err != nil {
		resp.Diagnostics.AddError("Error listing Sentry tunnel filters", err.Error())
		return
	}
	out := sentryTunnelFiltersModel{Filters: make([]sentryFirewallRuleDetails, len(list))}
	for i, f := range list {
		out.Filters[i].fill(f)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &out)...)
}

// NewSentryTunnelFirewallRuleDataSource reads an individual rule by its global id.
func NewSentryTunnelFirewallRuleDataSource() datasource.DataSource {
	return &sentryTunnelFirewallRuleDataSource{}
}

type sentryTunnelFirewallRuleDataSource struct{ dataSourceBase }

func (d *sentryTunnelFirewallRuleDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_sentry_tunnel_firewall_rule"
}

func (d *sentryTunnelFirewallRuleDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Reads one Sentry tunnel firewall rule by rule id. The individual endpoint does not return the parent tunnel id.",
		Attributes: with(sentryRuleDSAttrs(), map[string]schema.Attribute{
			"id": dsPositiveID("Firewall rule id. This differs from the protocol filter id."),
		}),
	}
}

func (d *sentryTunnelFirewallRuleDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var cfg sentryFirewallRuleDetails
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	f, err := readSentryFirewallRule(ctx, d.client, cfg.ID.ValueInt64())
	if err != nil {
		resp.Diagnostics.AddError("Error reading Sentry tunnel firewall rule", err.Error())
		return
	}
	cfg.fill(f)
	resp.Diagnostics.Append(resp.State.Set(ctx, &cfg)...)
}

// NewSentryTunnelFirewallRulesDataSource lists the firewall rules of a tunnel.
func NewSentryTunnelFirewallRulesDataSource() datasource.DataSource {
	return &sentryTunnelFirewallRulesDataSource{}
}

type sentryTunnelFirewallRulesDataSource struct{ dataSourceBase }

type sentryTunnelFirewallRulesModel struct {
	TunnelID types.Int64               `tfsdk:"tunnel_id"`
	Rules    []sentryFirewallRuleModel `tfsdk:"rules"`
}

func (d *sentryTunnelFirewallRulesDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_sentry_tunnel_firewall_rules"
}

func (d *sentryTunnelFirewallRulesDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Lists the firewall rules of a Sentry tunnel.",
		Attributes: map[string]schema.Attribute{
			"tunnel_id": dsRequiredInt("Sentry tunnel id."),
			"rules": dsList("The rules.", with(sentryRuleDSAttrs(), map[string]schema.Attribute{
				"tunnel_id": dsInt("Sentry tunnel id."),
			})),
		},
	}
}

func (d *sentryTunnelFirewallRulesDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var cfg sentryTunnelFirewallRulesModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	tunnelID := cfg.TunnelID.ValueInt64()
	var list []apiSentryFirewallRule
	if err := d.client.Get(ctx, fmt.Sprintf("/tunnel/%d/tunnelFirewalls", tunnelID), &list); err != nil {
		resp.Diagnostics.AddError("Error listing Sentry tunnel firewall rules", err.Error())
		return
	}
	cfg.Rules = make([]sentryFirewallRuleModel, len(list))
	for i, f := range list {
		cfg.Rules[i].fill(tunnelID, f)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &cfg)...)
}
