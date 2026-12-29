package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/kirchDev/terraform-provider-tcpshield/internal/client"
)

// The data sources in this file wrap the API's check-style endpoints: calls
// that answer a question rather than return an entity. All keep the raw
// response as normalised JSON alongside any documented fields.

// checkCall runs a verification call. A failed verification is an answer, not
// an error — the API reports it as 403 {"error": "Failed to verify domain."} —
// other 403 responses must surface as permission or plan errors.
func checkCall(ctx context.Context, d *dataSourceBase, method, path string, b any) (ok bool, response types.String, err error) {
	raw, err := d.client.Do(ctx, method, path, b)
	var apiErr *client.APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusForbidden &&
		strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(apiErr.Message), "."), "Failed to verify domain") {
		out, _ := json.Marshal(map[string]string{"error": apiErr.Message})
		return false, types.StringValue(string(out)), nil
	}
	if err != nil {
		return false, types.StringNull(), err
	}
	return true, jsonValue(raw), nil
}

// NewDomainPreverifyDataSource wraps POST /networks/{id}/domains/preverify.
func NewDomainPreverifyDataSource() datasource.DataSource { return &domainPreverifyDataSource{} }

type domainPreverifyDataSource struct{ dataSourceBase }

type domainPreverifyModel struct {
	NetworkID    types.Int64  `tfsdk:"network_id"`
	DomainName   types.String `tfsdk:"domain_name"`
	Verified     types.Bool   `tfsdk:"verified"`
	ResponseJSON types.String `tfsdk:"response_json"`
}

func (d *domainPreverifyDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_domain_preverify"
}

func (d *domainPreverifyDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Asks TCPShield whether a domain's DNS already verifies **before** the domain is added to a network. " +
			"Changes nothing; the answer is returned as raw JSON.",
		Attributes: map[string]schema.Attribute{
			"network_id":    dsRequiredInt("Network the domain would be added to."),
			"domain_name":   schema.StringAttribute{MarkdownDescription: "Domain to check.", Required: true},
			"verified":      dsBool("Whether the domain's DNS verifies."),
			"response_json": dsStr("The API's answer, as normalised JSON (`{\"error\": …}` when it does not verify)."),
		},
	}
}

func (d *domainPreverifyDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var cfg domainPreverifyModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	ok, response, err := checkCall(ctx, &d.dataSourceBase, http.MethodPost,
		networkPath(cfg.NetworkID.ValueInt64(), "/domains/preverify"), body{"domain_name": cfg.DomainName.ValueString()})
	if err != nil {
		resp.Diagnostics.AddError("Error pre-verifying domain", err.Error())
		return
	}
	cfg.Verified, cfg.ResponseJSON = types.BoolValue(ok), response
	resp.Diagnostics.Append(resp.State.Set(ctx, &cfg)...)
}

// NewDomainVerificationDataSource wraps GET /networks/{id}/domains/{id}/verify.
func NewDomainVerificationDataSource() datasource.DataSource {
	return &domainVerificationDataSource{}
}

type domainVerificationDataSource struct{ dataSourceBase }

type domainVerificationModel struct {
	NetworkID    types.Int64  `tfsdk:"network_id"`
	DomainID     types.Int64  `tfsdk:"domain_id"`
	Verified     types.Bool   `tfsdk:"verified"`
	ResponseJSON types.String `tfsdk:"response_json"`
}

func (d *domainVerificationDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_domain_verification"
}

func (d *domainVerificationDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Triggers TCPShield's DNS verification check for a domain that is already attached, and reports the outcome. " +
			"Useful after the CNAME/TXT records are in place, instead of waiting for the periodic check.",
		Attributes: map[string]schema.Attribute{
			"network_id":    dsRequiredInt("Network the domain belongs to."),
			"domain_id":     dsRequiredInt("Domain to verify."),
			"verified":      dsBool("The domain's `verified` flag, read back after the check."),
			"response_json": dsStr("The verify call's answer, as normalised JSON (`{\"error\": …}` when it does not verify)."),
		},
	}
}

func (d *domainVerificationDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var cfg domainVerificationModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	networkID, domainID := cfg.NetworkID.ValueInt64(), cfg.DomainID.ValueInt64()
	_, response, err := checkCall(ctx, &d.dataSourceBase, http.MethodGet,
		networkPath(networkID, fmt.Sprintf("/domains/%d/verify", domainID)), nil)
	if err != nil {
		resp.Diagnostics.AddError("Error verifying domain", err.Error())
		return
	}
	cfg.ResponseJSON = response
	dom, err := readDomain(ctx, d.client, networkID, domainID)
	if err != nil {
		resp.Diagnostics.AddError("Error reading domain after verification", err.Error())
		return
	}
	cfg.Verified = types.BoolValue(dom.Verified)
	resp.Diagnostics.Append(resp.State.Set(ctx, &cfg)...)
}

// analyticsMetrics are the /networks/{id}/analytics/{metric} endpoints.
var analyticsMetrics = []string{"bounceRate", "topDomains", "uniqueUsers", "retention", "mitigatedCount", "mcVersionBreakdown"}

// NewAnalyticsDataSource wraps the network analytics endpoints.
func NewAnalyticsDataSource() datasource.DataSource { return &analyticsDataSource{} }

type analyticsDataSource struct{ dataSourceBase }

type topDomainModel struct {
	Key   types.String `tfsdk:"key"`
	Value types.Number `tfsdk:"value"`
}

type analyticsModel struct {
	NetworkID  types.Int64      `tfsdk:"network_id"`
	Metric     types.String     `tfsdk:"metric"`
	JSON       types.String     `tfsdk:"json"`
	Value      types.Number     `tfsdk:"value"`
	TopDomains []topDomainModel `tfsdk:"top_domains"`
}

func (d *analyticsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_analytics"
}

func (d *analyticsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Reads one analytics metric of a network. Needs advanced analytics (Premium or Enterprise) — " +
			"without it the API answers `403 You do not have analytics access enabled.` The response shapes are not yet verified against the live API.",
		Attributes: map[string]schema.Attribute{
			"network_id": dsRequiredInt("Network to read analytics for."),
			"metric": schema.StringAttribute{
				MarkdownDescription: "One of `bounceRate`, `topDomains`, `uniqueUsers`, `retention`, `mitigatedCount`, `mcVersionBreakdown`.",
				Required:            true,
				Validators:          []validator.String{stringvalidator.OneOf(analyticsMetrics...)},
			},
			"json":  dsStr("The complete metric as normalised JSON. Use `jsondecode()` for responses without a documented shape."),
			"value": dsNumber("The numeric result for `bounceRate`, `uniqueUsers` and `mitigatedCount` when available."),
			"top_domains": dsList("Ranked results for `topDomains` when available.", map[string]schema.Attribute{
				"key":   dsStr("Domain name."),
				"value": dsNumber("Reported count."),
			}),
		},
	}
}

func (d *analyticsDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var cfg analyticsModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	raw, err := d.client.Do(ctx, http.MethodGet, networkPath(cfg.NetworkID.ValueInt64(), "/analytics/"+cfg.Metric.ValueString()), nil)
	if err != nil {
		resp.Diagnostics.AddError("Error reading analytics", err.Error())
		return
	}
	cfg.fill(raw)
	resp.Diagnostics.Append(resp.State.Set(ctx, &cfg)...)
}

// Preserve full-precision counts and retain JSON access when TCPShield sends
// an unfamiliar metric shape. A missing result must not turn into zero.
func metricNumber(n json.Number) types.Number {
	f, _, err := big.ParseFloat(n.String(), 10, 512, big.ToNearestEven)
	if err != nil || f.IsInf() {
		return types.NumberNull()
	}
	return types.NumberValue(f)
}

func (m *analyticsModel) fill(raw json.RawMessage) {
	m.JSON = jsonValue(raw)
	m.Value = types.NumberNull()
	m.TopDomains = nil
	switch m.Metric.ValueString() {
	case "bounceRate", "uniqueUsers", "mitigatedCount":
		var result struct {
			Value json.Number `json:"value"`
		}
		if json.Unmarshal(raw, &result) == nil {
			m.Value = metricNumber(result.Value)
		}
	case "topDomains":
		// The spec shows one object. Also accept a ranked list of results.
		raw = bytes.TrimSpace(raw)
		if len(raw) > 0 && raw[0] == '{' {
			raw = fmt.Appendf(nil, "[%s]", raw)
		}
		var results []struct {
			Key   *string     `json:"key"`
			Value json.Number `json:"value"`
		}
		if json.Unmarshal(raw, &results) != nil || results == nil {
			return
		}
		domains := make([]topDomainModel, len(results))
		for i, v := range results {
			if v.Key == nil || v.Value == "" {
				return
			}
			domains[i] = topDomainModel{Key: types.StringPointerValue(v.Key), Value: metricNumber(v.Value)}
		}
		m.TopDomains = domains
	}
}
