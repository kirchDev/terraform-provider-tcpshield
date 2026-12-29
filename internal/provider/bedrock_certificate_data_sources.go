package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func certificateDSAttrs() map[string]schema.Attribute {
	return map[string]schema.Attribute{
		"network_id":        dsInt("Network that owns the certificate."),
		"id":                dsInt("Numeric certificate id."),
		"display_name":      dsStr("Apex or hostname shown by TCPShield."),
		"names":             dsStrList("Covered DNS names, including wildcards."),
		"type":              dsStr("`managed` or `uploaded`."),
		"status":            dsStr("`pending_dns`, `issuing`, `active`, `failed` or `expired`."),
		"challenge_name":    dsStr("CNAME record name for managed certificate validation."),
		"delegation_target": dsStr("CNAME target for managed certificate validation."),
		"not_before":        dsStr("Start of the validity period, when issued."),
		"not_after":         dsStr("End of the validity period, when issued."),
		"issuer":            dsStr("Issuing certificate authority, when known."),
		"last_error":        dsStr("Latest managed issuance or renewal error."),
		"last_attempt_at":   dsStr("Time of the last managed issuance or renewal attempt."),
		"renewal_failing":   dsBool("Whether the latest renewal of an active managed certificate failed."),
		"updated_at":        dsStr("Last update timestamp, when available."),
		"created_at":        dsStr("Creation timestamp."),
	}
}

// NewBedrockCertificateDataSource reads one certificate without triggering a DNS check.
func NewBedrockCertificateDataSource() datasource.DataSource { return &bedrockCertificateDataSource{} }

type bedrockCertificateDataSource struct{ dataSourceBase }

func (d *bedrockCertificateDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_bedrock_certificate"
}

func (d *bedrockCertificateDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Reads a Bedrock certificate's metadata and issuance status. This lookup never triggers validation or returns PEM material.",
		Attributes: with(certificateDSAttrs(), map[string]schema.Attribute{
			"network_id": dsPositiveID("Network that owns the certificate."),
			"id":         dsPositiveID("Numeric certificate id."),
		}),
	}
}

func (d *bedrockCertificateDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var cfg bedrockCertificateModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	cert, err := readCertificate(ctx, d.client, cfg.NetworkID.ValueInt64(), cfg.ID.ValueInt64())
	if err != nil {
		resp.Diagnostics.AddError("Error reading Bedrock certificate", certificateError(err))
		return
	}
	cfg.fill(cfg.NetworkID.ValueInt64(), cert)
	resp.Diagnostics.Append(resp.State.Set(ctx, &cfg)...)
}

// NewBedrockCertificatesDataSource lists a network's certificates.
func NewBedrockCertificatesDataSource() datasource.DataSource {
	return &bedrockCertificatesDataSource{}
}

type bedrockCertificatesDataSource struct{ dataSourceBase }

type bedrockCertificatesModel struct {
	NetworkID    types.Int64               `tfsdk:"network_id"`
	Certificates []bedrockCertificateModel `tfsdk:"certificates"`
}

func (d *bedrockCertificatesDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_bedrock_certificates"
}

func (d *bedrockCertificatesDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Lists managed and uploaded Bedrock certificates of a network. The list contains metadata only.",
		Attributes: map[string]schema.Attribute{
			"network_id":   dsPositiveID("Network to list."),
			"certificates": dsList("The network's Bedrock certificates.", certificateDSAttrs()),
		},
	}
}

func (d *bedrockCertificatesDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var cfg bedrockCertificatesModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	list, err := listCertificates(ctx, d.client, cfg.NetworkID.ValueInt64())
	if err != nil {
		resp.Diagnostics.AddError("Error listing Bedrock certificates", certificateError(err))
		return
	}
	cfg.Certificates = make([]bedrockCertificateModel, len(list))
	for i, c := range list {
		cfg.Certificates[i].fill(cfg.NetworkID.ValueInt64(), c)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &cfg)...)
}

// NewBedrockCertificateSuggestionsDataSource lists uncovered Java domain apexes.
func NewBedrockCertificateSuggestionsDataSource() datasource.DataSource {
	return &bedrockCertificateSuggestionsDataSource{}
}

type bedrockCertificateSuggestionsDataSource struct{ dataSourceBase }

type bedrockCertificateSuggestionModel struct {
	Apex types.String `tfsdk:"apex"`
	From types.List   `tfsdk:"from"`
}

type bedrockCertificateSuggestionsModel struct {
	NetworkID   types.Int64                         `tfsdk:"network_id"`
	Suggestions []bedrockCertificateSuggestionModel `tfsdk:"suggestions"`
}

func (d *bedrockCertificateSuggestionsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_bedrock_certificate_suggestions"
}

func (d *bedrockCertificateSuggestionsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Lists registrable domains derived from verified Java domains that no Bedrock certificate covers yet. " +
			"A suggestion disappears once covered. Use this list for discovery only, as driving `for_each` directly from it would remove certificates on a later apply.",
		Attributes: map[string]schema.Attribute{
			"network_id": dsPositiveID("Network to inspect."),
			"suggestions": dsList("Uncovered registrable domains.", map[string]schema.Attribute{
				"apex": dsStr("Registrable domain."),
				"from": dsStrList("Verified Java domains used to derive this suggestion."),
			}),
		},
	}
}

func (d *bedrockCertificateSuggestionsDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var cfg bedrockCertificateSuggestionsModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var list []struct {
		Apex string   `json:"apex"`
		From []string `json:"from"`
	}
	if err := d.client.Get(ctx, networkPath(cfg.NetworkID.ValueInt64(), "/bedrockCertificates/suggestions"), &list); err != nil {
		resp.Diagnostics.AddError("Error listing Bedrock certificate suggestions", certificateError(err))
		return
	}
	cfg.Suggestions = make([]bedrockCertificateSuggestionModel, len(list))
	for i, s := range list {
		cfg.Suggestions[i] = bedrockCertificateSuggestionModel{Apex: types.StringValue(s.Apex), From: stringList(s.From)}
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &cfg)...)
}
