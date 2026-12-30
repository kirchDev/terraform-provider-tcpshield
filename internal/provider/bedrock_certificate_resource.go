package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/kirchDev/terraform-provider-tcpshield/internal/client"
)

var (
	_ resource.ResourceWithImportState    = (*bedrockCertificateResource)(nil)
	_ resource.ResourceWithValidateConfig = (*bedrockCertificateResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*bedrockCertificateResource)(nil)
)

// NewBedrockCertificateResource manages a network's NetherNet TLS certificate.
func NewBedrockCertificateResource() resource.Resource { return &bedrockCertificateResource{} }

type bedrockCertificateResource struct{ resourceBase }

type apiBedrockCertificate struct {
	ID               int64      `json:"id"`
	DisplayName      string     `json:"display_name"`
	Names            []string   `json:"names"`
	Type             string     `json:"type"`
	Status           string     `json:"status"`
	ChallengeName    *string    `json:"challenge_name"`
	DelegationTarget *string    `json:"delegation_target"`
	NotBefore        *string    `json:"not_before"`
	NotAfter         *string    `json:"not_after"`
	Issuer           *string    `json:"issuer"`
	LastError        *string    `json:"last_error"`
	LastAttemptAt    *string    `json:"last_attempt_at"`
	RenewalFailing   *bool      `json:"renewal_failing"`
	UpdatedAt        flexString `json:"updated_at"`
	CreatedAt        flexString `json:"created_at"`
}

type bedrockCertificateModel struct {
	NetworkID        types.Int64  `tfsdk:"network_id"`
	ID               types.Int64  `tfsdk:"id"`
	DisplayName      types.String `tfsdk:"display_name"`
	Names            types.List   `tfsdk:"names"`
	Type             types.String `tfsdk:"type"`
	Status           types.String `tfsdk:"status"`
	ChallengeName    types.String `tfsdk:"challenge_name"`
	DelegationTarget types.String `tfsdk:"delegation_target"`
	NotBefore        types.String `tfsdk:"not_before"`
	NotAfter         types.String `tfsdk:"not_after"`
	Issuer           types.String `tfsdk:"issuer"`
	LastError        types.String `tfsdk:"last_error"`
	LastAttemptAt    types.String `tfsdk:"last_attempt_at"`
	RenewalFailing   types.Bool   `tfsdk:"renewal_failing"`
	UpdatedAt        types.String `tfsdk:"updated_at"`
	CreatedAt        types.String `tfsdk:"created_at"`
}

func (m *bedrockCertificateModel) fill(networkID int64, c apiBedrockCertificate) {
	m.NetworkID = types.Int64Value(networkID)
	m.ID = types.Int64Value(c.ID)
	m.DisplayName = types.StringValue(c.DisplayName)
	m.Names = stringList(c.Names)
	m.Type = types.StringValue(c.Type)
	m.Status = types.StringValue(c.Status)
	m.ChallengeName = types.StringPointerValue(c.ChallengeName)
	m.DelegationTarget = types.StringPointerValue(c.DelegationTarget)
	m.NotBefore = types.StringPointerValue(c.NotBefore)
	m.NotAfter = types.StringPointerValue(c.NotAfter)
	m.Issuer = types.StringPointerValue(c.Issuer)
	m.LastError = types.StringPointerValue(c.LastError)
	m.LastAttemptAt = types.StringPointerValue(c.LastAttemptAt)
	m.RenewalFailing = types.BoolPointerValue(c.RenewalFailing)
	m.UpdatedAt = c.UpdatedAt.optionalValue()
	m.CreatedAt = c.CreatedAt.optionalValue()
}

type certificateResourceModel struct {
	bedrockCertificateModel
	Hostname      types.String `tfsdk:"hostname"`
	Scope         types.String `tfsdk:"scope"`
	CertificateWO types.String `tfsdk:"certificate_wo"`
	PrivateKeyWO  types.String `tfsdk:"private_key_wo"`
	ChainWO       types.String `tfsdk:"chain_wo"`
	UploadVersion types.Int64  `tfsdk:"upload_version"`
}

func (m *certificateResourceModel) refresh(c apiBedrockCertificate) {
	m.fill(m.NetworkID.ValueInt64(), c)
	m.CertificateWO, m.PrivateKeyWO, m.ChainWO = types.StringNull(), types.StringNull(), types.StringNull()
	if c.Type == "managed" {
		m.UploadVersion = types.Int64Null()
		// The API returns the apex instead of the original request hostname.
		// On import only the canonical name and covered SANs are available.
		if m.Hostname.IsNull() || m.Hostname.IsUnknown() {
			m.Hostname = types.StringValue(c.DisplayName)
		}
		return
	}
	m.Hostname, m.Scope = types.StringNull(), types.StringNull()
}

// External uploads can contain names rejected by IDNA, such as mc_1 or
// r3---sn. Compare every label, preserving wildcards and non-ASCII spelling.
var rawUploadName = regexp.MustCompile(`^(\*\.)?[\pL\pM\pN_-]+(\.[\pL\pM\pN_-]+)*$`)

func rawUploadNames(names []string) []string {
	out := make([]string, len(names))
	for i, name := range names {
		name = strings.TrimSuffix(name, ".")
		if !rawUploadName.MatchString(name) {
			return nil
		}
		out[i] = strings.Map(func(r rune) rune {
			if r >= 'A' && r <= 'Z' {
				return r + ('a' - 'A')
			}
			return r
		}, name)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (m *certificateResourceModel) sameStoredNames(names []string, cert apiBedrockCertificate) bool {
	before, after := normalizedNames(names), normalizedNames(cert.Names)
	// Only an already identified upload can use raw names. Two failed
	// conversions alone never establish equality or a new identity.
	if len(before) == 0 && len(after) == 0 && m.Type.ValueString() == "uploaded" &&
		cert.Type == "uploaded" && cert.ID > 0 && cert.ID == m.ID.ValueInt64() {
		before, after = rawUploadNames(names), rawUploadNames(cert.Names)
	}
	return len(before) > 0 && slices.Equal(before, after)
}

// TCPShield has no certificate update endpoint. Do not silently transfer
// ownership if a later GET contradicts the identity verified on creation.
func (m *certificateResourceModel) refreshExisting(ctx context.Context, cert apiBedrockCertificate, diags *diag.Diagnostics) {
	var names []string
	if configured(m.Names) {
		diags.Append(m.Names.ElementsAs(ctx, &names, false)...)
		if diags.HasError() {
			return
		}
	}
	if (configured(m.Type) && m.Type.ValueString() != cert.Type) ||
		(len(names) > 0 && len(cert.Names) > 0 && !m.sameStoredNames(names, cert)) {
		diags.AddError("Unexpected Bedrock certificate", "The type or DNS names no longer match the certificate in state. Verify its identity in TCPShield before making any changes.")
		return
	}
	if len(names) > 0 && len(cert.Names) == 0 {
		cert.Names = names
		diags.AddWarning("Bedrock certificate names unavailable", "TCPShield omitted the DNS names. The last verified names remain in state. Check the certificate in TCPShield.")
	}
	m.refresh(cert)
}

func (r *bedrockCertificateResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_bedrock_certificate"
}

func writeOnlyPEM(desc string) schema.StringAttribute {
	return schema.StringAttribute{MarkdownDescription: desc, Optional: true, Sensitive: true, WriteOnly: true}
}

func (r *bedrockCertificateResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "A TLS certificate for Bedrock NetherNet HTTPS signaling. The API lists Pro or above for the network owner. " +
			"The [NetherNet guide](https://docs.tcpshield.com/premium-features/nethernet) requires Premium or above for Bedrock support. " +
			"Covered by mock tests only.\n\n" +
			"A managed certificate returns immediately in `pending_dns`. Publish a DNS-only CNAME from `challenge_name` to `delegation_target`. " +
			"Use `tcpshield_bedrock_certificate_validation` after that record to wait for issuance. Keep the CNAME for renewals. " +
			"Enable `https_signaling` on the Bedrock tunnel separately.\n\n" +
			"Creation needs permission to list and read certificates. If the POST returns no id, the provider looks for a single new certificate with the requested type and all DNS names. " +
			"For a returned id, a transient 404 or missing names can trigger up to two extra detail GETs. If names are still missing and the creation response cannot confirm them, one additional list GET must confirm all names for the same new id and type. " +
			"On an ambiguous result, inspect the network and import only the verified certificate before retrying. An unverified id stays outside state to prevent accidental deletion. " +
			"A 429 may indicate a temporary rate limit or too many pending certificates. The provider never repeats a certificate POST or DELETE automatically. " +
			"If the DELETE response lacks confirmation, the provider checks for HTTP 404 on the certificate before removing it from state.\n\n" +
			"Uploads require OpenTofu or Terraform 1.11+ with write-only arguments. Pass PEM via ephemeral sensitive variables. " +
			"Increase `upload_version` to rotate it. Changes to the PEM alone cannot be detected. " +
			"A name can be covered only once per network, so replacing an overlapping certificate requires deleting it first. " +
			"Expect a fallback to HTTP until the replacement succeeds. Do not set `create_before_destroy` for overlapping names. " +
			"Before a forced replacement or reapplying a tainted upload, have the PEM available at plan and apply. Values unknown during planning cannot be checked before deletion.\n\n" +
			"Managed imports need a display name and matching DNS names to determine the scope. A wildcard certificate imports with the displayed apex. " +
			"For an upload, use `network_id/certificate_id/upload_version` to restore the rotation counter. " +
			"With `network_id/certificate_id` the counter is initially null. The first apply records the configured counter or 1 locally without replacing the upload. An imported upload needs no PEM until replacement. " +
			"If IDNA cannot normalize an existing upload's DNS names, refresh compares the full set of raw names for that same id, ignoring order, ASCII case and a trailing dot. This does not relax validation for new uploads.",
		Attributes: map[string]schema.Attribute{
			"network_id": positiveParentID("Network that owns the certificate."),
			"id":         idAttr("Numeric certificate id."),
			"type": schema.StringAttribute{Required: true, MarkdownDescription: "`managed` for ACME issuance and renewal by TCPShield, or `uploaded` for your own certificate. Changing the type replaces the certificate.",
				Validators: []validator.String{stringvalidator.OneOf("managed", "uploaded")}, PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()}},
			"hostname": schema.StringAttribute{Optional: true, MarkdownDescription: "Fully qualified hostname for a managed certificate. An IP address, wildcard or public suffix is invalid. Changing the covered name replaces the certificate."},
			"scope": schema.StringAttribute{Optional: true, Computed: true, MarkdownDescription: "Managed certificates only. `apex_wildcard` covers the registrable domain and its wildcard (default for new certificates). `hostname_only` covers only the requested host. Changing scope replaces the certificate.",
				Validators: []validator.String{stringvalidator.OneOf("apex_wildcard", "hostname_only")}},
			"certificate_wo": writeOnlyPEM("One current PEM server certificate with at least one DNS name. Required to create or replace an upload. The provider rejects CA certificates to protect CA keys and permits an untrusted leaf if its usage allows TLS server authentication. Use an ephemeral input to keep PEM out of saved plans."),
			"private_key_wo": writeOnlyPEM("Matching unencrypted PEM key. Required to create or replace an upload. Use RSA (2048 bits or more) or EC (P-256 or P-384), including PKCS#8. Never stored in the plan or state."),
			"chain_wo":       writeOnlyPEM("Optional intermediate PEM certificates for an upload. Never stored in the plan or state."),
			"upload_version": schema.Int64Attribute{Optional: true, Computed: true, MarkdownDescription: "Positive local rotation counter for an upload. Defaults to 1 for a new upload. Once recorded, changing it replaces the certificate. Omit to keep the current counter.", Validators: []validator.Int64{int64validator.AtLeast(1)}},
			"display_name":   computedStr("Apex or hostname shown by TCPShield."),
			"names": schema.ListAttribute{Computed: true, ElementType: types.StringType, MarkdownDescription: "Covered DNS names, including wildcards. When the detail omits names, the provider warns and retains the last verified set.",
				PlanModifiers: []planmodifier.List{listplanmodifier.UseStateForUnknown()}},
			"status":            schema.StringAttribute{Computed: true, MarkdownDescription: "Current state, one of `pending_dns`, `issuing`, `active`, `failed` or `expired`."},
			"challenge_name":    computedStr("CNAME record name for managed certificate validation."),
			"delegation_target": computedStr("CNAME target for managed certificate validation."),
			"not_before":        schema.StringAttribute{Computed: true, MarkdownDescription: "Start of the validity period, when issued."},
			"not_after":         schema.StringAttribute{Computed: true, MarkdownDescription: "End of the validity period, when issued."},
			"issuer":            schema.StringAttribute{Computed: true, MarkdownDescription: "Issuing certificate authority, when known."},
			"last_error":        schema.StringAttribute{Computed: true, MarkdownDescription: "Latest managed issuance or renewal error."},
			"last_attempt_at":   schema.StringAttribute{Computed: true, MarkdownDescription: "Time of the last managed issuance or renewal attempt."},
			"renewal_failing":   schema.BoolAttribute{Computed: true, MarkdownDescription: "Whether the latest renewal of an active managed certificate failed."},
			"updated_at":        updatedAtAttr(),
			"created_at":        computedStr("Creation timestamp."),
		},
	}
}

func certificatePath(networkID, id int64) string {
	return networkPath(networkID, fmt.Sprintf("/bedrockCertificates/%d", id))
}

var errInvalidCertificate = errors.New("TCPShield returned a different or incomplete certificate")

func readCertificate(ctx context.Context, c *client.Client, networkID, id int64) (apiBedrockCertificate, error) {
	var cert apiBedrockCertificate
	raw, err := c.Do(ctx, http.MethodGet, certificatePath(networkID, id), nil)
	if err != nil {
		return cert, err
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) > 0 && raw[0] == '[' {
		var list []json.RawMessage
		if json.Unmarshal(raw, &list) != nil || len(list) != 1 {
			return cert, errInvalidCertificate
		}
		raw = list[0]
	}
	if json.Unmarshal(raw, &cert) != nil || cert.ID != id || cert.Status == "" || (cert.Type != "managed" && cert.Type != "uploaded") {
		return cert, errInvalidCertificate
	}
	return cert, nil
}

// A failed upload may echo the body or a field value. API error text, chain
// warnings and malformed success bodies must never reach diagnostics verbatim.
func certificateError(err error) string {
	if errors.Is(err, errCertificateIdentity) {
		return errCertificateIdentity.Error() + "."
	}
	if errors.Is(err, errInvalidCertificate) {
		return errInvalidCertificate.Error() + "."
	}
	var apiErr *client.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.StatusCode {
		case http.StatusBadRequest:
			return "TCPShield rejected the certificate request (400). Check the hostname, scope and PEM material."
		case http.StatusForbidden:
			return "Access denied (403). Check your permissions and the network owner's plan for Bedrock certificate support."
		case http.StatusNotFound:
			return "The network or Bedrock certificate was not found (404)."
		case http.StatusConflict:
			return "Another certificate already covers a requested name on this network (409)."
		case http.StatusTooManyRequests:
			if apiErr.RetryAfter > 0 {
				return fmt.Sprintf("TCPShield returned HTTP 429. Wait %s as requested by Retry-After and check the network's certificates before retrying.", apiErr.RetryAfter)
			}
			if apiErr.Method == http.MethodPost && strings.HasSuffix(apiErr.Path, "/bedrockCertificates") {
				return "TCPShield returned HTTP 429. This may be a temporary rate limit or the network limit for certificates waiting for DNS. Check pending certificates before retrying."
			}
		case http.StatusServiceUnavailable:
			return "The TCPShield certificate service is unavailable (503). Try again later."
		}
		return fmt.Sprintf("TCPShield returned HTTP %d for the certificate request.", apiErr.StatusCode)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded.Error()
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled.Error()
	}
	return "Could not complete the certificate request or decode its response. Check connectivity and the certificate in TCPShield before retrying."
}

func (m certificateResourceModel) importAdvice(id int64) string {
	if id == 0 {
		return "Check the network and import the correct certificate before retrying."
	}
	key := fmt.Sprintf("%d/%d", m.NetworkID.ValueInt64(), id)
	if m.Type.ValueString() == "uploaded" {
		key += fmt.Sprintf("/%d", m.UploadVersion.ValueInt64())
	}
	return "No certificate was adopted. Verify the type and all DNS names in TCPShield. Only if they match, import using " + key + " before retrying."
}

func (r *bedrockCertificateResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan, cfg certificateResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if cfg.Type.ValueString() == "uploaded" && plan.UploadVersion.ValueInt64() < 1 {
		resp.Diagnostics.AddError("Invalid Bedrock certificate upload", "A positive upload_version is required before creating an upload.")
		return
	}
	request, err := cfg.request(plan.Scope)
	if err != nil {
		resp.Diagnostics.AddError("Invalid Bedrock certificate", err.Error())
		return
	}
	networkID := plan.NetworkID.ValueInt64()
	before, err := listCertificates(ctx, r.client, networkID)
	if err != nil {
		resp.Diagnostics.AddError("Error listing Bedrock certificates before creation", certificateError(err))
		return
	}
	raw, err := r.client.PostOnce(ctx, networkPath(networkID, "/bedrockCertificates"), request.payload)
	if err != nil {
		resp.Diagnostics.AddError("Error creating Bedrock certificate", certificateError(err))
		return
	}
	created, ok := decodeCertificateMutation(raw)
	if !ok {
		resp.Diagnostics.AddError("Error creating Bedrock certificate", "TCPShield did not confirm creation. "+plan.importAdvice(0))
		return
	}
	id, err := request.createdID(ctx, r.client, networkID, created, before)
	if err != nil {
		resp.Diagnostics.AddError("Error locating created Bedrock certificate", certificateError(err)+" "+plan.importAdvice(created.id))
		return
	}
	cert, missingNames, err := request.readCreated(ctx, r.client, networkID, id, created)
	if err != nil {
		// Partial state plus an error on Create taints the id. The next
		// apply could then delete a certificate we could not identify.
		resp.Diagnostics.AddError("Error verifying created Bedrock certificate", certificateError(err)+" "+plan.importAdvice(id))
		return
	}
	if missingNames {
		resp.Diagnostics.AddWarning("Bedrock certificate names unavailable on detail", "The detail response omitted the DNS names. They were verified for this new id in the creation response or network list. Check the certificate in TCPShield.")
	}
	if created.chainWarning {
		resp.Diagnostics.AddWarning("Untrusted Bedrock certificate chain", "TCPShield accepted the upload but could not build a chain to a publicly trusted root. Check the supplied intermediate certificates.")
	}
	plan.refresh(cert)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *bedrockCertificateResource) readState(ctx context.Context, m *certificateResourceModel, id int64, diags *diag.Diagnostics) {
	cert, err := readCertificate(ctx, r.client, m.NetworkID.ValueInt64(), id)
	if err != nil {
		diags.AddError("Error reading Bedrock certificate", certificateError(err))
		return
	}
	m.refreshExisting(ctx, cert, diags)
}

func (r *bedrockCertificateResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state certificateResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	cert, err := readCertificate(ctx, r.client, state.NetworkID.ValueInt64(), state.ID.ValueInt64())
	if client.NotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading Bedrock certificate", certificateError(err))
		return
	}
	if cert.Type == "managed" && state.Type.IsNull() && !state.UploadVersion.IsNull() {
		resp.Diagnostics.AddError("Unexpected upload version", "Import a managed certificate with network_id/certificate_id only.")
		return
	}
	if cert.Type == "managed" && state.Type.IsNull() {
		// Guessing hostname_only for a wildcard can trigger a replacement
		// on the first plan after import.
		switch {
		case sameCertificateNames(cert.Names, []string{cert.DisplayName, "*." + cert.DisplayName}):
			state.Scope = types.StringValue("apex_wildcard")
		case sameCertificateNames(cert.Names, []string{cert.DisplayName}):
			state.Scope = types.StringValue("hostname_only")
		default:
			resp.Diagnostics.AddError("Cannot determine managed certificate scope", "The display name or DNS names are missing or inconsistent. Verify the covered names and retry import when the detail endpoint reports them.")
			return
		}
	}
	state.refreshExisting(ctx, cert, &resp.Diagnostics)
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	}
}

// There is no update endpoint. Equivalent hostnames can be adopted in state
// after importing an apex wildcard or changing the spelling of a host.
func (r *bedrockCertificateResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, prior certificateResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.readState(ctx, &plan, prior.ID.ValueInt64(), &resp.Diagnostics)
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	}
}

func (r *bedrockCertificateResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state certificateResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	target := certificatePath(state.NetworkID.ValueInt64(), state.ID.ValueInt64())
	raw, err := r.client.DeleteOnce(ctx, target)
	if client.NotFound(err) {
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error deleting Bedrock certificate", certificateError(err))
		return
	}
	result, ok := decodeCertificateMutation(raw)
	if !ok || (result.id != 0 && result.id != state.ID.ValueInt64()) {
		resp.Diagnostics.AddError("Error deleting Bedrock certificate", "TCPShield did not confirm deletion.")
		return
	}
	if !result.confirmed {
		// Only an actual HTTP 404 proves absence. An empty 200 or an id
		// returned by DELETE is not enough to drop the resource from state.
		_, err := r.client.Do(ctx, http.MethodGet, target, nil)
		if client.NotFound(err) {
			return
		}
		detail := "The follow-up GET did not return HTTP 404. Verify the certificate in TCPShield."
		if err != nil {
			detail = certificateError(err)
		}
		resp.Diagnostics.AddError("Error deleting Bedrock certificate", "TCPShield did not confirm deletion. "+detail+" No second DELETE was sent.")
	}
}

func (r *bedrockCertificateResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importCertificateIDs(ctx, req, resp, false)
}

func importCertificateIDs(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse, validation bool) {
	fields := []string{"network_id", "certificate_id"}
	if !validation && strings.Count(req.ID, "/") == 2 {
		fields = append(fields, "upload_version")
	}
	ids, err := parseImportID(req.ID, fields...)
	if err != nil {
		resp.Diagnostics.AddError("Invalid import id", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("network_id"), ids[0])...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), ids[1])...)
	if len(ids) == 3 {
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("upload_version"), ids[2])...)
	}
	if validation {
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("certificate_id"), ids[1])...)
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("timeout_seconds"), defaultValidationTimeout)...)
	}
}
