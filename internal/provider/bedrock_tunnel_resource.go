package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	dschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/kirchDev/terraform-provider-tcpshield/internal/client"
)

var (
	_ resource.Resource                = (*bedrockTunnelResource)(nil)
	_ resource.ResourceWithImportState = (*bedrockTunnelResource)(nil)
)

// NewBedrockTunnelResource manages a Bedrock (UDP) tunnel of a network.
func NewBedrockTunnelResource() resource.Resource { return &bedrockTunnelResource{} }

type bedrockTunnelResource struct{ resourceBase }

type apiBedrockTunnel struct {
	ID             int64           `json:"id"`
	Name           string          `json:"name"`
	BackendSetID   int64           `json:"backend_set_id"`
	Location       string          `json:"location"`
	ProxyProtocol  int64           `json:"proxy_protocol"`
	HTTPSSignaling json.RawMessage `json:"https_signaling"`
	AllocatedCname string          `json:"allocated_cname"`
	CreatedAt      flexString      `json:"created_at"`
	UpdatedAt      flexString      `json:"updated_at"`
}

type bedrockTunnelModel struct {
	NetworkID      types.Int64  `tfsdk:"network_id"`
	ID             types.Int64  `tfsdk:"id"`
	Name           types.String `tfsdk:"name"`
	BackendSetID   types.Int64  `tfsdk:"backend_set_id"`
	Location       types.String `tfsdk:"location"`
	ProxyProtocol  types.Int64  `tfsdk:"proxy_protocol"`
	HTTPSSignaling types.Bool   `tfsdk:"https_signaling"`
	AllocatedCname types.String `tfsdk:"allocated_cname"`
	CreatedAt      types.String `tfsdk:"created_at"`
	UpdatedAt      types.String `tfsdk:"updated_at"`
}

// Only the resource needs to distinguish an explicit request from the value
// returned by TCPShield. Data sources always show the observation, if any.
type bedrockTunnelResourceModel struct {
	bedrockTunnelModel
	ObservedSignaling types.Bool `tfsdk:"https_signaling_observed"`
}

// Read has no access to the configuration. Remember an explicit request as
// a JSON boolean. The guard records a previous observation or an unconfirmed
// PATCH without asserting a value. Neither authorizes an implicit update.
const (
	signalingKey   = "https_signaling"
	signalingGuard = `"guard"`
)

func signalingHistory(requested, observed types.Bool) []byte {
	if configured(requested) {
		return []byte(strconv.FormatBool(requested.ValueBool()))
	}
	if configured(observed) {
		return []byte(signalingGuard)
	}
	return nil
}

// Do not coerce a missing or unfamiliar panel value to false. The rest of
// the tunnel can still be read even if the extension changes its format.
func (t apiBedrockTunnel) signaling() types.Bool {
	switch string(t.HTTPSSignaling) {
	case "true":
		return types.BoolValue(true)
	case "false":
		return types.BoolValue(false)
	default:
		return types.BoolNull()
	}
}

func (m *bedrockTunnelModel) fill(networkID int64, t apiBedrockTunnel) {
	m.NetworkID = types.Int64Value(networkID)
	m.ID = types.Int64Value(t.ID)
	m.Name = types.StringValue(t.Name)
	m.BackendSetID = types.Int64Value(t.BackendSetID)
	m.Location = types.StringValue(t.Location)
	m.ProxyProtocol = types.Int64Value(t.ProxyProtocol)
	m.HTTPSSignaling = t.signaling()
	m.AllocatedCname = types.StringValue(t.AllocatedCname)
	m.CreatedAt = t.CreatedAt.value()
	m.UpdatedAt = t.UpdatedAt.optionalValue()
}

// body is the full CreateBedrockTunnelsRequest — the PATCH takes the same
// schema, so it is sent whole on both paths.
// For HTTPS signaling, use an explicit request or a freshly read setting.
func (m *bedrockTunnelModel) body(signaling types.Bool) body {
	b := body{
		"name":           m.Name.ValueString(),
		"backend_set_id": m.BackendSetID.ValueInt64(),
		"location":       m.Location.ValueString(),
	}
	b.putInt64("proxy_protocol", m.ProxyProtocol, types.Int64Null())
	b.putBool("https_signaling", signaling, types.BoolNull())
	return b
}

func (r *bedrockTunnelResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_bedrock_tunnel"
}

func (r *bedrockTunnelResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = bedrockTunnelSchema()
}

func bedrockTunnelSchema() schema.Schema {
	return schema.Schema{
		MarkdownDescription: "A Bedrock tunnel: protected UDP ingress for Minecraft Bedrock Edition, forwarding to a backend set. " +
			"Players connect to `allocated_cname`. Needs a plan with Geyser support (Premium or Enterprise) — on Pro the API answers " +
			"`You cannot add any more bedrock tunnels.` **Not yet verified against the live API.**\n\n" +
			"After creation, check `https_signaling_observed`. A missing or conflicting response produces a warning and keeps the tunnel and its CNAME. " +
			"Refresh uses the value reported by the detail or list endpoint. If neither reports a value, only an earlier explicit request is retained.\n\n" +
			"Unless the plan changes `https_signaling`, the provider reads it again before PATCH, even for an unchanged explicit value. " +
			"A failed lookup, a lost observation or a conflict with the plan stops the update before writing. " +
			"Check the current value in the panel and make a fresh plan. If the setting stays unreported, you can set `https_signaling` explicitly to the intended value. In that case, leave it out of `ignore_changes` and review the new plan before applying.\n\n" +
			"If `https_signaling_observed` is null and the new lookup returns no value, an unchanged explicit request can be sent again. " +
			"Removing that request or ignoring a different value with `ignore_changes` blocks the update while the request is unconfirmed. " +
			"To keep it, check that `https_signaling` in state agrees with the panel and your intent. Only then set the argument to that value and plan again.\n\n" +
			"After an explicit update, a missing response value leaves the request in state with a warning and a null observation. " +
			"A conflicting response fails the update. So does a missing response value after sending a boolean solely to preserve the setting.",
		Attributes: map[string]schema.Attribute{
			"network_id": parentIDAttr("Network the tunnel belongs to."),
			"id":         idAttr("Numeric tunnel id."),
			"name": schema.StringAttribute{
				MarkdownDescription: "Tunnel name.",
				Required:            true,
			},
			"backend_set_id": schema.Int64Attribute{
				MarkdownDescription: "Backend set the tunnel forwards to.",
				Required:            true,
			},
			"location": schema.StringAttribute{
				MarkdownDescription: "Ingress location, one of `tcpshield_bedrock_tunnel_locations` (e.g. `FRA`, `ANY`).",
				Required:            true,
			},
			"proxy_protocol": optInt("PROXY protocol mode sent to the backends, as the panel's numeric code (`0` = off)."),
			"https_signaling": schema.BoolAttribute{
				Optional: true, Computed: true,
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseNonNullStateForUnknown()},
				MarkdownDescription: "Request HTTPS signaling for [NetherNet](https://docs.tcpshield.com/premium-features/nethernet). Activate a matching certificate first. This panel setting is absent from OpenAPI and unverified with API keys. Omitting this argument at creation uses the server default. Updates recheck unchanged values, including explicit ones. An ignored difference cannot authorize a change. Check `https_signaling_observed` before relying on HTTPS.",
			},
			"https_signaling_observed": schema.BoolAttribute{Computed: true, MarkdownDescription: "HTTPS signaling reported by the tunnel detail or network tunnel list. Null when neither endpoint reports it. If this differs from the request or is null, check the panel."},
			"allocated_cname":          computedStr("Hostname players connect to."),
			"created_at":               computedStr("Creation timestamp."),
			"updated_at":               updatedAtAttr(),
		},
	}
}

func bedrockTunnelPath(networkID, id int64) string {
	return networkPath(networkID, fmt.Sprintf("/bedrockTunnels/%d", id))
}

func readBedrockTunnel(ctx context.Context, c *client.Client, networkID, id int64) (apiBedrockTunnel, error) {
	var t apiBedrockTunnel
	raw, err := c.Do(ctx, http.MethodGet, bedrockTunnelPath(networkID, id), nil)
	if err == nil {
		err = client.DecodeOne(raw, &t)
	}
	if err == nil && t.ID != id {
		err = errors.New("TCPShield returned a different or incomplete Bedrock tunnel")
	}
	return t, err
}

// The panel reads this extension from the network's list. Never select by
// name or use another tunnel's value if the single read omitted the field.
func (t *apiBedrockTunnel) resolveSignaling(ctx context.Context, c *client.Client, networkID int64) error {
	if !t.signaling().IsNull() {
		return nil
	}
	var list []apiBedrockTunnel
	if err := c.Get(ctx, networkPath(networkID, "/bedrockTunnels"), &list); err != nil {
		return err
	}
	var match *apiBedrockTunnel
	for i := range list {
		if list[i].ID == t.ID {
			if match != nil {
				return errors.New("the tunnel id appeared more than once in the network's tunnel list")
			}
			match = &list[i]
		}
	}
	if match == nil {
		return errors.New("the tunnel was missing from the network's tunnel list")
	}
	t.HTTPSSignaling = match.HTTPSSignaling
	return nil
}

func (m *bedrockTunnelModel) readSettings(ctx context.Context, c *client.Client, networkID int64, t apiBedrockTunnel, diags *diag.Diagnostics) {
	if err := t.resolveSignaling(ctx, c, networkID); err != nil {
		diags.AddWarning("Could not read HTTPS signaling from the tunnel list", err.Error())
	}
	m.fill(networkID, t)
}

const signalingUnconfirmed = "HTTPS signaling was not confirmed"
const signalingAdvice = "TCPShield did not report the requested https_signaling value. Check https_signaling_observed and verify the setting in the TCPShield panel before relying on HTTPS."

func (r *bedrockTunnelResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan bedrockTunnelResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	var signaling types.Bool
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("https_signaling"), &signaling)...)
	if resp.Diagnostics.HasError() {
		return
	}
	networkID := plan.NetworkID.ValueInt64()
	raw, err := r.client.Write(ctx, http.MethodPost, networkPath(networkID, "/bedrockTunnels"), plan.body(signaling), nil)
	if err != nil {
		resp.Diagnostics.AddError("Error creating Bedrock tunnel", err.Error())
		return
	}
	id, ok := client.CreatedID(raw)
	if !ok {
		id, err = findNewest(ctx, r.client, networkPath(networkID, "/bedrockTunnels"), func(t apiBedrockTunnel) (int64, bool) {
			return t.ID, t.Name == plan.Name.ValueString()
		})
		if err != nil {
			resp.Diagnostics.AddError("Error locating created Bedrock tunnel", err.Error())
			return
		}
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("network_id"), networkID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id)...)

	got, err := readBedrockTunnel(ctx, r.client, networkID, id)
	if err != nil {
		resp.Diagnostics.AddError("Error reading created Bedrock tunnel", err.Error())
		return
	}
	plan.readSettings(ctx, r.client, networkID, got, &resp.Diagnostics)
	plan.ObservedSignaling = plan.HTTPSSignaling
	if configured(signaling) && !signaling.Equal(plan.ObservedSignaling) {
		// The tunnel exists. An error would taint it and replace its CNAME.
		// A configured attribute must still agree with the plan on create.
		plan.HTTPSSignaling = signaling
		resp.Diagnostics.AddWarning(signalingUnconfirmed, signalingAdvice)
	}
	resp.Diagnostics.Append(resp.Private.SetKey(ctx, signalingKey, signalingHistory(signaling, plan.ObservedSignaling))...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *bedrockTunnelResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state bedrockTunnelResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	history, diags := req.Private.GetKey(ctx, signalingKey)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	got, err := readBedrockTunnel(ctx, r.client, state.NetworkID.ValueInt64(), state.ID.ValueInt64())
	if client.NotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading Bedrock tunnel", err.Error())
		return
	}
	state.readSettings(ctx, r.client, state.NetworkID.ValueInt64(), got, &resp.Diagnostics)
	state.ObservedSignaling = state.HTTPSSignaling
	if state.ObservedSignaling.IsNull() && len(history) > 0 {
		switch string(history) {
		case "true", "false":
			state.HTTPSSignaling = types.BoolValue(string(history) == "true")
		}
		resp.Diagnostics.AddWarning(signalingUnconfirmed, "TCPShield no longer reports a value for this tunnel. An earlier explicit request may still appear in state. Verify HTTPS signaling in the panel.")
	} else if configured(state.ObservedSignaling) && len(history) == 0 {
		resp.Diagnostics.Append(resp.Private.SetKey(ctx, signalingKey, signalingHistory(types.BoolNull(), state.ObservedSignaling))...)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *bedrockTunnelResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	resp.State = req.State
	update := decodeTunnelUpdate(ctx, req, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	networkID, id := update.prior.NetworkID.ValueInt64(), update.prior.ID.ValueInt64()
	var current types.Bool
	var hasHistory bool
	if update.refresh {
		// A full PATCH can reset omitted fields. Read again just before writing.
		history, diags := req.Private.GetKey(ctx, signalingKey)
		resp.Diagnostics.Append(diags...)
		if resp.Diagnostics.HasError() {
			return
		}
		hasHistory = len(history) > 0
		tunnel, err := readBedrockTunnel(ctx, r.client, networkID, id)
		if err == nil {
			err = tunnel.resolveSignaling(ctx, r.client, networkID)
		}
		if err != nil {
			resp.Diagnostics.AddError("Cannot preserve HTTPS signaling", "No PATCH was sent. Resolve the read error and create a fresh plan. "+err.Error())
			return
		}
		current = tunnel.signaling()
	}
	fields, send := update.patch(current, hasHistory, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	if _, err := r.client.Write(ctx, http.MethodPatch, bedrockTunnelPath(networkID, id), fields, nil); err != nil {
		resp.Diagnostics.AddError("Error updating Bedrock tunnel", err.Error())
		return
	}
	if configured(send) {
		// If the readback fails, a later rename must not silently clear the
		// setting. Do not retain a rejected request as a confirmed value.
		resp.Diagnostics.Append(resp.Private.SetKey(ctx, signalingKey, []byte(signalingGuard))...)
	}
	got, err := readBedrockTunnel(ctx, r.client, networkID, id)
	if err != nil {
		resp.Diagnostics.AddError("Error reading updated Bedrock tunnel", err.Error())
		return
	}
	plan, signaling := update.plan, update.requested
	plan.readSettings(ctx, r.client, networkID, got, &resp.Diagnostics)
	plan.ObservedSignaling = plan.HTTPSSignaling
	if configured(signaling) && plan.ObservedSignaling.IsNull() {
		// The PATCH succeeded, but neither endpoint reports this extension.
		// Retain the request as on create. Never invent an observation.
		plan.HTTPSSignaling = signaling
		resp.Diagnostics.AddWarning(signalingUnconfirmed, signalingAdvice)
	} else if configured(send) && !send.Equal(plan.ObservedSignaling) {
		resp.Diagnostics.AddError(signalingUnconfirmed, signalingAdvice)
	}
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.Private.SetKey(ctx, signalingKey, signalingHistory(signaling, plan.ObservedSignaling))...)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *bedrockTunnelResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state bedrockTunnelResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.Delete(ctx, bedrockTunnelPath(state.NetworkID.ValueInt64(), state.ID.ValueInt64())); err != nil {
		resp.Diagnostics.AddError("Error deleting Bedrock tunnel", err.Error())
	}
}

func (r *bedrockTunnelResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	ids, err := parseImportID(req.ID, "network_id", "tunnel_id")
	if err != nil {
		resp.Diagnostics.AddError("Invalid import id", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("network_id"), ids[0])...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), ids[1])...)
}

// --- data sources ---

func bedrockTunnelDSAttrs() map[string]dschema.Attribute {
	return map[string]dschema.Attribute{
		"network_id":      dsInt("Network the tunnel belongs to."),
		"id":              dsInt("Numeric tunnel id."),
		"name":            dsStr("Tunnel name."),
		"backend_set_id":  dsInt("Backend set the tunnel forwards to."),
		"location":        dsStr("Ingress location."),
		"proxy_protocol":  dsInt("PROXY protocol mode, as the panel's numeric code."),
		"https_signaling": dsBool("NetherNet HTTPS signaling reported by TCPShield, or null when the API omits this panel field."),
		"allocated_cname": dsStr("Hostname players connect to."),
		"created_at":      dsStr("Creation timestamp."),
		"updated_at":      dsStr("Last update timestamp, when available."),
	}
}

// NewBedrockTunnelDataSource reads one Bedrock tunnel.
func NewBedrockTunnelDataSource() datasource.DataSource { return &bedrockTunnelDataSource{} }

type bedrockTunnelDataSource struct{ dataSourceBase }

func (d *bedrockTunnelDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_bedrock_tunnel"
}

func (d *bedrockTunnelDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = dschema.Schema{
		MarkdownDescription: "Reads a single Bedrock tunnel of a network.",
		Attributes: with(bedrockTunnelDSAttrs(), map[string]dschema.Attribute{
			"network_id": dsRequiredInt("Network the tunnel belongs to."),
			"id":         dsRequiredInt("Numeric tunnel id."),
		}),
	}
}

func (d *bedrockTunnelDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var cfg bedrockTunnelModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	got, err := readBedrockTunnel(ctx, d.client, cfg.NetworkID.ValueInt64(), cfg.ID.ValueInt64())
	if err != nil {
		resp.Diagnostics.AddError("Error reading Bedrock tunnel", err.Error())
		return
	}
	cfg.readSettings(ctx, d.client, cfg.NetworkID.ValueInt64(), got, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &cfg)...)
}

// NewBedrockTunnelsDataSource lists a network's Bedrock tunnels.
func NewBedrockTunnelsDataSource() datasource.DataSource { return &bedrockTunnelsDataSource{} }

type bedrockTunnelsDataSource struct{ dataSourceBase }

type bedrockTunnelsModel struct {
	NetworkID types.Int64          `tfsdk:"network_id"`
	Tunnels   []bedrockTunnelModel `tfsdk:"tunnels"`
}

func (d *bedrockTunnelsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_bedrock_tunnels"
}

func (d *bedrockTunnelsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = dschema.Schema{
		MarkdownDescription: "Lists the Bedrock tunnels of a network.",
		Attributes: map[string]dschema.Attribute{
			"network_id": dsRequiredInt("Network to list."),
			"tunnels":    dsList("The tunnels.", bedrockTunnelDSAttrs()),
		},
	}
}

func (d *bedrockTunnelsDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var cfg bedrockTunnelsModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var list []apiBedrockTunnel
	if err := d.client.Get(ctx, networkPath(cfg.NetworkID.ValueInt64(), "/bedrockTunnels"), &list); err != nil {
		resp.Diagnostics.AddError("Error listing Bedrock tunnels", err.Error())
		return
	}
	cfg.Tunnels = make([]bedrockTunnelModel, len(list))
	for i, t := range list {
		cfg.Tunnels[i].fill(cfg.NetworkID.ValueInt64(), t)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &cfg)...)
}

// NewBedrockTunnelLocationsDataSource lists the locations a Bedrock tunnel can use.
func NewBedrockTunnelLocationsDataSource() datasource.DataSource {
	return &bedrockTunnelLocationsDataSource{}
}

type bedrockTunnelLocationsDataSource struct{ dataSourceBase }

type bedrockTunnelLocationsModel struct {
	NetworkID types.Int64 `tfsdk:"network_id"`
	Locations types.List  `tfsdk:"locations"`
}

func (d *bedrockTunnelLocationsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_bedrock_tunnel_locations"
}

func (d *bedrockTunnelLocationsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = dschema.Schema{
		MarkdownDescription: "Lists the locations a Bedrock tunnel of the network can be placed in (e.g. `FRA`, `IAD`, `ANY`).",
		Attributes: map[string]dschema.Attribute{
			"network_id": dsRequiredInt("Network to list locations for."),
			"locations":  dsStrList("Location codes."),
		},
	}
}

func (d *bedrockTunnelLocationsDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var cfg bedrockTunnelLocationsModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var list []string
	if err := d.client.Get(ctx, networkPath(cfg.NetworkID.ValueInt64(), "/bedrockTunnels/locations"), &list); err != nil {
		resp.Diagnostics.AddError("Error listing Bedrock tunnel locations", err.Error())
		return
	}
	cfg.Locations = stringList(list)
	resp.Diagnostics.Append(resp.State.Set(ctx, &cfg)...)
}
