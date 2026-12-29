package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Keep the raw configuration local to decoding. Both the PATCH and the
// private history must use the request allowed by the plan.
type bedrockTunnelUpdate struct {
	plan, prior bedrockTunnelResourceModel
	requested   types.Bool
	refresh     bool
}

func decodeTunnelUpdate(ctx context.Context, req resource.UpdateRequest, diags *diag.Diagnostics) bedrockTunnelUpdate {
	var u bedrockTunnelUpdate
	var config types.Bool
	diags.Append(req.Plan.Get(ctx, &u.plan)...)
	diags.Append(req.Config.GetAttribute(ctx, path.Root(signalingKey), &config)...)
	diags.Append(req.State.Get(ctx, &u.prior)...)
	if !diags.HasError() {
		u.requested, u.refresh = tunnelSignalingUpdate(config, u.plan.HTTPSSignaling, u.prior.HTTPSSignaling)
	}
	return u
}

// patch assembles the complete set of fields or stops before any write.
// The second result is the value to check against the subsequent readback.
func (u bedrockTunnelUpdate) patch(current types.Bool, hasHistory bool, diags *diag.Diagnostics) (body, types.Bool) {
	send := u.requested
	if u.refresh {
		send = tunnelSignalingRefresh(u.requested, u.prior.ObservedSignaling, current)
		if send.IsNull() && (hasHistory || configured(u.prior.HTTPSSignaling)) {
			detail := "TCPShield did not report the setting. No PATCH was sent. Check the current value in the panel and create a fresh plan. If the setting stays unreported, you can set https_signaling explicitly to the intended value. In that case, leave it out of ignore_changes and review the new plan before applying."
			if u.prior.ObservedSignaling.IsNull() && configured(u.prior.HTTPSSignaling) {
				detail = "TCPShield has not confirmed the stored request. No PATCH was sent. If the value in state matches the panel and your intent, set https_signaling to that value in your configuration and review a new plan. The next update may resend the request. Otherwise wait for TCPShield to report the setting."
			}
			diags.AddError("Cannot preserve HTTPS signaling", detail)
			return nil, types.BoolNull()
		}
		if !u.plan.HTTPSSignaling.IsUnknown() && !u.plan.HTTPSSignaling.Equal(send) {
			diags.AddError("HTTPS signaling changed", "The live setting changed since planning. No PATCH was sent. Refresh the plan before updating the tunnel.")
			return nil, types.BoolNull()
		}
		if send.IsNull() {
			diags.AddWarning(signalingUnconfirmed, "TCPShield has never reported this tunnel's HTTPS setting. The update omits https_signaling. Check the setting in the TCPShield panel after applying.")
		}
	}
	return u.plan.body(send), send
}

// The configuration can still contain a value suppressed by ignore_changes.
// Only a planned change can skip the check for an intervening panel edit.
func tunnelSignalingUpdate(config, planned, prior types.Bool) (request types.Bool, refresh bool) {
	if planned.IsNull() || planned.IsUnknown() || prior.IsUnknown() || !planned.Equal(config) {
		return types.BoolNull(), true
	}
	return planned, planned.Equal(prior)
}

// Keep an unchanged explicit request if neither read reported the setting.
// A fresh value, or the loss of a previous observation, must reach the guard.
func tunnelSignalingRefresh(request, observed, current types.Bool) types.Bool {
	if observed.IsNull() && current.IsNull() {
		return request
	}
	return current
}
