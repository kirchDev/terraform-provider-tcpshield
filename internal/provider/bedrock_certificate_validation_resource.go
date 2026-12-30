package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/kirchDev/terraform-provider-tcpshield/internal/client"
)

const defaultValidationTimeout int64 = 600

var _ resource.ResourceWithImportState = (*bedrockCertificateValidationResource)(nil)

// NewBedrockCertificateValidationResource waits after DNS has been configured.
func NewBedrockCertificateValidationResource() resource.Resource {
	return &bedrockCertificateValidationResource{}
}

type bedrockCertificateValidationResource struct{ resourceBase }

type bedrockCertificateValidationModel struct {
	ID             types.Int64 `tfsdk:"id"`
	NetworkID      types.Int64 `tfsdk:"network_id"`
	CertificateID  types.Int64 `tfsdk:"certificate_id"`
	TimeoutSeconds types.Int64 `tfsdk:"timeout_seconds"`
}

func (r *bedrockCertificateValidationResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_bedrock_certificate_validation"
}

func (r *bedrockCertificateValidationResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Waits for a managed Bedrock certificate to become active. Create the DNS-only delegation CNAME first and add an explicit `depends_on` for the record. " +
			"Creation requests at most one DNS check and polls the certificate. After a 429 it honors `Retry-After` when present and continues with GET requests only. " +
			"Refresh and import only read the certificate. Destroy forgets this wait and leaves the certificate and DNS untouched. " +
			"Only active managed certificates can be imported. Covered by mock tests only.",
		Attributes: map[string]schema.Attribute{
			"network_id":     positiveParentID("Network that owns the managed certificate."),
			"certificate_id": positiveParentID("Managed Bedrock certificate to wait for."),
			"id":             idAttr("The validated certificate id."),
			"timeout_seconds": withIntRange(schema.Int64Attribute{
				Optional: true, Computed: true, Default: int64default.StaticInt64(defaultValidationTimeout),
				MarkdownDescription: "Maximum time to wait, in seconds (1–86400, default 600). Changing it does not trigger a new DNS check.",
			}, 1, 86400),
		},
	}
}

func checkCertificateDNS(ctx context.Context, c *client.Client, networkID, id int64) (time.Duration, error) {
	raw, err := c.PostOnce(ctx, certificatePath(networkID, id)+"/check", nil)
	if err != nil {
		var apiErr *client.APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusTooManyRequests {
			// A recent check and a general rate limit are both possible. Only
			// subsequent reads can confirm issuance. Do not retry the POST.
			return apiErr.RetryAfter, nil
		}
		return 0, errors.New(certificateError(err))
	}
	if result, ok := decodeCertificateMutation(raw); !ok || (result.id != 0 && result.id != id) {
		return 0, errors.New("TCPShield did not confirm the requested certificate check")
	}
	return 0, nil
}

func waitForCertificate(ctx context.Context, c *client.Client, networkID, id int64, interval time.Duration) error {
	first := true
	for {
		cert, err := readCertificate(ctx, c, networkID, id)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return errors.New(certificateError(err))
		}
		if cert.Type != "managed" {
			return errors.New("only managed certificates use DNS validation")
		}
		if cert.Status == "active" {
			return nil
		}
		if first && (cert.Status == "pending_dns" || cert.Status == "failed") {
			delay, err := checkCertificateDNS(ctx, c, networkID, id)
			if err != nil {
				return err
			}
			if delay > 0 {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(delay):
				}
			}
			first = false
			continue
		}
		first = false
		switch cert.Status {
		case "pending_dns", "issuing":
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(interval):
			}
		case "failed", "expired":
			return fmt.Errorf("certificate %d is %s. Check last_error and the delegation CNAME before retrying", id, cert.Status)
		default:
			return errors.New("TCPShield returned an unrecognized certificate status")
		}
	}
}

func (r *bedrockCertificateValidationResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan bedrockCertificateValidationModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(plan.TimeoutSeconds.ValueInt64())*time.Second)
	defer cancel()
	if err := waitForCertificate(ctx, r.client, plan.NetworkID.ValueInt64(), plan.CertificateID.ValueInt64(), 10*time.Second); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			resp.Diagnostics.AddError("Bedrock certificate validation timed out", "Check the DNS-only CNAME and the certificate's last_error. The certificate remains in place and TCPShield continues its own checks.")
		} else {
			resp.Diagnostics.AddError("Error validating Bedrock certificate", err.Error())
		}
		return
	}
	plan.ID = plan.CertificateID
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *bedrockCertificateValidationResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state bedrockCertificateValidationModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	cert, err := readCertificate(ctx, r.client, state.NetworkID.ValueInt64(), state.CertificateID.ValueInt64())
	if client.NotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading Bedrock certificate validation", certificateError(err))
		return
	}
	if cert.Type != "managed" || cert.Status != "active" {
		resp.State.RemoveResource(ctx)
	}
}

// Only timeout_seconds can be changed in place. It is local to the next wait.
func (r *bedrockCertificateValidationResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan bedrockCertificateValidationModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	}
}

// Delete has no remote effect. Certificate ownership stays with the original resource.
func (r *bedrockCertificateValidationResource) Delete(context.Context, resource.DeleteRequest, *resource.DeleteResponse) {
}

func (r *bedrockCertificateValidationResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importCertificateIDs(ctx, req, resp, true)
}
