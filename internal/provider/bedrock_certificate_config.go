package provider

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

const maxCertificateBody = 1 << 20
const missingUploadMaterial = "creating or replacing an uploaded certificate requires certificate_wo and private_key_wo"

func certificateName(host, scope string) (string, error) {
	host, err := idna.Lookup.ToASCII(strings.TrimSuffix(host, "."))
	if err != nil || len(host) > 253 {
		return "", errors.New("use a fully qualified hostname")
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 {
			return "", errors.New("each hostname label must contain 1 to 63 characters")
		}
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", errors.New("use a DNS hostname instead of an IP address")
	}
	apex, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return "", errors.New("use a fully qualified hostname below a public suffix")
	}
	if scope == "apex_wildcard" {
		return apex, nil
	}
	return host, nil
}

func (r *bedrockCertificateResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg certificateResourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	switch cfg.Type.ValueString() {
	case "managed":
		if !cfg.Hostname.IsUnknown() {
			if _, err := certificateName(cfg.Hostname.ValueString(), "hostname_only"); err != nil {
				resp.Diagnostics.AddAttributeError(path.Root("hostname"), "Invalid managed certificate hostname", err.Error())
			}
		}
		if configured(cfg.CertificateWO) || configured(cfg.PrivateKeyWO) || configured(cfg.ChainWO) || configured(cfg.UploadVersion) {
			resp.Diagnostics.AddError("Unexpected upload arguments", "For a managed certificate, configure hostname and optionally scope. Omit all PEM arguments and upload_version.")
		}
	case "uploaded":
		if configured(cfg.Hostname) || configured(cfg.Scope) {
			resp.Diagnostics.AddError("Unexpected managed certificate arguments", "An uploaded certificate takes its DNS names from the leaf. Omit hostname and scope.")
		}
		if (configured(cfg.CertificateWO) && cfg.PrivateKeyWO.IsNull()) || (configured(cfg.PrivateKeyWO) && cfg.CertificateWO.IsNull()) || (configured(cfg.ChainWO) && cfg.CertificateWO.IsNull()) {
			resp.Diagnostics.AddError("Incomplete certificate upload", "Supply certificate_wo and private_key_wo together, with an optional chain_wo.")
		}
	}
}

// Defaults depend on type. Keep the scope of imported managed certificates
// and the last rotation counter when either setting is subsequently omitted.
func (r *bedrockCertificateResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	var cfg, prior certificateResourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	creating := req.State.Raw.IsNull()
	if !creating {
		resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	}
	if resp.Diagnostics.HasError() || cfg.Type.IsUnknown() {
		return
	}
	switch cfg.Type.ValueString() {
	case "managed":
		scope := cfg.Scope
		if scope.IsNull() {
			scope = prior.Scope
			if scope.IsNull() {
				scope = types.StringValue("apex_wildcard")
			}
			resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("scope"), scope)...)
		}
		if !creating && prior.Type.Equal(cfg.Type) {
			if !scope.Equal(prior.Scope) {
				resp.RequiresReplace = append(resp.RequiresReplace, path.Root("scope"))
			}
			if !cfg.Hostname.Equal(prior.Hostname) {
				before, errBefore := certificateName(prior.Hostname.ValueString(), prior.Scope.ValueString())
				after, errAfter := certificateName(cfg.Hostname.ValueString(), scope.ValueString())
				if errBefore != nil || errAfter != nil || before != after {
					resp.RequiresReplace = append(resp.RequiresReplace, path.Root("hostname"))
				}
			}
		}
	case "uploaded":
		version := cfg.UploadVersion
		if version.IsNull() {
			version = prior.UploadVersion
			if version.IsNull() {
				version = types.Int64Value(1)
			}
			resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("upload_version"), version)...)
		}
		// An import without a version adopts the first configured baseline locally.
		rotating := !creating && prior.Type.Equal(cfg.Type) && !prior.UploadVersion.IsNull() && !version.Equal(prior.UploadVersion)
		if rotating {
			resp.RequiresReplace = append(resp.RequiresReplace, path.Root("upload_version"))
		}
		// An existing upload can be imported and refreshed without its key.
		// The protocol does not expose a CLI's reason for replacement.
		// Check new uploads and replacements as far as the plan permits.
		if creating || rotating || !prior.Type.Equal(cfg.Type) || !prior.NetworkID.Equal(cfg.NetworkID) {
			if cfg.CertificateWO.IsNull() || cfg.PrivateKeyWO.IsNull() {
				resp.Diagnostics.AddError("Invalid Bedrock certificate upload", missingUploadMaterial)
				return
			}
			if cfg.CertificateWO.IsUnknown() || cfg.PrivateKeyWO.IsUnknown() || cfg.ChainWO.IsUnknown() {
				resp.Diagnostics.AddWarning("Certificate upload inputs are unknown", "The PEM material can only be checked during apply. Replacing an existing certificate may delete it before validation. Check the inputs and keep a backup.")
				return
			}
			if _, err := cfg.request(types.StringNull()); err != nil {
				resp.Diagnostics.AddError("Invalid Bedrock certificate upload", err.Error())
			}
		}
	}
}

// request builds the wire payload from configuration. The framework removes
// write-only arguments from the plan. Keep the public names separately so an
// id-less response can be reconciled without comparing or persisting PEM.
type certificateRequest struct {
	payload json.RawMessage
	kind    string
	names   []string
}

func (m certificateResourceModel) request(scope types.String) (certificateRequest, error) {
	req := certificateRequest{kind: m.Type.ValueString()}
	b := body{"type": req.kind}
	switch req.kind {
	case "managed":
		host, err := certificateName(m.Hostname.ValueString(), scope.ValueString())
		if err != nil {
			return certificateRequest{}, err
		}
		req.names = []string{host}
		if scope.ValueString() == "apex_wildcard" {
			req.names = append(req.names, "*."+host)
		}
		b["hostname"] = m.Hostname.ValueString()
		b.putString("scope", scope, types.StringNull())
	case "uploaded":
		if !configured(m.CertificateWO) || !configured(m.PrivateKeyWO) || m.ChainWO.IsUnknown() {
			return certificateRequest{}, errors.New(missingUploadMaterial)
		}
		b["certificate"] = m.CertificateWO.ValueString()
		b["private_key"] = m.PrivateKeyWO.ValueString()
		b.putString("chain", m.ChainWO, types.StringNull())
	default:
		return certificateRequest{}, errors.New("choose managed or uploaded")
	}
	encoded, err := json.Marshal(b)
	if err != nil || len(encoded) > maxCertificateBody {
		return certificateRequest{}, errors.New("the JSON certificate request must not exceed 1 MiB")
	}
	if req.kind == "uploaded" {
		req.names, err = validateUpload(m.CertificateWO.ValueString(), m.PrivateKeyWO.ValueString(), m.ChainWO.ValueString(), time.Now())
		if err != nil {
			return certificateRequest{}, err
		}
	}
	req.payload = encoded
	return req, nil
}

// Never include a parser error or PEM block in a diagnostic. TCPShield decides
// whether a validly encoded intermediate chain is publicly trusted.
func validateUpload(cert, key, chain string, now time.Time) ([]string, error) {
	if !onePEMBlock(cert, "CERTIFICATE") || !onePEMBlock(key, "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY") {
		return nil, errors.New("supply one leaf CERTIFICATE block and one unencrypted RSA, EC or PKCS#8 private key block")
	}
	pair, err := tls.X509KeyPair([]byte(cert), []byte(key))
	if err != nil {
		return nil, errors.New("the leaf certificate and private key must be valid and match")
	}
	leaf := pair.Leaf
	if leaf == nil {
		// X509KeyPair can omit Leaf when x509keypairleaf is disabled.
		leaf, err = x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return nil, errors.New("the leaf certificate must be valid")
		}
	}
	// Never upload a CA private key. This local precaution is independent of
	// TCPShield's decision to accept an untrusted intermediate chain.
	if leaf.IsCA {
		return nil, errors.New("use an end-entity certificate (CA:FALSE). Never upload a CA private key")
	}
	if len(leaf.DNSNames) == 0 || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, errors.New("the leaf must be a currently valid server certificate with at least one DNS name")
	}
	// Refuse a request we could never reconcile with the API after upload.
	if len(normalizedNames(leaf.DNSNames)) == 0 {
		return nil, errors.New("the provider cannot verify all DNS names on this leaf. Check their DNS encoding before uploading")
	}
	if len(leaf.ExtKeyUsage)+len(leaf.UnknownExtKeyUsage) > 0 && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return nil, errors.New("the leaf certificate's extended key usage excludes TLS server authentication")
	}
	switch k := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return nil, errors.New("the RSA key must contain at least 2048 bits")
		}
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() {
			return nil, errors.New("use a P-256 or P-384 EC key")
		}
	default:
		return nil, errors.New("only RSA and EC keys are supported")
	}
	rest := bytes.TrimSpace([]byte(chain))
	for len(rest) > 0 {
		block, remaining := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) ||
			bytes.Count(rest[:len(rest)-len(remaining)], []byte("-----BEGIN ")) != 1 {
			return nil, errors.New("chain_wo accepts only PEM intermediate CERTIFICATE blocks")
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return nil, errors.New("chain_wo must contain valid intermediate certificates")
		}
		rest = bytes.TrimSpace(remaining)
	}
	return leaf.DNSNames, nil
}

func onePEMBlock(value string, allowed ...string) bool {
	v := strings.TrimSpace(value)
	if !strings.HasPrefix(v, "-----BEGIN ") || strings.Count(v, "-----BEGIN ") != 1 {
		return false
	}
	block, rest := pem.Decode([]byte(v))
	return block != nil && len(rest) == 0 && len(block.Headers) == 0 && slices.Contains(allowed, block.Type)
}
