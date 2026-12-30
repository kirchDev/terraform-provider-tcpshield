<div align="center">

# 🛡️ terraform-provider-tcpshield

**Manage TCPShield networks, domains, backend sets, firewalls, Bedrock certificates and tunnels with OpenTofu or Terraform**

[![Release](https://img.shields.io/github/v/release/kirchDev/terraform-provider-tcpshield?style=flat-square&label=release&color=1E88E5)](https://github.com/kirchDev/terraform-provider-tcpshield/releases/latest)
[![OpenTofu Registry](https://img.shields.io/badge/opentofu-kirchdev%2Ftcpshield-FFDA18?style=flat-square&logo=opentofu&logoColor=black)](https://search.opentofu.org/provider/kirchdev/tcpshield/latest)
[![Terraform Registry](https://img.shields.io/badge/terraform-kirchdev%2Ftcpshield-7b42bc?style=flat-square&logo=terraform&logoColor=white)](https://registry.terraform.io/providers/kirchDev/tcpshield/latest)
[![Tests](https://img.shields.io/github/actions/workflow/status/kirchDev/terraform-provider-tcpshield/ci.yml?branch=main&style=flat-square&label=tests)](https://github.com/kirchDev/terraform-provider-tcpshield/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/github/license/kirchDev/terraform-provider-tcpshield?style=flat-square&color=1E88E5)](LICENSE)

</div>

---

```hcl
resource "tcpshield_domain" "play" {
  network_id     = tcpshield_network.main.id
  name           = "play.example.com"
  backend_set_id = tcpshield_backend_set.lobby.id
}
```

Declare DDoS protection in HCL. The [coverage guide](API_COVERAGE.md) maps the provider to the [TCPShield REST API](https://swagger.tcpshield.com/) and documents its limits.

> [!IMPORTANT]
> **Pre-1.0.** Check [test status](#-test-status) before using features that require a higher plan. Pin a release that includes the resources you need. The October 2026 certificate endpoints were added after provider 0.1.2.

> [!WARNING]
> **Breaking change for network outputs after 0.1.2.** `webhook_url` is now sensitive on the network resource and both network data sources. If an existing root output is not yet marked sensitive, even switching to public fields can expose the old URL in the plan. Follow the [upgrade steps](API_COVERAGE.md#upgrading-from-012) to save and verify `sensitive = true` in state under the original name before changing or removing the output. The old constraint `~> 0.1` also allows 0.2.0.

## 📦 Install & run

This network and backend example stays on the 0.1.x release line. For Bedrock certificates and the other additions, select a published release that includes them and pin its minor line. The empty provider block reads the API key from `TCPSHIELD_API_KEY`.

```hcl
terraform {
  required_providers {
    tcpshield = {
      source  = "kirchdev/tcpshield"
      version = "~> 0.1.2"
    }
  }
}

provider "tcpshield" {}

resource "tcpshield_network" "main" {
  name      = "play.example.com"
  vpn_block = true
}

resource "tcpshield_backend_set" "lobby" {
  network_id = tcpshield_network.main.id
  name       = "lobby"
  backends   = ["203.0.113.10:25565"]
}
```

```bash
export TCPSHIELD_API_KEY="..."   # TCPShield panel → Account → API
tofu plan
```

## ✨ Features

- **🛡️ API coverage** — 12 resources and 31 data sources cover 61 API operations. Four account credential operations are excluded.
- **🔐 Bedrock HTTPS** — request a managed certificate or upload your own, then enable NetherNet signaling on your tunnel.
- **🔍 Verified against the live API** — the spec is loose about shapes; the provider follows what the API actually does (PATCHes that behave like PUTs, reads without ids, zero values silently ignored) and guards those traps with plan-time validation.
- **🧭 Import** — every resource supports import. See each resource's documentation for its id format.
- **🎯 Optional settings** — Omitted settings generally retain their live values. Tunnel updates [recheck unchanged HTTPS signaling](API_COVERAGE.md#confirming-https-signaling) even when explicitly configured. If no value has ever been requested or reported, omitting `https_signaling` produces a warning on update. TCPShield may then reset the panel setting.
- **🚀 OpenTofu & Terraform** — published as `kirchdev/tcpshield` on both registries.

## 🗺️ Coverage

See [operation and field coverage](API_COVERAGE.md) for all paths, changes since 0.1.2 and migration guidance.

<details>
<summary>Resources & data sources</summary>

- **Networks** — `tcpshield_network`; data sources `tcpshield_network(s)`, `tcpshield_analytics` (needs analytics on the account).
- **Backends & domains** — `tcpshield_backend_set`, `tcpshield_domain`; data sources `tcpshield_backend_set(s)`, `tcpshield_domain(s)`, `tcpshield_domain_preverify`, `tcpshield_domain_verification`.
- **Firewalls** — `tcpshield_firewall_rule` (CIDR), `tcpshield_asn_firewall_rule`, `tcpshield_country_firewall_rule`. Each has a single-entry and a list data source.
- **Bedrock tunnels** — `tcpshield_bedrock_tunnel`; data sources `tcpshield_bedrock_tunnel(s)`, `tcpshield_bedrock_tunnel_locations`.
- **Bedrock certificates** — `tcpshield_bedrock_certificate` and `tcpshield_bedrock_certificate_validation`. Data sources include `tcpshield_bedrock_certificate`, `tcpshield_bedrock_certificates` and `tcpshield_bedrock_certificate_suggestions`.
- **Sentry tunnels** — `tcpshield_sentry_tunnel`, `tcpshield_sentry_tunnel_firewall_rule`; data sources `tcpshield_sentry_tunnel(s)`, `…_locations`, `…_bind_port`, `…_filters`, `…_firewall_rule`, `…_firewall_rules`, `…_setup_script`, `…_analytics`.
- **Account** — `tcpshield_user_profile` (name, phone); data source `tcpshield_user`.

</details>

<details>
<summary>Deliberately left out</summary>

- **`PATCH /user/email`, `POST /user/password`** — login credentials do not belong in a state file.
- **`GET /user/apikey`** — the provider already holds the key; exposing it again only copies a secret into state.
- **`POST /user/apikey/regenerate`** — would invalidate the provider's own credential in the middle of an apply.

</details>

### Bedrock certificates

A [managed certificate](docs/resources/bedrock_certificate.md) exposes the ACME delegation record immediately. Create its CNAME at your DNS provider, then run the [optional validation wait](docs/resources/bedrock_certificate_validation.md). Keep that record for renewal. After issuance, set `https_signaling = true` on the [tunnel](docs/resources/bedrock_tunnel.md). This opt-in switch follows the [NetherNet guide](https://docs.tcpshield.com/premium-features/nethernet) and public panel behavior. It is absent from the published API schema and unverified with API keys. Check `https_signaling_observed` for confirmation. If it is false or null, verify the tunnel in the panel.

For an [uploaded certificate](examples/bedrock-certificate-upload/main.tf), use OpenTofu or Terraform 1.11+ and ephemeral inputs. The provider accepts certificate, private key and chain as write-only arguments. Older clients can still use managed certificates. See [import and rotation](API_COVERAGE.md#import-and-rotation) before importing or replacing an upload.

> [!IMPORTANT]
> A name can be covered only once per network. Replacing a certificate for the same names requires deleting it first. If the upload fails, HTTP fallback can continue until a valid replacement is active. Keep a secure backup and the ephemeral PEM inputs available for both plan and apply. Use `upload_version` to request rotation explicitly.

## 🧪 Test status

All resources and data sources run against a local HTTP mock. The live results below are from earlier checks on a Pro account in October 2026. Newly added fields have mock coverage only.

| Area | Live coverage | Notes |
| --- | --- | --- |
| Networks, backend sets, domains and all three network firewall resources | Verified | Create, update or replacement, import and destroy. Webhooks and verification servers have separate limits below. |
| User profile | Verified | Rename and restore. The test leaves the phone number alone. |
| Network, domain and backend set reads, firewall lists, both domain checks and user summary | Verified | The new individual network firewall lookups and `notifications` are mock-only. |
| Sentry tunnel list, locations, bind port, filters and Bedrock tunnel locations | Verified | Historical read-only checks. New membership and filter details are mock-only. |
| `tcpshield_network.webhook_url` and `verification_server` | Partial | Rejection of an unsupported webhook URL and rejection of the Enterprise feature on Pro. |
| Bedrock tunnels, HTTPS signaling, certificates, validation and certificate data sources | Mock only | The API lists Pro or above for certificate creation. The guide requires Premium or above for Bedrock support. |
| Network analytics | Mock only | Only the 403 response on Pro was verified live. |
| Sentry tunnel and firewall rule lifecycles, detail reads, setup script, analytics and rule lists | Mock only | The test account could not allocate a tunnel. See [Sentry migration](API_COVERAGE.md#sentry-migration). |

## 📚 Documentation

Per-resource docs live under [`docs/`](docs/), generated from the schema with `make docs` (build + export schema + tfplugindocs).

## 🤝 Contributing

PRs welcome. Conventional Commits required (enforced via commitlint). Husky runs the linters/formatters on `git commit`.

> [!TIP]
> `make test` and `TF_ACC=1 go test ./...` (mock acceptance tests, needs `tofu` on PATH) run without an account. The live suite needs one with a free network slot: `TF_ACC=1 TCPSHIELD_LIVE=1 TCPSHIELD_API_KEY=… go test ./internal/provider -run TestLive -v`.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full workflow.

## 🛣️ Versioning

[Semantic Versioning](https://semver.org/) via [bumpthis](https://github.com/kirchDev/bumpthis) — see [CHANGELOG.md](CHANGELOG.md).

## 📄 License

[MIT](LICENSE) © [Titus Kirch](https://github.com/TitusKirch/) / [IT-Dienstleistungen Titus Kirch](https://kirch.dev)
