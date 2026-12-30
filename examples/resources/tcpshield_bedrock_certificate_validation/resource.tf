# Apply after publishing the delegation CNAME. If this configuration also
# manages the DNS record, add that record to depends_on below.
resource "tcpshield_bedrock_certificate_validation" "play" {
  network_id      = tcpshield_bedrock_certificate.play.network_id
  certificate_id  = tcpshield_bedrock_certificate.play.id
  timeout_seconds = 600
  # depends_on = [cloudflare_dns_record.delegation]
}

# Wait for certificate issuance before requesting HTTPS on the tunnel.
resource "tcpshield_bedrock_tunnel" "play" {
  network_id      = tcpshield_bedrock_certificate.play.network_id
  backend_set_id  = tcpshield_backend_set.lobby.id
  name            = "bedrock"
  location        = "FRA"
  https_signaling = true
  depends_on      = [tcpshield_bedrock_certificate_validation.play]
}

# A missing or false observation requires checking the tunnel in the panel.
output "bedrock_https_confirmed" {
  value = tcpshield_bedrock_tunnel.play.https_signaling_observed == true
}
