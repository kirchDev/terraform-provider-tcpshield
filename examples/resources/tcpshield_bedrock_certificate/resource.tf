resource "tcpshield_bedrock_certificate" "play" {
  network_id = tcpshield_network.main.id
  type       = "managed"
  hostname   = "play.example.com"
  scope      = "hostname_only"
}

# Create this CNAME at your DNS provider. Keep it DNS-only and in place for renewal.
output "bedrock_validation_cname" {
  value = {
    name   = tcpshield_bedrock_certificate.play.challenge_name
    target = tcpshield_bedrock_certificate.play.delegation_target
  }
}
