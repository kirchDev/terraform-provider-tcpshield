resource "tcpshield_bedrock_tunnel" "bedrock" {
  network_id     = tcpshield_network.main.id
  name           = "bedrock"
  backend_set_id = tcpshield_backend_set.lobby.id
  location       = "FRA"

  # For NetherNet, enable this panel option after the certificate is active.
  # https_signaling = true
  # depends_on      = [tcpshield_bedrock_certificate_validation.play]
}

output "bedrock_address" {
  value = tcpshield_bedrock_tunnel.bedrock.allocated_cname
}

# Null means that TCPShield did not report this panel setting.
output "bedrock_https_observed" {
  value = tcpshield_bedrock_tunnel.bedrock.https_signaling_observed
}
