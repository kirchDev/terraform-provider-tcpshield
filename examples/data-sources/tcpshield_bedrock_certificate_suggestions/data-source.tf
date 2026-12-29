data "tcpshield_bedrock_certificate_suggestions" "free" {
  network_id = data.tcpshield_network.main.id
}

# These results change when certificates are issued. Use for discovery only.
output "uncovered_domains" {
  value = data.tcpshield_bedrock_certificate_suggestions.free.suggestions
}
