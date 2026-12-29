data "tcpshield_bedrock_certificate" "play" {
  network_id = data.tcpshield_network.main.id
  id         = 123
}

output "renewal_failing" {
  value = data.tcpshield_bedrock_certificate.play.renewal_failing
}
