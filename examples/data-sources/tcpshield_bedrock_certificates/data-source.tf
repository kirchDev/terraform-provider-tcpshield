data "tcpshield_bedrock_certificates" "all" {
  network_id = data.tcpshield_network.main.id
}

output "active_certificates" {
  value = [
    for cert in data.tcpshield_bedrock_certificates.all.certificates :
    cert.display_name if cert.status == "active"
  ]
}
