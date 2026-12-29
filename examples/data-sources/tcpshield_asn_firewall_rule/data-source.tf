data "tcpshield_asn_firewall_rule" "entry" {
  network_id = data.tcpshield_network.main.id
  id         = 123
}

output "entry_asn" {
  value = data.tcpshield_asn_firewall_rule.entry.asn
}
