data "tcpshield_country_firewall_rule" "entry" {
  network_id = data.tcpshield_network.main.id
  id         = 123
}

output "entry_country_code" {
  value = data.tcpshield_country_firewall_rule.entry.country_code
}
