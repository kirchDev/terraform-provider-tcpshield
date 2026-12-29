data "tcpshield_firewall_rule" "entry" {
  network_id = data.tcpshield_network.main.id
  id         = 123
}

output "entry_cidr" {
  value = data.tcpshield_firewall_rule.entry.cidr
}
