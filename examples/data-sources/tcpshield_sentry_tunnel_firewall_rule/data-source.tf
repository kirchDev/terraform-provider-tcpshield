data "tcpshield_sentry_tunnel_firewall_rule" "game" {
  id = 123 # Firewall rule id, distinct from filter_id.
}

output "game_protocol" {
  value = data.tcpshield_sentry_tunnel_firewall_rule.game.human_name
}
