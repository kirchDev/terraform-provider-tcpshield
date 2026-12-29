data "tcpshield_sentry_tunnel_analytics" "game" {
  tunnel_id = tcpshield_sentry_tunnel.game.id
}

output "peak_bandwidth" {
  value = data.tcpshield_sentry_tunnel_analytics.game.max
}
