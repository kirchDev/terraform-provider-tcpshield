data "tcpshield_analytics" "users" {
  network_id = data.tcpshield_network.main.id
  metric     = "uniqueUsers"
}

output "unique_users" {
  value = data.tcpshield_analytics.users.value
}

data "tcpshield_analytics" "domains" {
  network_id = data.tcpshield_network.main.id
  metric     = "topDomains"
}

output "ranked_domains" {
  value = data.tcpshield_analytics.domains.top_domains
}
