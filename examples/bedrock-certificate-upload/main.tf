terraform {
  required_version = ">= 1.11.0"
  required_providers {
    tcpshield = {
      source = "kirchdev/tcpshield"
    }
  }
}

# Configure TCPSHIELD_API_KEY in the process environment.
provider "tcpshield" {}

variable "network_id" {
  type = number
}

variable "leaf_pem" {
  type      = string
  sensitive = true
  ephemeral = true
}

variable "key_pem" {
  type      = string
  sensitive = true
  ephemeral = true
}

variable "chain_pem" {
  type      = string
  sensitive = true
  ephemeral = true
  default   = null
}

resource "tcpshield_bedrock_certificate" "upload" {
  network_id     = var.network_id
  type           = "uploaded"
  certificate_wo = var.leaf_pem
  private_key_wo = var.key_pem
  chain_wo       = var.chain_pem

  # Increment to rotate. Keep the PEM available at plan and apply.
  # Overlapping names require deleting the old certificate before upload.
  upload_version = 1
}
