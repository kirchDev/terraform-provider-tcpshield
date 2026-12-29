# Network 42, certificate 123. A managed wildcard imports with its apex hostname.
tofu import tcpshield_bedrock_certificate.play 42/123

# An upload can optionally restore its local rotation counter (here, 7).
# With only the first two parts, the first apply records a local baseline.
tofu import tcpshield_bedrock_certificate.upload 42/456/7
