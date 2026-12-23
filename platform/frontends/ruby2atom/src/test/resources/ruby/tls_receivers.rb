require "openssl"
def configure(context, record)
  context.ecdh_curves = "P-256"
  context.min_version = :TLS1_2
  record.min_version = 3
  record.ciphers = "x"
end
