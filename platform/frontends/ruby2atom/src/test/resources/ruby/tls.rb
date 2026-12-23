require "openssl"
require "net/http"
CIPHERS = "DES-CBC3-SHA"
def legacy
  ctx = OpenSSL::SSL::SSLContext.new
  ctx.min_version = OpenSSL::SSL::TLS1_VERSION
  ctx.max_version = :TLS1_2
  ctx.ciphers = CIPHERS
  ctx.ecdh_curves = "P-256:X25519"
  ctx.ssl_version = :TLSv1
  http = Net::HTTP.new("x", 443)
  http.min_version = OpenSSL::SSL::TLS1_VERSION
  http.ssl_version = "TLSv1_1"
  ctx.set_params(min_version: :TLS1_2)
  ctx
end
class Other
  attr_accessor :min_version, :ciphers
end
def neg
  o = Other.new
  o.min_version = 1
  o.ciphers = "RC4"
  s = "ctx.min_version = OpenSSL::SSL::TLS1_VERSION" # ctx.ciphers =
end
