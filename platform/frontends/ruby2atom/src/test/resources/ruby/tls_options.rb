require "openssl"

def configure
  ctx = OpenSSL::SSL::SSLContext.new
  ctx.options |= OpenSSL::SSL::OP_NO_TLSv1
  ctx.options &= ~OpenSSL::SSL::OP_NO_TLSv1_1
  ctx
end

def neg(parser)
  parser.options |= 1
end
