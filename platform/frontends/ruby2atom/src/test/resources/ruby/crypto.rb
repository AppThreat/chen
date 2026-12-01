class Document
  def sign(data)
    data
  end

  def digest(data)
    data
  end
end

def seal(data, key, iv)
  cipher = OpenSSL::Cipher.new("AES-256-GCM")
  cipher.encrypt
  cipher.key = key
  cipher.iv = iv
  cipher.update(data) + cipher.final
end

def hash_and_mac(key, data)
  h = OpenSSL::Digest.hexdigest("SHA256", data)
  m = OpenSSL::HMAC.hexdigest("SHA256", key, data)
  [h, m]
end

def sign_rsa(data)
  rsa = OpenSSL::PKey::RSA.generate(2048)
  rsa.sign(OpenSSL::Digest.new("SHA256"), data)
end

def token(payload, secret)
  JWT.encode(payload, secret, "HS256")
end

def non_crypto(data)
  doc = Document.new
  doc.sign(data)
  doc.digest(data)
end
