package io.appthreat.pysrc2cpg.passes

import io.appthreat.pysrc2cpg.PySrc2CpgFixture
import io.appthreat.x2cpg.passes.taggers.EasyTagsPass
import io.shiftleft.semanticcpg.language.*

/** Crypto resolution and tagging for Python under the shipped type-recovery config
  * (`enabledDummyTypes = false`), covering `cryptography` factory return types, `hashlib`, `hmac`,
  * `secrets`, `jwt`, and negative cases (AppThreat/chen#355).
  */
class PythonCryptoTagsTests
    extends PySrc2CpgFixture(
      withOssDataflow = false,
      typeRecoveryConfig = PySrc2CpgFixture.shippedTypeRecoveryConfig
    ):

  "Python crypto resolution and tagging" should:

    "resolve cryptography factory calls and tag stdlib, cryptography and jwt operations" in:
      val cpg = code("""
        |import hashlib
        |import hmac
        |import os
        |import secrets
        |import jwt
        |
        |from cryptography.hazmat.primitives import hashes, serialization
        |from cryptography.hazmat.primitives.asymmetric import ec, x25519
        |from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        |from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        |
        |
        |def seal(data):
        |    key = AESGCM.generate_key(bit_length=256)
        |    return AESGCM(key).encrypt(os.urandom(12), data, None)
        |
        |
        |def agree(peer):
        |    mine = x25519.X25519PrivateKey.generate()
        |    shared = mine.exchange(peer)
        |    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"x").derive(shared)
        |
        |
        |def sign_data(data):
        |    key = ec.generate_private_key(ec.SECP256R1())
        |    return key.sign(data, ec.ECDSA(hashes.SHA384()))
        |
        |
        |def load_and_sign(pem, data):
        |    priv = serialization.load_pem_private_key(pem, password=None)
        |    return priv.sign(data)
        |
        |
        |def tag(key, data):
        |    return hmac.new(key, data, hashlib.sha256).digest()
        |
        |
        |def digest_and_token(data, secret):
        |    h = hashlib.sha256(data).hexdigest()
        |    nonce = secrets.token_bytes(16)
        |    tok = jwt.encode({"h": h}, secret, algorithm="HS256")
        |    return tok, nonce
        |""".stripMargin)
      new EasyTagsPass(cpg).createAndApply()

      // Chained submodule classmethod and returned key/hmac object methods must resolve even with
      // dummy types disabled (shipped atom config).
      cpg.call.nameExact("generate").methodFullName.l should contain(
        "cryptography.hazmat.primitives.asymmetric.x25519.X25519PrivateKey.generate"
      )
      cpg.call.nameExact("exchange").methodFullName.l should contain(
        "cryptography.hazmat.primitives.asymmetric.x25519.X25519PrivateKey.exchange"
      )
      cpg.call.nameExact("sign").methodFullName.l should contain(
        "cryptography.hazmat.primitives.asymmetric.ec.EllipticCurvePrivateKey.sign"
      )
      cpg.call.nameExact("sign").methodFullName.l should contain(
        "cryptography.hazmat.primitives.asymmetric.types.PrivateKeyTypes.sign"
      )
      cpg.call.nameExact("digest").methodFullName.l should contain("hmac.HMAC.digest")
      cpg.call.nameExact("hexdigest").methodFullName.l should contain("hashlib._Hash.hexdigest")

      val genCalls = cpg.call.where(_.tag.nameExact("crypto-generate")).name.toSet
      (genCalls should contain).allOf(
        "generate_key",
        "encrypt",
        "generate",
        "exchange",
        "derive",
        "generate_private_key",
        "sign",
        "load_pem_private_key",
        "new",
        "digest",
        "sha256",
        "hexdigest",
        "token_bytes",
        "encode"
      )

      val algoCalls = cpg.call.where(_.tag.nameExact("crypto-algorithm")).code.toSet
      (algoCalls should contain).allOf(
        "AESGCM(key)",
        "hashes.SHA256()",
        "hashes.SHA384()",
        "ec.SECP256R1()",
        "ec.ECDSA(hashes.SHA384())",
        // `hmac.new(key, data, hashlib.sha256)` passes the algorithm as a field access
        "hashlib.sha256",
        "hashlib.sha256(data)",
        "tmp1.generate()"
      )

      cpg.literal.where(_.tag.nameExact("crypto-algorithm")).code.toSet should contain("\"HS256\"")

    "not tag crypto exceptions, serialization options or text encoders as algorithms" in:
      val cpg = code("""
        |from cryptography.exceptions import InvalidSignature
        |from cryptography.hazmat.primitives import serialization
        |from nacl.encoding import HexEncoder
        |
        |def export(key, data):
        |    try:
        |        pem = key.private_bytes(
        |            serialization.Encoding.PEM,
        |            serialization.PrivateFormat.PKCS8,
        |            serialization.NoEncryption(),
        |        )
        |    except InvalidSignature():
        |        pem = None
        |    return pem, HexEncoder.encode(data)
        |""".stripMargin)
      new EasyTagsPass(cpg).createAndApply()

      cpg.call.where(_.tag.nameExact("crypto-algorithm")).code.l shouldBe empty
      cpg.call.nameExact("encode").where(_.tag.nameExact("crypto-generate")).l shouldBe empty

    "not tag sign or digest on a non-crypto class" in:
      val cpg = code("""
        |class Document:
        |    def sign(self, data):
        |        return data
        |
        |    def digest(self, data):
        |        return data
        |
        |
        |def run(data):
        |    doc = Document()
        |    return doc.sign(doc.digest(data))
        |""".stripMargin)
      new EasyTagsPass(cpg).createAndApply()

      cpg.call.where(_.tag.nameExact("crypto")).l shouldBe empty
      cpg.call.where(_.tag.nameExact("crypto-generate")).l shouldBe empty
      cpg.call.where(_.tag.nameExact("crypto-algorithm")).l shouldBe empty
  "PyCryptodome tagging" should:

    "tag the cipher, hash and mode of a `new` call as algorithms and the operations as sinks" in:
      val cpg = code("""
        |from Crypto.Cipher import AES
        |from Cryptodome.Hash import SHA256
        |
        |
        |def seal(key, data):
        |    cipher = AES.new(key, AES.MODE_GCM)
        |    ct, tag = cipher.encrypt_and_digest(data)
        |    h = SHA256.new(data).hexdigest()
        |    return ct, tag, h
        |""".stripMargin)
      new EasyTagsPass(cpg).createAndApply()

      def tagsOf(code: String) = cpg.call.codeExact(code).tag.name.toSet
      tagsOf("AES.new(key, AES.MODE_GCM)") should contain("crypto-algorithm")
      tagsOf("SHA256.new(data)") should contain("crypto-algorithm")
      tagsOf("AES.MODE_GCM") should contain("crypto-algorithm")
      tagsOf("cipher.encrypt_and_digest(data)") should contain("crypto-generate")
      cpg.call.nameExact("hexdigest").tag.name.toSet should contain("crypto-generate")

    "not tag a `new` call of a non-crypto module" in:
      val cpg = code("""
        |from mylib import Widget
        |
        |
        |def build(key):
        |    return Widget.new(key, Widget.MODE_FAST)
        |""".stripMargin)
      new EasyTagsPass(cpg).createAndApply()
      cpg.call.where(_.tag.nameExact("crypto-algorithm")).l shouldBe empty

  "Python type recovery for capitalised module attributes" should:

    "not name a project module's variables after a class" in:
      // The attribute rule exists for classes of external modules (`x25519.X25519PrivateKey`);
      // `conf.SETTINGS` and `conf.Current` are variables of a module defined in the project.
      val cpg = code(
        """
          |class Settings:
          |    def get(self, key):
          |        return key
          |
          |SETTINGS = Settings()
          |Current = Settings()
          |""".stripMargin,
        "conf.py"
      ).moreCode(
        """
          |import conf
          |
          |s = conf.SETTINGS
          |s.get("a")
          |c = conf.Current
          |c.get("b")
          |""".stripMargin,
        "main.py"
      ).cpg
      val types = (cpg.identifier.nameExact("s", "c").typeFullName ++
          cpg.call.nameExact("get").methodFullName).l
      types.filter(t => t.contains(".SETTINGS") || t.contains(".Current")) shouldBe empty

end PythonCryptoTagsTests
