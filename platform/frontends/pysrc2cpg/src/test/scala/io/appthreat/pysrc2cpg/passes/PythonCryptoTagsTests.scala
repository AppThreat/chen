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

  "Python calls that name their own algorithm" should:

    def algorithmsOf(source: String) =
      val cpg = code(source.stripMargin)
      new EasyTagsPass(cpg).createAndApply()
      cpg.call.where(_.tag.nameExact("crypto-algorithm")).methodFullName
          .map(_.stripSuffix(".__init__")).toSet

    "tag key generation and key loading of `cryptography`" in:
      val asymmetric = "cryptography.hazmat.primitives.asymmetric"
      val aead       = "cryptography.hazmat.primitives.ciphers.aead"
      (algorithmsOf("""
        |from cryptography.hazmat.primitives.asymmetric import rsa, dsa, dh, ec, mldsa
        |from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
        |from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey as XK
        |from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
        |import cryptography.hazmat.primitives.asymmetric.ed25519 as ed
        |from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
        |from cryptography.fernet import Fernet
        |
        |def keys(data, n):
        |    rsa.generate_private_key(public_exponent=65537, key_size=2048)
        |    dsa.generate_private_key(key_size=2048)
        |    dh.generate_parameters(generator=2, key_size=2048)
        |    ec.derive_private_key(n, n)
        |    X25519PublicKey.from_public_bytes(data)
        |    XK.from_private_bytes(data)
        |    ed.Ed25519PublicKey.from_public_bytes(data)
        |    MLKEM768PrivateKey.generate()
        |    mldsa.MLDSA65PrivateKey.generate()
        |    AESGCM.generate_key(bit_length=256)
        |    ChaCha20Poly1305.generate_key()
        |    Fernet.generate_key()
        |""") should contain).allOf(
        s"$asymmetric.rsa.generate_private_key",
        s"$asymmetric.dsa.generate_private_key",
        s"$asymmetric.dh.generate_parameters",
        s"$asymmetric.ec.derive_private_key",
        s"$asymmetric.x25519.X25519PublicKey.from_public_bytes",
        s"$asymmetric.x25519.X25519PrivateKey.from_private_bytes",
        s"$asymmetric.ed25519.Ed25519PublicKey.from_public_bytes",
        s"$asymmetric.mlkem.MLKEM768PrivateKey.generate",
        s"$asymmetric.mldsa.MLDSA65PrivateKey.generate",
        s"$aead.AESGCM.generate_key",
        s"$aead.ChaCha20Poly1305.generate_key",
        "cryptography.fernet.Fernet.generate_key"
      )

    "tag PyNaCl, PyCryptodome, pyOpenSSL and ecdsa keys and boxes" in:
      (algorithmsOf("""
        |import nacl.public
        |from nacl.secret import SecretBox
        |from nacl.signing import SigningKey
        |from nacl.public import PrivateKey, Box
        |from nacl.pwhash import argon2id
        |from Crypto.PublicKey import RSA, ECC, DSA
        |from Crypto.Protocol import KDF
        |from OpenSSL import crypto
        |import ecdsa
        |
        |def keys(k, p, d):
        |    SecretBox(k)
        |    SigningKey.generate()
        |    PrivateKey.generate()
        |    Box(k, p)
        |    nacl.public.SealedBox(k)
        |    argon2id.kdf(32, p, d)
        |    RSA.generate(2048)
        |    ECC.generate(curve="P-256")
        |    DSA.generate(2048)
        |    KDF.PBKDF2(p, d)
        |    crypto.PKey().generate_key(crypto.TYPE_RSA, 2048)
        |    ecdsa.SigningKey.generate()
        |""") should contain).allOf(
        "nacl.secret.SecretBox",
        "nacl.signing.SigningKey.generate",
        "nacl.public.PrivateKey.generate",
        "nacl.public.Box",
        "nacl.public.SealedBox",
        "nacl.pwhash.argon2id.kdf",
        "Crypto.PublicKey.RSA.generate",
        "Crypto.PublicKey.ECC.generate",
        "Crypto.PublicKey.DSA.generate",
        "Crypto.Protocol.KDF.PBKDF2",
        "OpenSSL.crypto.PKey.generate_key",
        "ecdsa.SigningKey.generate"
      )

    "tag password hashing and key derivation" in:
      (algorithmsOf("""
        |import bcrypt
        |import hashlib
        |from hashlib import scrypt as derive
        |from argon2 import PasswordHasher, low_level
        |from passlib.hash import sha512_crypt
        |from cryptography.hazmat.primitives.twofactor.totp import TOTP
        |
        |def passwords(p, d, k):
        |    bcrypt.hashpw(p, d)
        |    hashlib.pbkdf2_hmac("sha256", p, d, 1)
        |    derive(p, salt=d, n=2, r=8, p=1)
        |    PasswordHasher()
        |    low_level.hash_secret(p, d)
        |    sha512_crypt.hash(p)
        |    TOTP(k, 6, d, 30)
        |""") should contain).allOf(
        "bcrypt.hashpw",
        "hashlib.pbkdf2_hmac",
        "hashlib.scrypt",
        "argon2.PasswordHasher",
        "argon2.low_level.hash_secret",
        "passlib.hash.sha512_crypt.hash",
        "cryptography.hazmat.primitives.twofactor.totp.TOTP"
      )

    "tag a `Cipher` that is built with its algorithm and mode, and key wraps" in:
      val cpg = code("""
        |from cryptography.hazmat.primitives import keywrap
        |from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
        |from cryptography.hazmat.primitives.ciphers.modes import CTR
        |from passlib.context import CryptContext
        |
        |class S:
        |    def __init__(self, key, iv, kek):
        |        self.cipher = Cipher(algorithms.AES(key), CTR(iv))
        |        self.wrapped = keywrap.aes_key_unwrap(kek, key)
        |        self.context = CryptContext(schemes=["bcrypt"])
        |""".stripMargin)
      new EasyTagsPass(cpg).createAndApply()

      def tagsOf(name: String) = cpg.call.nameExact(name).tag.name.toSet
      tagsOf("Cipher") should contain("crypto-algorithm")
      tagsOf("AES") should contain("crypto-algorithm")
      tagsOf("CTR") should contain("crypto-algorithm")
      tagsOf("aes_key_unwrap") should contain.allOf("crypto-algorithm", "crypto-generate")
      tagsOf("CryptContext") should contain("crypto-algorithm")

    "tag an algorithm instantiated in a class body" in:
      algorithmsOf("""
        |from cryptography.hazmat.primitives.hashes import SHA1 as Digest
        |
        |class H:
        |    ALG = Digest()
        |""") shouldBe Set("cryptography.hazmat.primitives.hashes.SHA1")

    "not tag calls and classes that name no algorithm" in:
      algorithmsOf("""
        |import bcrypt
        |import os
        |import nacl.utils
        |from nacl.encoding import HexEncoder
        |from nacl.exceptions import BadSignatureError
        |from cryptography import x509
        |from cryptography.hazmat.primitives import hashes, serialization
        |from cryptography.hazmat.primitives.ciphers import Cipher
        |from Crypto.Util.Padding import pad
        |from Crypto.Random import get_random_bytes
        |from OpenSSL import crypto, SSL
        |from passlib.context import CryptContext
        |from mylib import rsa, SecretBox
        |
        |def run(a, b, ctx):
        |    Cipher(a, b)
        |    hashes.Hash(a)
        |    serialization.NoEncryption()
        |    x509.Name([])
        |    crypto.PKey()
        |    SSL.Context(a)
        |    CryptContext(schemes=[a])
        |    nacl.utils.random(32)
        |    HexEncoder.encode(a)
        |    BadSignatureError()
        |    get_random_bytes(16)
        |    pad(a, 16)
        |    rsa.generate_private_key(key_size=2048)
        |    SecretBox(a)
        |""") shouldBe empty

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
