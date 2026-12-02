package io.appthreat.javasrc2cpg.querying

import io.appthreat.javasrc2cpg.testfixtures.JavaSrcCode2CpgFixture
import io.appthreat.x2cpg.passes.taggers.EasyTagsPass
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.semanticcpg.language.*

/** Crypto sources (`crypto-algorithm`) and sinks (`crypto-generate`) tagged by [[EasyTagsPass]] for
  * Java, including `java.security`, `javax.crypto`, post-quantum algorithm names, and negative
  * cases (AppThreat/chen#355).
  */
class JavaCryptoTagsTests extends JavaSrcCode2CpgFixture:

  private def tagged(cpg: Cpg): Cpg =
    new EasyTagsPass(cpg).createAndApply()
    cpg

  "Java crypto tagging" should {
      "tag java.security and javax.crypto operations and algorithm literals, including post-quantum names" in {
          val cpg = tagged(code(
            """package demo;
              |
              |import java.security.KeyFactory;
              |import java.security.KeyPairGenerator;
              |import java.security.MessageDigest;
              |import java.security.PrivateKey;
              |import java.security.PublicKey;
              |import java.security.Signature;
              |import java.security.spec.PKCS8EncodedKeySpec;
              |import javax.crypto.Cipher;
              |import javax.crypto.KeyAgreement;
              |import javax.crypto.KeyGenerator;
              |import javax.crypto.Mac;
              |import javax.crypto.SecretKey;
              |import javax.crypto.spec.GCMParameterSpec;
              |
              |public class Crypto {
              |  public byte[] seal(byte[] data, byte[] iv) throws Exception {
              |    KeyGenerator kg = KeyGenerator.getInstance("AES");
              |    kg.init(256);
              |    SecretKey key = kg.generateKey();
              |    Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
              |    c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
              |    return c.doFinal(data);
              |  }
              |
              |  public byte[] legacy(byte[] data, SecretKey key) throws Exception {
              |    Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding");
              |    c.init(Cipher.ENCRYPT_MODE, key);
              |    return c.doFinal(data);
              |  }
              |
              |  public byte[] wrapKey(SecretKey wrapping, SecretKey target) throws Exception {
              |    Cipher c = Cipher.getInstance("AESWrap");
              |    c.init(Cipher.WRAP_MODE, wrapping);
              |    return c.wrap(target);
              |  }
              |
              |  public byte[] tag(byte[] data, SecretKey key) throws Exception {
              |    Mac m = Mac.getInstance("HmacSHA256");
              |    m.init(key);
              |    return m.doFinal(data);
              |  }
              |
              |  public byte[] digest(byte[] data) throws Exception {
              |    return MessageDigest.getInstance("SHA-256").digest(data);
              |  }
              |
              |  public byte[] sign(byte[] data) throws Exception {
              |    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
              |    kpg.initialize(2048);
              |    Signature s = Signature.getInstance("SHA256withRSA");
              |    s.initSign(kpg.generateKeyPair().getPrivate());
              |    s.update(data);
              |    return s.sign();
              |  }
              |
              |  public boolean verifySig(byte[] data, byte[] sig, PublicKey pub) throws Exception {
              |    Signature s = Signature.getInstance("Ed25519");
              |    s.initVerify(pub);
              |    s.update(data);
              |    return s.verify(sig);
              |  }
              |
              |  public PrivateKey loadKey(byte[] pkcs8) throws Exception {
              |    KeyFactory kf = KeyFactory.getInstance("EC");
              |    return kf.generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
              |  }
              |
              |  public byte[] agree(PrivateKey priv, PublicKey pub) throws Exception {
              |    KeyAgreement ka = KeyAgreement.getInstance("X25519");
              |    ka.init(priv);
              |    ka.doPhase(pub, true);
              |    return ka.generateSecret();
              |  }
              |
              |  public void pqc() throws Exception {
              |    KeyPairGenerator.getInstance("ML-KEM").generateKeyPair();
              |    KeyPairGenerator.getInstance("ML-DSA").generateKeyPair();
              |    KeyPairGenerator.getInstance("SLH-DSA").generateKeyPair();
              |    KeyPairGenerator.getInstance("EdDSA").generateKeyPair();
              |    KeyPairGenerator.getInstance("Ed448").generateKeyPair();
              |  }
              |}
              |""".stripMargin,
            "Crypto.java"
          ))

          val cryptoGenCalls = cpg.call.where(_.tag.nameExact("crypto-generate")).name.toSet
          (cryptoGenCalls should contain).allOf(
            "generateKey",
            "doFinal",
            "wrap",
            "digest",
            "generateKeyPair",
            "sign",
            "verify",
            "generatePrivate",
            "generateSecret"
          )

          val algoLiterals = cpg.literal.where(_.tag.nameExact("crypto-algorithm")).code.toSet
          (algoLiterals should contain).allOf(
            "\"AES\"",
            "\"AES/GCM/NoPadding\"",
            "\"DESede/CBC/PKCS5Padding\"",
            "\"AESWrap\"",
            "\"HmacSHA256\"",
            "\"SHA-256\"",
            "\"RSA\"",
            "\"SHA256withRSA\"",
            "\"Ed25519\"",
            "\"EC\"",
            "\"X25519\"",
            "\"ML-KEM\"",
            "\"ML-DSA\"",
            "\"SLH-DSA\"",
            "\"EdDSA\"",
            "\"Ed448\""
          )
      }

      "not tag non-crypto sign/digest calls or ordinary words sharing a short prefix" in {
          val cpg = tagged(code(
            """package demo;
              |
              |public class Document {
              |  public String sign(String body) { return body; }
              |  public String digest(String body) { return body; }
              |
              |  public String run() {
              |    String a = "ECHO";
              |    String b = "EC2";
              |    String c = "DESCRIBE";
              |    String d = "IDEAL";
              |    String e = "aria-label";
              |    String f = "idea";
              |    String g = "des";
              |    return sign(a + b) + digest(c + d) + e + f + g;
              |  }
              |}
              |""".stripMargin,
            "Document.java"
          ))

          cpg.call.where(_.tag.nameExact("crypto-generate")).l shouldBe empty
          cpg.call.where(_.tag.nameExact("crypto")).l shouldBe empty
          cpg.literal.where(_.tag.nameExact("crypto-algorithm")).l shouldBe empty
      }
  }
end JavaCryptoTagsTests
