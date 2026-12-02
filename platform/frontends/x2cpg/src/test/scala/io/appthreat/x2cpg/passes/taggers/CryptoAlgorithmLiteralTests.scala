package io.appthreat.x2cpg.passes.taggers

import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

/** The algorithm-name matcher behind the `crypto-algorithm` literal tags (AppThreat/chen#355). */
class CryptoAlgorithmLiteralTests extends AnyWordSpec with Matchers:

  private def quoted(s: String) = s"\"$s\""

  "a Java string literal" should {
      "name an algorithm when spelled as the JCA spells it, transformation included" in {
          Seq(
            "AES",
            "AES/GCM/NoPadding",
            "AES_256/GCM/NoPadding",
            "DESede",
            "DESEDE",
            "ChaCha20-Poly1305/None/NoPadding",
            "PBEWithHmacSHA256AndAES_256",
            "HmacSHA512/256",
            "SHA256withRSA",
            "SHA256withRSA/PSS",
            "RSA/ECB/OAEPWithSHA-256AndMGF1Padding",
            "Ed25519",
            "ML-KEM-768",
            "TLS",
            "TLSv1.3",
            "secp256r1"
          ).filterNot(n => EasyTagsPass.isCryptoAlgorithmLiteral(quoted(n))) shouldBe empty
      }

      "not name an algorithm for ordinary words in another case" in {
          Seq(
            "aria-label",
            "aria-hidden",
            "idea",
            "ec",
            "dh",
            "des",
            "falcon",
            "serpent",
            "whirlpool",
            "ssl_verify",
            "tls_version",
            "hello"
          ).filter(n => EasyTagsPass.isCryptoAlgorithmLiteral(quoted(n))) shouldBe empty
      }
  }

  "a literal passed to a crypto call" should {
      "name an algorithm in the library's own spelling" in {
          Seq(
            "aes-256-gcm",
            "sha256",
            "bf-cbc",
            "AES-GCM",
            "RSASSA-PKCS1-v1_5",
            "HS256",
            "chacha20-poly1305"
          )
              .filterNot(n =>
                  EasyTagsPass.isCryptoAlgorithmLiteral(quoted(n), anyCase = true)
              ) shouldBe empty
      }
  }
end CryptoAlgorithmLiteralTests
