package io.appthreat.ruby2atom.parsing

import io.appthreat.ruby2atom.testfixtures.RubyCode2CpgFixture
import io.appthreat.x2cpg.passes.taggers.EasyTagsPass
import io.shiftleft.semanticcpg.language.*

/** Crypto sources (`crypto-algorithm`) and sinks (`crypto-generate`) tagged by [[EasyTagsPass]] for
  * Ruby (`resources/ruby/crypto.rb`), including `OpenSSL::Cipher`, `OpenSSL::Digest`,
  * `OpenSSL::HMAC`, `OpenSSL::PKey`, `JWT`, and negative cases (AppThreat/chen#355).
  */
class RubyCryptoTagsTests extends RubyCode2CpgFixture:

  private lazy val cpg =
    val built = fixture("crypto")
    new EasyTagsPass(built).createAndApply()
    built

  "Ruby crypto tagging" should {
      "tag OpenSSL and JWT operations and their algorithm sources" in {
          val genCalls = cpg.call.where(_.tag.nameExact("crypto-generate")).l
          val genNames = genCalls.map(_.name).toSet
          (genNames should contain).allOf("update", "hexdigest", "generate", "sign", "encode")
          // Zero-arg calls like `cipher.encrypt` / `cipher.final` lower to `<operator>.fieldAccess`.
          genCalls.map(_.code).exists(_.contains("cipher.final")) shouldBe true
          // `cipher.encrypt` only selects the mode (Java's Cipher.init), so it is no sink.
          genCalls.map(_.code).exists(_.contains("cipher.encrypt")) shouldBe false
          cpg.call.codeExact("cipher.encrypt").tag.name.toSet should contain("crypto")
          genCalls.map(_.code).exists(_.contains("cipher.update")) shouldBe true

          val algoLiterals = cpg.literal.where(_.tag.nameExact("crypto-algorithm")).code.toSet
          (algoLiterals should contain).allOf("\"AES-256-GCM\"", "\"SHA256\"", "\"HS256\"")

          cpg.call.nameExact("generate").tag.name.toSet should contain("crypto-algorithm")
      }

      "not tag sign or digest on a non-crypto class" in {
          val signOrDigest = cpg.method.nameExact("non_crypto").call.l
              .filter(c => c.name == "sign" || c.name == "digest")
          signOrDigest should not be empty
          signOrDigest.flatMap(_.tag.name).filter(_.startsWith("crypto")) shouldBe empty
      }
  }
end RubyCryptoTagsTests
