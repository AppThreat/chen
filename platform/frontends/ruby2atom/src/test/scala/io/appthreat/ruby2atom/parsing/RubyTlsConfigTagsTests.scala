package io.appthreat.ruby2atom.parsing

import io.appthreat.ruby2atom.testfixtures.RubyCode2CpgFixture
import io.appthreat.x2cpg.passes.taggers.{EasyTagsPass, TlsConfigTags}
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.Expression
import io.shiftleft.semanticcpg.language.*

/** `crypto-tls-config` tags for Ruby (AppThreat/chen#362), with the places that must not be tagged.
  */
class RubyTlsConfigTagsTests extends RubyCode2CpgFixture:

  private def settings(cpg: Cpg): List[(String, String)] =
      cpg.tag.nameExact(TlsConfigTags.TagName).l
          .filter(tag => TlsConfigTags.SettingKinds.contains(tag.value))
          .flatMap(tag => tag._taggedByIn.collectAll[Expression].code.l.map(tag.value -> _))

  private def constants(cpg: Cpg): Set[String] =
      cpg.tag.nameExact(TlsConfigTags.TagName).value.l
          .filterNot(TlsConfigTags.SettingKinds.contains)
          .toSet

  private lazy val cpg =
    val built = fixture("tls")
    new EasyTagsPass(built).createAndApply()
    built

  "Ruby TLS setting tagging" should {
      "tag each call and assignment with the kind of setting, and nothing else" in {
          settings(cpg) should contain theSameElementsAs List(
            "min-version"     -> """ctx.min_version = OpenSSL::SSL::TLS1_VERSION""",
            "max-version"     -> """ctx.max_version = :TLS1_2""",
            "cipher-suites"   -> """ctx.ciphers = CIPHERS""",
            "groups"          -> """ctx.ecdh_curves = "P-256:X25519"""",
            "protocol"        -> """ctx.ssl_version = :TLSv1""",
            "min-version"     -> """http.min_version = OpenSSL::SSL::TLS1_VERSION""",
            "protocol"        -> """http.ssl_version = "TLSv1_1"""",
            "context-options" -> """ctx.set_params(min_version: :TLS1_2)"""
          )
      }

      "tag the TLS constants with their names" in {
          constants(cpg) shouldBe Set(
            "OpenSSL::SSL::TLS1_VERSION"
          )
      }

      "tag a parameter only when the attribute or the value says TLS" in {
          val built = fixture("tls_receivers")
          new EasyTagsPass(built).createAndApply()

          settings(built) should contain theSameElementsAs List(
            "groups"      -> """context.ecdh_curves = "P-256"""",
            "min-version" -> "context.min_version = :TLS1_2"
          )
      }

      "tag the options of a context, and not those of another object" in {
          val built = fixture("tls_options")
          new EasyTagsPass(built).createAndApply()

          settings(built).map(_._1) shouldBe List("options", "options")
      }
  }
end RubyTlsConfigTagsTests
