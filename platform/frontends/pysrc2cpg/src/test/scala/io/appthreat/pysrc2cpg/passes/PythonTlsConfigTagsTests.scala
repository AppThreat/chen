package io.appthreat.pysrc2cpg.passes

import io.appthreat.pysrc2cpg.PySrc2CpgFixture
import io.appthreat.x2cpg.passes.taggers.{EasyTagsPass, TlsConfigTags}
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.Expression
import io.shiftleft.semanticcpg.language.*

/** `crypto-tls-config` tags for Python (AppThreat/chen#362), with the places that must not be
  * tagged.
  */
class PythonTlsConfigTagsTests extends PySrc2CpgFixture(
      withOssDataflow = false,
      typeRecoveryConfig = PySrc2CpgFixture.shippedTypeRecoveryConfig
    ):

  private def settings(cpg: Cpg): List[(String, String)] =
      cpg.tag.nameExact(TlsConfigTags.TagName).l
          .filter(tag => TlsConfigTags.SettingKinds.contains(tag.value))
          .flatMap(tag => tag._taggedByIn.collectAll[Expression].code.l.map(tag.value -> _))

  private def constants(cpg: Cpg): Set[String] =
      cpg.tag.nameExact(TlsConfigTags.TagName).value.l
          .filterNot(TlsConfigTags.SettingKinds.contains)
          .toSet

  private lazy val cpg =
    val built = code(
      """import ssl
      |import urllib3
      |from ssl import TLSVersion, PROTOCOL_TLSv1
      |from urllib3.util.ssl_ import create_urllib3_context
      |from requests.adapters import HTTPAdapter
      |import requests
      |
      |MIN = ssl.TLSVersion.TLSv1
      |CIPHERS = "DES-CBC3-SHA:HIGH"
      |
      |def legacy():
      |    ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
      |    ctx.minimum_version = MIN
      |    ctx.maximum_version = TLSVersion.TLSv1_2
      |    ctx.set_ciphers(CIPHERS)
      |    ctx.set_ecdh_curve("prime256v1")
      |    ctx.set_groups("X25519MLKEM768:X25519")
      |    ctx.options |= ssl.OP_NO_TLSv1_3
      |    return ctx
      |
      |def modern(v):
      |    ctx = ssl.create_default_context()
      |    ctx.minimum_version = v
      |    local = "secp384r1"
      |    ctx.set_ecdh_curve(local)
      |    u = create_urllib3_context(ssl_version=PROTOCOL_TLSv1, ciphers="AES128-SHA")
      |    pool = urllib3.PoolManager(ssl_context=ctx)
      |    return ctx
      |
      |class Adapter(HTTPAdapter):
      |    def init_poolmanager(self, *args, **kwargs):
      |        kwargs["ssl_context"] = legacy()
      |        return super().init_poolmanager(*args, **kwargs)
      |
      |class Other:
      |    def __init__(self):
      |        self.minimum_version = 1
      |    def set_ciphers(self, x):
      |        pass
      |
      |def neg():
      |    o = Other()
      |    o.minimum_version = 2
      |    o.set_ciphers("RC4")
      |    s = "ssl.SSLContext(ssl.PROTOCOL_TLSv1)"  # ctx.set_ciphers
      |    return s
      |
      |class Server:
      |    def __init__(self):
      |        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
      |        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_3
      |""".stripMargin,
      "app.py"
    )
    new EasyTagsPass(built).createAndApply()
    built
  end cpg

  "Python TLS setting tagging" should {
      "tag each call and assignment with the kind of setting, and nothing else" in {
          settings(cpg) should contain theSameElementsAs List(
            "protocol"      -> """ssl.SSLContext(ssl.PROTOCOL_TLSv1)""",
            "protocol"      -> """ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)""",
            "min-version"   -> """ctx.minimum_version = MIN""",
            "max-version"   -> """ctx.maximum_version = TLSVersion.TLSv1_2""",
            "cipher-suites" -> """ctx.set_ciphers(CIPHERS)""",
            "groups"        -> """ctx.set_ecdh_curve("prime256v1")""",
            "groups"        -> """ctx.set_groups("X25519MLKEM768:X25519")""",
            "options"       -> """ctx.options |= ssl.OP_NO_TLSv1_3""",
            "context"       -> """ssl.create_default_context()""",
            "min-version"   -> """ctx.minimum_version = v""",
            "groups"        -> """ctx.set_ecdh_curve(local)""",
            "context-options" -> """create_urllib3_context(ssl_version = PROTOCOL_TLSv1, ciphers = "AES128-SHA")""",
            "context-use" -> """urllib3.PoolManager(ssl_context = ctx)""",
            "context-use" -> """kwargs["ssl_context"] = legacy()""",
            "min-version" -> """self.ctx.minimum_version = ssl.TLSVersion.TLSv1_3"""
          )
      }

      "tag the TLS constants with their names" in {
          constants(cpg) shouldBe Set(
            "ssl.TLSVersion.TLSv1",
            "ssl.PROTOCOL_TLSv1",
            "ssl.TLSVersion.TLSv1_2",
            "ssl.OP_NO_TLSv1_3",
            "ssl.PROTOCOL_TLS_SERVER",
            "ssl.TLSVersion.TLSv1_3"
          )
      }

      "judge an untyped receiver by the import and by how it was defined" in {
          val built = code(
            """
              |import ssl
              |
              |def configure(context, server, group):
              |    context.set_ciphers("AES128-SHA")
              |    context.minimum_version = ssl.TLSVersion.TLSv1_2
              |    server.minimum_version = 2
              |    group.set_groups("a,b")
              |""".stripMargin,
            "helpers.py"
          ).moreCode(
            """
              |def neg(context):
              |    context.set_ciphers("x")
              |    context.minimum_version = TLSVersion.TLSv1
              |""".stripMargin,
            "plain.py"
          ).cpg
          new EasyTagsPass(built).createAndApply()

          settings(built) should contain theSameElementsAs List(
            "cipher-suites" -> """context.set_ciphers("AES128-SHA")""",
            "min-version"   -> """context.minimum_version = ssl.TLSVersion.TLSv1_2"""
          )
      }

      "keep the tags of the algorithm and operation taggers as they were" in {
          val built = code(
            """
              |import hashlib
              |import ssl
              |
              |ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
              |hashlib.sha256(b"x")
              |""".stripMargin,
            "both.py"
          )
          new EasyTagsPass(built).createAndApply()
          built.call.nameExact("sha256").tag.name.toSet should not contain TlsConfigTags.TagName
          built.call.nameExact("sha256").tag.name.toSet should contain("crypto-algorithm")
      }

      "tag every assignment to the options of a context, and none of another object" in {
          val built = code(
            """
              |import ssl
              |
              |class Other:
              |    options = 0
              |
              |def configure(mask):
              |    ctx = ssl.create_default_context()
              |    ctx.options &= ~ssl.OP_NO_TLSv1
              |    ctx.options &= ~mask
              |    o = Other()
              |    o.options &= ~mask
              |""".stripMargin,
            "options.py"
          )
          new EasyTagsPass(built).createAndApply()

          settings(built).filter(_._1 == "options").map(_._2) should contain theSameElementsAs List(
            "ctx.options &= ~ssl.OP_NO_TLSv1",
            "ctx.options &= ~mask"
          )
      }
  }
end PythonTlsConfigTagsTests
