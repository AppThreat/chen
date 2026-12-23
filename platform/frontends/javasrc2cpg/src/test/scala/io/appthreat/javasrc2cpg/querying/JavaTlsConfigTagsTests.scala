package io.appthreat.javasrc2cpg.querying

import io.appthreat.javasrc2cpg.testfixtures.JavaSrcCode2CpgFixture
import io.appthreat.x2cpg.passes.taggers.{EasyTagsPass, TlsConfigTags}
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.Expression
import io.shiftleft.semanticcpg.language.*

/** `crypto-tls-config` tags for Java (AppThreat/chen#362), with the places that must not be tagged.
  */
class JavaTlsConfigTagsTests extends JavaSrcCode2CpgFixture:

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
      """package demo;
      |import javax.net.ssl.*;
      |import java.util.Properties;
      |import okhttp3.ConnectionSpec;
      |import okhttp3.TlsVersion;
      |import okhttp3.CipherSuite;
      |
      |public class Tls {
      |  static final String OLD = "TLSv1";
      |  private static final String[] GROUPS = {"secp256r1", "x25519"};
      |  String proto = "TLSv1.2";
      |
      |  void legacy(SSLSocket s, SSLEngine e, String p) throws Exception {
      |    SSLContext c = SSLContext.getInstance("TLSv1");
      |    SSLContext d = SSLContext.getInstance(OLD);
      |    SSLContext f = SSLContext.getInstance(p);
      |    SSLParameters sp = new SSLParameters();
      |    sp.setProtocols(new String[]{"TLSv1", OLD});
      |    sp.setNamedGroups(GROUPS);
      |    String[] suites = {"TLS_RSA_WITH_3DES_EDE_CBC_SHA"};
      |    sp.setCipherSuites(suites);
      |    s.setEnabledProtocols(new String[]{proto});
      |    e.setEnabledCipherSuites(suites);
      |    s.setSSLParameters(sp);
      |    System.setProperty("jdk.tls.namedGroups", "secp256r1");
      |    System.setProperty("app.name", "x");
      |    ConnectionSpec spec = new ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
      |      .tlsVersions(TlsVersion.TLS_1_0, TlsVersion.TLS_1_2)
      |      .cipherSuites(CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA)
      |      .build();
      |    SSLContext g = javax.net.ssl.SSLContext.getInstance("TLSv1.3", "SunJSSE");
      |    String t = "SSLContext.getInstance(\"TLSv1\")"; // setProtocols
      |  }
      |
      |  void neg(Local l) {
      |    l.setProtocols(new String[]{"TLSv1"});
      |    l.setNamedGroups(new String[]{"secp256r1"});
      |    Local.getInstance("TLSv1");
      |  }
      |  static class Local {
      |    static Local getInstance(String x) { return null; }
      |    void setProtocols(String[] p) {}
      |    void setNamedGroups(String[] p) {}
      |  }
      |}
      |""".stripMargin,
      "Tls.java"
    )
    new EasyTagsPass(built).createAndApply()
    built
  end cpg

  "Java TLS setting tagging" should {
      "tag each call and assignment with the kind of setting, and nothing else" in {
          settings(cpg) should contain theSameElementsAs List(
            "protocol"      -> """SSLContext.getInstance("TLSv1")""",
            "protocol"      -> """SSLContext.getInstance(OLD)""",
            "protocol"      -> """SSLContext.getInstance(p)""",
            "protocol"      -> """javax.net.ssl.SSLContext.getInstance("TLSv1.3", "SunJSSE")""",
            "protocols"     -> """sp.setProtocols(new String[]{"TLSv1", OLD})""",
            "groups"        -> """sp.setNamedGroups(GROUPS)""",
            "cipher-suites" -> """sp.setCipherSuites(suites)""",
            "protocols"     -> """s.setEnabledProtocols(new String[]{proto})""",
            "cipher-suites" -> """e.setEnabledCipherSuites(suites)""",
            "groups"        -> """System.setProperty("jdk.tls.namedGroups", "secp256r1")""",
            "cipher-suites" -> """cipherSuites(CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA)""",
            "protocols"     -> """tlsVersions(TlsVersion.TLS_1_0, TlsVersion.TLS_1_2)"""
          )
      }

      "tag the TLS constants with their names" in {
          constants(cpg) shouldBe Set(
            "TlsVersion.TLS_1_0",
            "TlsVersion.TLS_1_2",
            "CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA"
          )
      }
  }
end JavaTlsConfigTagsTests
