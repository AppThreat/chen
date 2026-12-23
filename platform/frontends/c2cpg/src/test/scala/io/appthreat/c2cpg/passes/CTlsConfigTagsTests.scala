package io.appthreat.c2cpg.passes

import better.files.File
import io.appthreat.c2cpg.{C2Cpg, Config}
import io.appthreat.x2cpg.passes.taggers.{EasyTagsPass, TlsConfigTags}
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.Expression
import io.shiftleft.semanticcpg.language.*
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

/** `crypto-tls-config` tags for C and C++ (AppThreat/chen#362), with the places that must not be
  * tagged.
  */
class CTlsConfigTagsTests extends AnyWordSpec with Matchers:

  private def settings(cpg: Cpg): List[(String, String)] =
      cpg.tag.nameExact(TlsConfigTags.TagName).l
          .filter(tag => TlsConfigTags.SettingKinds.contains(tag.value))
          .flatMap(tag => tag._taggedByIn.collectAll[Expression].code.l.map(tag.value -> _))

  private def constants(cpg: Cpg): Set[String] =
      cpg.tag.nameExact(TlsConfigTags.TagName).value.l
          .filterNot(TlsConfigTags.SettingKinds.contains)
          .toSet

  private def withCpg(source: String)(f: Cpg => Unit): Unit =
    val root = File.newTemporaryDirectory("ctlstags")
    val out  = File.newTemporaryFile("ctlstags", ".atom")
    try
      (root / "tls.c").write(source)
      val cpg = new C2Cpg().createCpgWithOverlays(
        Config()
            .withInputPath(root.pathAsString)
            .withOutputPath(out.pathAsString)
            .withAstCache(false)
            .withFunctionBodies(true)
      ).get
      try
        new EasyTagsPass(cpg).createAndApply()
        f(cpg)
      finally cpg.close()
    finally
      root.delete(swallowIOExceptions = true)
      out.delete(swallowIOExceptions = true)
  end withCpg

  private val source =
      """#include <openssl/ssl.h>
      |#include <curl/curl.h>
      |#define MY_GROUPS "P-256"
      |static const char *kCiphers = "DES-CBC3-SHA";
      |void legacy(SSL_CTX *ctx, SSL *ssl, SSL_CONF_CTX *cctx, CURL *curl, const char *user) {
      |  SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION);
      |  SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);
      |  SSL_CTX_set_cipher_list(ctx, kCiphers);
      |  SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_GCM_SHA256");
      |  SSL_CTX_set1_groups_list(ctx, MY_GROUPS);
      |  int nids[] = {NID_X9_62_prime256v1, NID_secp384r1};
      |  SSL_CTX_set1_groups(ctx, nids, 2);
      |  SSL_set1_groups_list(ssl, user);
      |  const char *g = "secp521r1";
      |  SSL_set1_curves_list(ssl, g);
      |  SSL_set_min_proto_version(ssl, 0x0301);
      |  SSL_CONF_cmd(cctx, "Groups", "X25519:P-256");
      |  SSL_CONF_cmd(cctx, "MinProtocol", "TLSv1.1");
      |  SSL_CONF_cmd(cctx, "CipherString", "ALL");
      |  SSL_CONF_cmd(cctx, "Options", "x");
      |  curl_easy_setopt(curl, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_0);
      |  curl_easy_setopt(curl, CURLOPT_SSL_CIPHER_LIST, "RC4-SHA");
      |  curl_easy_setopt(curl, CURLOPT_URL, "x");
      |}
      |void neg(void *ctx) {
      |  my_set_min_proto_version(ctx, 1);
      |  const char *s = "SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION)"; /* SSL_CTX_set_cipher_list */
      |}
      |""".stripMargin

  "C TLS setting tagging" should {
      "tag each call with the kind of setting, and the TLS constants with their names" in {
          withCpg(source) { cpg =>
            settings(cpg) should contain theSameElementsAs List(
              "min-version"   -> """SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION)""",
              "max-version"   -> """SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION)""",
              "cipher-suites" -> """SSL_CTX_set_cipher_list(ctx, kCiphers)""",
              "cipher-suites-tls13" -> """SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_GCM_SHA256")""",
              "groups"        -> """SSL_CTX_set1_groups_list(ctx, MY_GROUPS)""",
              "groups"        -> """SSL_CTX_set1_groups(ctx, nids, 2)""",
              "groups"        -> """SSL_set1_groups_list(ssl, user)""",
              "groups"        -> """SSL_set1_curves_list(ssl, g)""",
              "min-version"   -> """SSL_set_min_proto_version(ssl, 0x0301)""",
              "groups"        -> """SSL_CONF_cmd(cctx, "Groups", "X25519:P-256")""",
              "min-version"   -> """SSL_CONF_cmd(cctx, "MinProtocol", "TLSv1.1")""",
              "cipher-suites" -> """SSL_CONF_cmd(cctx, "CipherString", "ALL")""",
              "protocol" -> """curl_easy_setopt(curl, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_0)""",
              "cipher-suites" -> """curl_easy_setopt(curl, CURLOPT_SSL_CIPHER_LIST, "RC4-SHA")"""
            )
            constants(cpg) shouldBe Set(
              "TLS1_VERSION",
              "TLS1_2_VERSION",
              "NID_X9_62_prime256v1",
              "NID_secp384r1",
              "CURL_SSLVERSION_TLSv1_0"
            )
          }
      }

      "tag options that switch versions off or back on, and no other option" in {
          withCpg(
            """#include <openssl/ssl.h>
              |void f(SSL_CTX *ctx, long mask) {
              |  SSL_CTX_set_options(ctx, SSL_OP_NO_TLSv1);
              |  SSL_CTX_clear_options(ctx, mask);
              |  SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION);
              |}
              |""".stripMargin
          ) { cpg =>
              settings(cpg) should contain theSameElementsAs List(
                "options" -> "SSL_CTX_set_options(ctx, SSL_OP_NO_TLSv1)",
                "options" -> "SSL_CTX_clear_options(ctx, mask)"
              )
          }
      }
  }
end CTlsConfigTagsTests
