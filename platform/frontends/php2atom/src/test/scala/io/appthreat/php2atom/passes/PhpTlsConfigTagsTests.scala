package io.appthreat.php2atom.passes

import io.appthreat.php2atom.testfixtures.PhpCode2CpgFixture
import io.appthreat.x2cpg.passes.taggers.{EasyTagsPass, TlsConfigTags}
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.Expression
import io.shiftleft.semanticcpg.language.*

/** `crypto-tls-config` tags for PHP (AppThreat/chen#362), with the places that must not be tagged.
  */
class PhpTlsConfigTagsTests extends PhpCode2CpgFixture():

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
      """<?php
      |const CIPHERS = 'DES-CBC3-SHA';
      |function legacy($host) {
      |  $m = STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT;
      |  $ctx = stream_context_create(['ssl' => ['crypto_method' => $m, 'ciphers' => CIPHERS, 'verify_peer' => true], 'http' => ['timeout' => 1]]);
      |  $ch = curl_init();
      |  curl_setopt($ch, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_0);
      |  curl_setopt($ch, CURLOPT_SSL_CIPHER_LIST, 'RC4-SHA');
      |  curl_setopt($ch, CURLOPT_URL, $host);
      |  curl_setopt_array($ch, [CURLOPT_SSLVERSION => CURL_SSLVERSION_MAX_TLSv1_2]);
      |  stream_context_set_option($ctx, 'ssl', 'ciphers', 'HIGH');
      |  $opts = ['ssl' => ['security_level' => 1]];
      |  stream_context_create($opts);
      |}
      |class X { function curl_setopt($a, $b, $c) {} }
      |function neg($x) {
      |  $x->curl_setopt(1, CURLOPT_SSLVERSION, 1);
      |  stream_context_create(['http' => ['method' => 'GET']]);
      |  $s = "curl_setopt(\$ch, CURLOPT_SSLVERSION, 1)"; // stream_context_create
      |}
      |""".stripMargin,
      "tls.php"
    )
    new EasyTagsPass(built).createAndApply()
    built
  end cpg

  "PHP TLS setting tagging" should {
      "tag each call and assignment with the kind of setting, and nothing else" in {
          settings(cpg) should contain theSameElementsAs List(
            "context-options" -> """stream_context_create()""",
            "protocol"        -> """curl_setopt($ch,CURLOPT_SSLVERSION,CURL_SSLVERSION_TLSv1_0)""",
            "cipher-suites"   -> """curl_setopt($ch,CURLOPT_SSL_CIPHER_LIST,"RC4-SHA")""",
            "context-options" -> """curl_setopt_array($ch,)""",
            "cipher-suites"   -> """stream_context_set_option($ctx,"ssl","ciphers","HIGH")"""
          )
      }

      "tag the TLS constants with their names" in {
          constants(cpg) shouldBe Set(
            "STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT",
            "CURL_SSLVERSION_TLSv1_0",
            "CURL_SSLVERSION_MAX_TLSv1_2"
          )
      }
  }
end PhpTlsConfigTagsTests
