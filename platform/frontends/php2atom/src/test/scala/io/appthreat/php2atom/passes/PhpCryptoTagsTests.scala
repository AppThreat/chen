package io.appthreat.php2atom.passes

import io.appthreat.php2atom.testfixtures.PhpCode2CpgFixture
import io.appthreat.x2cpg.passes.taggers.EasyTagsPass
import io.shiftleft.codepropertygraph.generated.nodes.Expression
import io.shiftleft.semanticcpg.language.*

/** Crypto sources (`crypto-algorithm`) and sinks (`crypto-generate`) tagged by [[EasyTagsPass]] for
  * PHP, including OpenSSL, hash/HMAC, libsodium, password hashing, and negative cases
  * (AppThreat/chen#355).
  */
class PhpCryptoTagsTests extends PhpCode2CpgFixture():

  private val cpg = code("""<?php
      |class Document {
      |  public function sign($data) { return $data; }
      |  public function digest($data) { return $data; }
      |}
      |
      |$ct = openssl_encrypt($data, "aes-256-gcm", $key, 0, $iv, $tag);
      |openssl_sign($data, $sig, $privKey, OPENSSL_ALGO_SHA256);
      |$h = hash("sha256", $data);
      |$m = hash_hmac("sha256", $data, $key);
      |$box = sodium_crypto_secretbox($data, $nonce, $key);
      |$pw = password_hash($password, PASSWORD_ARGON2ID);
      |
      |$doc = new Document();
      |$doc->sign($data);
      |$doc->digest($data);
      |""".stripMargin)
  new EasyTagsPass(cpg).createAndApply()

  "PHP crypto tagging" should {
      "tag openssl, hash, hash_hmac, sodium and password_hash calls and algorithm arguments" in {
          val genCalls = cpg.call.where(_.tag.nameExact("crypto-generate")).name.toSet
          (genCalls should contain).allOf(
            "openssl_encrypt",
            "openssl_sign",
            "hash",
            "hash_hmac",
            "sodium_crypto_secretbox",
            "password_hash"
          )

          val algoLiterals = cpg.literal.where(_.tag.nameExact("crypto-algorithm")).code.toSet
          (algoLiterals should contain).allOf("\"aes-256-gcm\"", "\"sha256\"")

          cpg.call.nameExact("sodium_crypto_secretbox").tag.name.toSet should contain(
            "crypto-algorithm"
          )

          val algoNodes =
              cpg.all.where(_.tag.nameExact("crypto-algorithm")).collectAll[Expression].code.toSet
          algoNodes.exists(_.contains("OPENSSL_ALGO_SHA256")) shouldBe true
          algoNodes.exists(_.contains("PASSWORD_ARGON2ID")) shouldBe true
      }

      "not tag sign or digest on a non-crypto class" in {
          cpg.call.nameExact("sign").tag.name.filter(_.startsWith("crypto")).toSet shouldBe empty
          cpg.call.nameExact("digest").tag.name.filter(_.startsWith("crypto")).toSet shouldBe empty
      }
  }
end PhpCryptoTagsTests
