package io.appthreat.c2cpg.passes

import better.files.File
import io.appthreat.c2cpg.{C2Cpg, Config}
import io.appthreat.x2cpg.passes.taggers.EasyTagsPass
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.StoredNode
import io.shiftleft.semanticcpg.language.*
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

/** Crypto sources (`crypto-algorithm`) and sinks (`crypto-generate`) tagged by [[EasyTagsPass]] for
  * C/C++ (OpenSSL `EVP_*`, libsodium, mbedTLS) and negative cases (AppThreat/chen#355).
  */
class CCryptoTagsTests extends AnyWordSpec with Matchers:

  private def withCpg(source: String, filename: String = "crypto.c")(f: Cpg => Unit): Unit =
    val root = File.newTemporaryDirectory("ccryptotags")
    val out  = File.newTemporaryFile("ccryptotags", ".atom")
    out.deleteOnExit()
    try
      (root / filename).write(source)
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

  "C/C++ crypto tagging" should {
      "tag OpenSSL EVP, libsodium, and mbedTLS calls and algorithm selectors" in {
          withCpg(
            """void seal(void *ctx, const unsigned char *key, const unsigned char *iv,
              |          const unsigned char *in, int in_len, unsigned char *out, int *out_len) {
              |  EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), 0, key, iv);
              |  EVP_EncryptUpdate(ctx, out, out_len, in, in_len);
              |  EVP_EncryptFinal_ex(ctx, out, out_len);
              |}
              |
              |void hash_and_fetch(const unsigned char *data, int len, unsigned char *md, unsigned int *md_len) {
              |  EVP_Digest(data, len, md, md_len, EVP_sha256(), 0);
              |  EVP_CIPHER_fetch(0, "AES-256-GCM", 0);
              |}
              |
              |void sodium_and_mbed(unsigned char *c, const unsigned char *m, unsigned long long mlen,
              |                     const unsigned char *n, const unsigned char *k, void *gcm) {
              |  crypto_secretbox_easy(c, m, mlen, n, k);
              |  mbedtls_gcm_crypt_and_tag(gcm, 1, mlen, n, 12, 0, 0, m, c, 16, c);
              |  mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
              |}
              |""".stripMargin
          ) { cpg =>
            val genNames = cpg.call.where(_.tag.nameExact("crypto-generate")).name.toSet
            (genNames should contain).allOf(
              "EVP_EncryptInit_ex",
              "EVP_EncryptUpdate",
              "EVP_EncryptFinal_ex",
              "EVP_Digest",
              "crypto_secretbox_easy",
              "mbedtls_gcm_crypt_and_tag"
            )

            val algoCallNames = cpg.call.where(_.tag.nameExact("crypto-algorithm")).name.toSet
            (algoCallNames should contain).allOf(
              "EVP_aes_256_gcm",
              "EVP_sha256",
              "crypto_secretbox_easy",
              "mbedtls_gcm_crypt_and_tag"
            )

            cpg.literal.where(_.tag.nameExact("crypto-algorithm")).code.toSet should contain(
              "\"AES-256-GCM\""
            )
            cpg.identifier.where(_.tag.nameExact("crypto-algorithm")).name.toSet should contain(
              "MBEDTLS_MD_SHA256"
            )
          }
      }

      "give a call matching several crypto rules each crypto tag name once" in {
          withCpg(
            """void seal(void *ctx, const unsigned char *key, const unsigned char *iv,
              |          unsigned char *c, const unsigned char *m, unsigned long long mlen,
              |          const unsigned char *n) {
              |  EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), 0, key, iv);
              |  crypto_secretbox_easy(c, m, mlen, n, key);
              |  EVP_CIPHER_fetch(0, "AES-256-GCM", 0);
              |}
              |""".stripMargin
          ) { cpg =>
            // a second run over the tagged graph must not add the tags again either
            new EasyTagsPass(cpg).createAndApply()
            val cryptoTags = cpg.all.collect { case n: StoredNode => n }.flatMap(n =>
                n.tag.name.l.filter(_.startsWith("crypto")).map(t => (n.id(), t))
            ).l
            cryptoTags should not be empty
            cryptoTags.distinct.size shouldBe cryptoTags.size
            // generate and algorithm both match this call
            val secretbox = cpg.call.nameExact("crypto_secretbox_easy").tag.name.l
            secretbox.sorted shouldBe List("crypto", "crypto-algorithm", "crypto-generate")
          }
      }

      "tag OpenSSL EVP calls in C++ even without headers installed" in {
          withCpg(
            """void encrypt_cpp(void *ctx, const unsigned char *key, const unsigned char *iv) {
              |  EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), 0, key, iv);
              |}
              |""".stripMargin,
            "crypto.cpp"
          ) { cpg =>
            cpg.call.where(_.tag.nameExact("crypto-generate")).name.toSet should contain(
              "EVP_EncryptInit_ex"
            )
            cpg.call.where(_.tag.nameExact("crypto-algorithm")).name.toSet should contain(
              "EVP_aes_256_gcm"
            )
          }
      }

      "not tag non-crypto sign or digest functions" in {
          withCpg(
            """int sign(const char *msg) { return 0; }
              |int digest(const char *msg) { return 0; }
              |int run(const char *msg) {
              |  return sign(msg) + digest(msg);
              |}
              |""".stripMargin
          ) { cpg =>
            cpg.call.where(_.tag.nameExact("crypto")).l shouldBe empty
            cpg.call.where(_.tag.nameExact("crypto-generate")).l shouldBe empty
            cpg.call.where(_.tag.nameExact("crypto-algorithm")).l shouldBe empty
          }
      }
  }
end CCryptoTagsTests
