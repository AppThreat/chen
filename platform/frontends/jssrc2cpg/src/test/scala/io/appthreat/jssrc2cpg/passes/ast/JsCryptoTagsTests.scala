package io.appthreat.jssrc2cpg.passes.ast

import io.appthreat.jssrc2cpg.testfixtures.DataFlowCodeToCpgSuite
import io.appthreat.x2cpg.passes.taggers.{ChennaiTagsPass, EasyTagsPass}
import io.shiftleft.codepropertygraph.generated.nodes.StoredNode
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.semanticcpg.language.*

/** Crypto sources (`crypto-algorithm`) and sinks (`crypto-generate`) tagged by [[EasyTagsPass]] for
  * JavaScript/TypeScript (`node:crypto`, WebCrypto `crypto.subtle`, `jsonwebtoken`) and negative
  * cases (AppThreat/chen#355).
  */
class JsCryptoTagsTests extends DataFlowCodeToCpgSuite:

  private def tagged(cpg: Cpg): Cpg =
    new EasyTagsPass(cpg).createAndApply()
    cpg

  "JavaScript crypto tagging" should {
      "tag node:crypto, crypto.subtle and jsonwebtoken operations and algorithm literals" in {
          val cpg = tagged(code(
            """import crypto from "node:crypto";
              |import jwt from "jsonwebtoken";
              |
              |function seal(data, key, iv) {
              |  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
              |  const sealed = cipher.update(data);
              |  const tail = cipher.final();
              |  const h = crypto.createHash("sha256");
              |  const tok = jwt.sign({ sub: "u" }, key, { algorithm: "HS256" });
              |  return [sealed, tail, h, tok];
              |}
              |
              |async function webDigest(buf) {
              |  return crypto.subtle.digest("SHA-256", buf);
              |}
              |""".stripMargin,
            "crypto.js"
          ))

          val genCalls = cpg.call.where(_.tag.nameExact("crypto-generate")).name.toSet
          (genCalls should contain).allOf(
            "createCipheriv",
            "update",
            "final",
            "createHash",
            "sign",
            "digest"
          )

          val algoLiterals = cpg.literal.where(_.tag.nameExact("crypto-algorithm")).code.toSet
          algoLiterals shouldBe Set("\"aes-256-gcm\"", "\"sha256\"", "\"HS256\"", "\"SHA-256\"")
      }

      "give a node matched by two rules or two passes each crypto tag name once" in {
          val cpg = code(
            """import crypto from "node:crypto";
              |
              |function seal(data, key, iv) {
              |  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
              |  return cipher.update(data);
              |}
              |""".stripMargin,
            "twice.js"
          )
          new ChennaiTagsPass(cpg).createAndApply()
          new EasyTagsPass(cpg).createAndApply()
          new EasyTagsPass(cpg).createAndApply()

          val cryptoTags = cpg.all.collect { case n: StoredNode => n }.flatMap(n =>
              n.tag.name.l.filter(_.startsWith("crypto")).map(t => (n.id(), t))
          ).l
          cryptoTags should not be empty
          cryptoTags.distinct.size shouldBe cryptoTags.size
          cpg.call.nameExact("createCipheriv").tag.nameExact("crypto").size shouldBe 1
      }

      "not tag sign or digest on a non-crypto object" in {
          val cpg = tagged(code(
            """class Document {
              |  sign(data) { return data; }
              |  digest(data) { return data; }
              |}
              |function run(data) {
              |  const doc = new Document();
              |  return doc.sign(doc.digest(data));
              |}
              |""".stripMargin,
            "doc.js"
          ))

          cpg.call.where(_.tag.nameExact("crypto")).l shouldBe empty
          cpg.call.where(_.tag.nameExact("crypto-generate")).l shouldBe empty
          cpg.call.where(_.tag.nameExact("crypto-algorithm")).l shouldBe empty
      }
  }
end JsCryptoTagsTests
