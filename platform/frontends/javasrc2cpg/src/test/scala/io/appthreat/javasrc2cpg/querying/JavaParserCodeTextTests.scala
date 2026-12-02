package io.appthreat.javasrc2cpg.querying

import io.appthreat.javasrc2cpg.testfixtures.JavaSrcCode2CpgFixture
import io.shiftleft.semanticcpg.language.*

/** The CODE text javasrc2cpg records for the newer Java constructs, which consumers read as
  * written. Expression CODE comes from JavaParser's Node.toString() under lexical preservation, so
  * it keeps the source's own spelling; the text is pinned here so that a JavaParser upgrade, or a
  * change to lexical preservation, that alters it is noticed.
  */
class JavaParserCodeTextTests extends JavaSrcCode2CpgFixture:

  private val cpg = code("""
    |import java.io.Serializable;
    |import java.lang.annotation.*;
    |
    |@Retention(RetentionPolicy.RUNTIME) @interface Cold {}
    |
    |public class P {
    |  void handler(@Cold P this, Object o) {
    |    if (o instanceof P(int x, var y)) {
    |      Runnable r = (Runnable & Serializable) () -> {};
    |    }
    |  }
    |}
    |""".stripMargin)

  "CODE text of newer Java constructs" should {
      "keep the record pattern's type name in the instanceof expression" in {
          cpg.call.nameExact("<operator>.instanceOf").code.l shouldBe List(
            "o instanceof P(int x, var y)"
          )
      }

      "keep both types of an intersection cast" in {
          cpg.call.nameExact("<operator>.cast").code.l shouldBe List(
            "(Runnable & Serializable) () -> {}"
          )
      }

      "name the receiver parameter `this`, without its annotation" in {
          // The receiver's CODE is built from its name, not from the declaration's text.
          cpg.method.nameExact("handler").parameter.map(p => p.name -> p.code).l shouldBe List(
            "this" -> "this",
            "o"    -> "Object o"
          )
      }
  }
end JavaParserCodeTextTests
