package io.appthreat.javasrc2cpg.querying

import io.appthreat.javasrc2cpg.testfixtures.JavaSrcCode2CpgFixture
import io.shiftleft.semanticcpg.language.*

/** The CODE text javasrc2cpg records for the newer Java constructs, which consumers read as
  * written. JavaParser's Node.toString() under lexical preservation loses some of it: the record
  * pattern keeps its type name, the receiver parameter drops its annotation. The text is pinned
  * here so a JavaParser upgrade that changes either is noticed (atom#436 triage).
  */
class JavaParserCodeTextTests extends JavaSrcCode2CpgFixture:

  private val cpg = code("""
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
          val List(instanceOf) = cpg.call.code(".*instanceof.*").l
          instanceOf.code shouldBe "o instanceof P(int x, var y)"
      }

      "keep both types of an intersection cast" in {
          cpg.call.code.l.exists(c => c.contains("Runnable & Serializable")) shouldBe true
      }

      "lose the receiver parameter's annotation, a JavaParser toString limitation" in {
          val List(recv) = cpg.method.nameExact("handler").parameter.nameExact("this").l
          recv.code shouldBe "this"
      }
  }
end JavaParserCodeTextTests
