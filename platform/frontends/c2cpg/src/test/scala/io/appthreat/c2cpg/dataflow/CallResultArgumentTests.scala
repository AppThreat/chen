package io.appthreat.c2cpg.dataflow

import io.appthreat.c2cpg.testfixtures.DataFlowCodeToCpgSuite
import io.appthreat.dataflowengineoss.language.*
import io.shiftleft.semanticcpg.language.*

/** A call changes the result of another call written as its argument only when the function writes
  * that expression again, as with an out-parameter that is a getter.
  */
class CallResultArgumentTests extends DataFlowCodeToCpgSuite:

  "the result of a call written as an argument" should {
      val cpg = code("""
          |void a(char *src) { strcpy(buf(), src); system(buf()); }
          |void b(struct box *p, char *src) { memcpy(p->data(), src, 8); system(p->data()); }
          |void c(char *src) { log_it(name("once"), src); }
          |""".stripMargin)

      def definedBy(written: String) =
          cpg.call.filter(_.code == written).ddgIn.code.l

      "take the other arguments when the function writes it again" in {
          definedBy("buf()") should contain("src")
          definedBy("p->data()") should contain("src")
      }

      "not take them when the function writes it once" in {
          definedBy("name(\"once\")") should not contain "src"
      }
  }
end CallResultArgumentTests
