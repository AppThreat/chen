package io.appthreat.edg2atom.astcreation

import io.appthreat.edg2atom.testfixtures.EdgCodeToCpgSuite
import io.shiftleft.semanticcpg.language.*

/** An error in one statement does not leave the unit out of the graph. g++ and clang++ reject the
  * conversion here, and edga does from 0.4.2, where the call that converts is an error node.
  */
class UnitWithErrorsTests extends EdgCodeToCpgSuite(".cpp"):

  "a unit that converts char ** to const char **" should {
      val cpg = code(
        """
        |void take(const char **names);
        |int after(int n);
        |
        |void pass(char **names) {
        |  take(names);
        |  after(1);
        |}
        |
        |int after(int n) {
        |  return n + 1;
        |}
        |""".stripMargin
      )

      "keep the statements and functions after the error" in {
          requireEdga()
          cpg.method.nameExact("pass").call.nameExact("after").argument.code.l shouldBe List("1")
          cpg.method.nameExact("after").methodReturn.typeFullName.l shouldBe List("int")
      }
  }
end UnitWithErrorsTests
