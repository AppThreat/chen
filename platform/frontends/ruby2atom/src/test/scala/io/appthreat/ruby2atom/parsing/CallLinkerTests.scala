package io.appthreat.ruby2atom.parsing

import io.appthreat.ruby2atom.testfixtures.RubyCode2CpgFixture
import io.shiftleft.semanticcpg.language.*

/** RubyCallLinker names the callee of a call to a method of the project
  * (`resources/ruby/calls.rb`).
  */
class CallLinkerTests extends RubyCode2CpgFixture:

  private lazy val cpg = fixture("calls")

  private def calleeOf(name: String): List[String] = cpg.call.nameExact(name).methodFullName.l

  private lazy val receivers = fixture("receivers")

  private def calledBy(name: String): List[String] =
      receivers.call.nameExact(name).callee(using NoResolve).fullName.l.sorted

  "calls to the project's methods" should {
      "be named after a class method of a constant receiver" in {
          calleeOf("save") shouldBe List(cpg.method.nameExact("save").fullName.head)
          calleeOf("find_by_token") shouldBe List(
            cpg.method.nameExact("find_by_token").fullName.head
          )
      }

      "be named after the method of the class they are in" in {
          calleeOf("helper") shouldBe List(cpg.method.nameExact("helper").fullName.head)
      }

      "stay unnamed for a method the project does not declare" in {
          calleeOf("find_by") shouldBe List("<unknownFullName>")
      }
  }

  "calls on objects" should {
      "be named after the class of the object that a constant names" in {
          calledBy("deliver_to") shouldBe List("receivers.rb:<main>.Mailer.deliver_to")
      }

      "be named after the method that is declared on the one object" in {
          calledBy("show") shouldBe List("receivers.rb:<main>.show")
      }

      "lead to what subclasses override as well" in {
          calledBy("convert") shouldBe List(
            "receivers.rb:<main>.CsvImporter.convert",
            "receivers.rb:<main>.Importer.convert"
          )
      }

      "lead from a module to an attribute of the class that includes it" in {
          calledBy("owner") shouldBe List("receivers.rb:<main>.Report.owner")
      }

      "lead nowhere when a module reads the attribute in too many places" in {
          calledBy("place") shouldBe Nil
      }
  }
end CallLinkerTests
