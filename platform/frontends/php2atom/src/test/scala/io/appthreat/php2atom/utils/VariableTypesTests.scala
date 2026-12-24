package io.appthreat.php2atom.utils

import io.appthreat.php2atom.parser.Domain.*
import io.shiftleft.codepropertygraph.generated.Operators
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

class VariableTypesTests extends AnyWordSpec with Matchers:

  private val at = PhpAttributes.Empty

  private def name(text: String) = PhpNameExpr(text, at)

  private def assign(variable: String, value: PhpExpr) =
      PhpAssignment(Operators.assignment, PhpVariable(name(variable), at), value, false, at)

  /** `[..., last]`, as long as the arrays that hold the translations of a program. */
  private def array(last: PhpExpr): PhpExpr =
    val items = List.fill(100_000)(PhpString("x", at)) :+ last
    PhpArrayExpr(items.map(i => Some(PhpArrayItem(None, i, false, false, at))), at)

  "the writes of a body" should {
      "be found at the end of a very long array" in {
          val writes = VariableTypes.writesOf(List(
            assign("a", PhpNewExpr(name("Foo"), Nil, at)),
            assign("b", array(assign("c", PhpNewExpr(name("Bar"), Nil, at))))
          ))
          writes.counts shouldBe Map("a" -> 1, "b" -> 1, "c" -> 1)
          writes.onlyNew shouldBe Map("a" -> "Foo", "c" -> "Bar")
      }
  }

  "the classes of an expression" should {
      "be found at the end of a very long array" in {
          val expr = array(PhpNewExpr(name("Foo"), Nil, at))
          VariableTypes.classReferencesIn(expr).map(_._1.name) shouldBe List("Foo")
      }
  }
end VariableTypesTests
