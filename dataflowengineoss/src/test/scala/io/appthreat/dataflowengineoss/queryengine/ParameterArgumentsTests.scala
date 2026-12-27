package io.appthreat.dataflowengineoss.queryengine

import scala.annotation.nowarn
import io.shiftleft.OverflowDbTestInstance
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{EdgeTypes, NodeTypes, Properties}
import org.scalatest.matchers.should.Matchers.*
import org.scalatest.wordspec.AnyWordSpec
import overflowdb.*

@nowarn(
  "cat=deprecation"
) // builds raw overflowdb nodes; setProperty is the only way without a diff graph
class ParameterArgumentsTests extends AnyWordSpec:

  private val limit = 100

  /** `f(v)` and `callers` calls `f("i")` to it. */
  private class Program(callers: Int):
    val graph: Graph = OverflowDbTestInstance.create

    val method: Method = node[Method](
      NodeTypes.METHOD,
      Properties.NAME.name      -> "f",
      Properties.FULL_NAME.name -> "f"
    )
    val param: MethodParameterIn = node[MethodParameterIn](
      NodeTypes.METHOD_PARAMETER_IN,
      Properties.NAME.name  -> "v",
      Properties.CODE.name  -> "v",
      Properties.INDEX.name -> Int.box(1)
    )
    method --- EdgeTypes.AST --> param

    val calls: Seq[Call] = (1 to callers).map(i => callTo(literal(s"'x$i'")))

    def callTo(argument: Expression): Call =
      val call = unlinkedCall(argument)
      call --- EdgeTypes.CALL --> method
      call

    def unlinkedCall(argument: Expression): Call =
      val call = node[Call](NodeTypes.CALL, Properties.NAME.name -> "f")
      pass(call, argument)
      call

    /** A call that is handed `f` as a callback, after `argument`. */
    def callWithCallback(argument: Expression): Call =
      val call = node[Call](NodeTypes.CALL, Properties.NAME.name -> "each")
      argument.setProperty(Properties.ARGUMENT_INDEX.name, Int.box(0))
      call --- EdgeTypes.ARGUMENT --> argument
      val ref =
          node[MethodRef](NodeTypes.METHOD_REF, Properties.METHOD_FULL_NAME.name -> "f")
      pass(call, ref)
      call

    def literal(code: String): Literal =
        node[Literal](NodeTypes.LITERAL, Properties.CODE.name -> code)

    private def pass(call: Call, argument: Expression): Unit =
      argument.setProperty(Properties.ARGUMENT_INDEX.name, Int.box(1))
      call --- EdgeTypes.ARGUMENT --> argument

    private def node[T](label: String, properties: (String, AnyRef)*): T =
      val created = graph + label
      properties.foreach((key, value) => created.setProperty(key, value))
      created.asInstanceOf[T]
  end Program

  private def codes(arguments: List[Expression]): List[String] = arguments.map(_.code)

  "the arguments of all callers" should {
      "be every caller's, in order, up to the limit" in {
          Seq(99, limit).foreach { n =>
            val program = Program(n)
            codes(ParameterArguments(limit).atAllCallSites(program.param)) shouldBe
                (1 to n).map(i => s"'x$i'").toList
          }
      }

      "be none when the callers pass more than the limit" in {
          Seq(limit + 1, 150).foreach { n =>
              ParameterArguments(limit).atAllCallSites(Program(n).param) shouldBe empty
          }
      }

      "count callback receivers towards the limit" in {
          val program = Program(limit)
          program.callWithCallback(program.literal("items"))

          ParameterArguments(limit).atAllCallSites(program.param) shouldBe empty
          codes(ParameterArguments(limit + 1).atAllCallSites(program.param)).last shouldBe "items"
      }

      "be kept for the parameter" in {
          val program = Program(2)
          val lookup  = ParameterArguments(limit)
          val first   = lookup.atAllCallSites(program.param)

          (lookup.atAllCallSites(program.param) should be).theSameInstanceAs(first)
      }

      "allow an unbounded limit" in {
          ParameterArguments(Int.MaxValue).atAllCallSites(Program(3).param).size shouldBe 3
      }
  }

  "the arguments at one call site" should {
      "be that call's, however many other callers there are" in {
          val program = Program(150)
          val call    = program.callTo(program.literal("input"))

          codes(ParameterArguments(limit).atCallSite(program.param, call)) shouldBe List("input")
      }

      "be what a call hands to a callback it is given" in {
          val program = Program(150)
          val call    = program.callWithCallback(program.literal("items"))

          codes(ParameterArguments(limit).atCallSite(program.param, call)) shouldBe List("items")
      }

      "be none for a call that does not reach the method" in {
          val program = Program(1)
          val other   = program.unlinkedCall(program.literal("elsewhere"))

          ParameterArguments(limit).atCallSite(program.param, other) shouldBe empty
      }
  }
end ParameterArgumentsTests
