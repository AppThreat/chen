package io.appthreat.dataflowengineoss.queryengine

import io.shiftleft.OverflowDbTestInstance
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{EdgeTypes, NodeTypes, Properties}
import org.scalatest.matchers.should.Matchers.*
import org.scalatest.wordspec.AnyWordSpec
import overflowdb.*

import scala.annotation.nowarn

/** Runs the engine on graphs in which several sinks ask about the same places, so that most of the
  * tasks are held and completed from the table.
  */
@nowarn(
  "cat=deprecation"
) // builds raw overflowdb nodes; setProperty is the only way without a diff graph
class EngineHeldTasksTests extends AnyWordSpec:

  private class Program:
    val graph: Graph = OverflowDbTestInstance.create
    graph + NodeTypes.META_DATA

    def method(name: String): Method =
      val created = node[Method](NodeTypes.METHOD, name)
      created.setProperty(Properties.FULL_NAME.name, name)
      created --- EdgeTypes.AST --> node[Block](NodeTypes.BLOCK, name)
      created

    def parameter(method: Method, name: String): MethodParameterIn =
      val created = node[MethodParameterIn](NodeTypes.METHOD_PARAMETER_IN, name)
      created.setProperty(Properties.INDEX.name, Int.box(1))
      method --- EdgeTypes.AST --> created
      created

    /** `return value` in the method. */
    def returns(method: Method, value: Identifier): Unit =
      val statement = node[Return](NodeTypes.RETURN, s"return ${value.code}")
      val result    = node[MethodReturn](NodeTypes.METHOD_RETURN, s"result of ${method.name}")
      method --- EdgeTypes.AST --> result
      method.block --- EdgeTypes.AST --> statement
      // without a statement in its control flow the method would count as a stub
      method --- EdgeTypes.CFG --> statement
      statement --- EdgeTypes.AST --> value
      statement --- EdgeTypes.ARGUMENT --> value
      flow(value, statement)
      flow(statement, result)

    def use(method: Method, code: String): Identifier =
      val created = node[Identifier](NodeTypes.IDENTIFIER, code)
      method.block --- EdgeTypes.AST --> created
      created

    def call(caller: Method, callee: Method, code: String, argument: String): (Call, Identifier) =
      val created = node[Call](NodeTypes.CALL, code)
      created.setProperty(Properties.METHOD_FULL_NAME.name, callee.fullName)
      caller.block --- EdgeTypes.AST --> created
      val passed = node[Identifier](NodeTypes.IDENTIFIER, argument)
      passed.setProperty(Properties.ARGUMENT_INDEX.name, Int.box(1))
      created --- EdgeTypes.AST --> passed
      created --- EdgeTypes.ARGUMENT --> passed
      created --- EdgeTypes.CALL --> callee
      (created, passed)

    def flow(from: StoredNode, to: StoredNode): Unit =
        from.addEdge(EdgeTypes.REACHING_DEF, to, Properties.VARIABLE.name, "")

    private def node[T <: StoredNode](label: String, code: String): T =
      val created = graph + label
      created.setProperty(Properties.CODE.name, code)
      if label != NodeTypes.BLOCK && label != NodeTypes.RETURN && label != NodeTypes.METHOD_RETURN
      then created.setProperty(Properties.NAME.name, code)
      created.asInstanceOf[T]
  end Program

  /** The code on each path, as a list so that a result found twice is seen. */
  private def flows(sinks: List[CfgNode], sources: List[CfgNode]): List[String] =
    val engine = new Engine(EngineContext())
    try
        engine.backwards(sinks, sources).map(
          _.path.map(_.node.propertiesMap.get(Properties.CODE.name)).mkString(" > ")
        ).sorted
    finally engine.shutdown()

  "sinks that share the way to their sources" should {
      "each get every flow, whichever sink is asked about first" in {
          // f(v) { u1; u2; u3; }  g(p) { f(x); }  main { g(s1); g(s2); }
          val t = Program()
          import t.*
          val List(f, g, main) = List("f", "g", "main").map(method): @unchecked
          val (v, p)           = (parameter(f, "v"), parameter(g, "p"))
          val sinks            = List("u1", "u2", "u3").map(use(f, _))
          sinks.foreach(flow(v, _))
          val (_, x) = call(g, f, "f(x)", "x")
          flow(p, x)
          val sources = List("s1", "s2").map(s => call(main, g, s"g($s)", s)._2)

          val expected =
              for source <- List("s1", "s2"); sink <- List("u1", "u2", "u3")
              yield s"$source > p > x > v > $sink"
          for order <- sinks.permutations; from <- sources.permutations do
            flows(order, from) shouldBe expected
      }
  }

  "a function that is called at two places" should {
      "give each call the flow of its own argument, for every order of the sinks" in {
          // same(v) { return r; }  main { first = same(a); second = same(b); }
          val t = Program()
          import t.*
          val List(same, main) = List("same", "main").map(method): @unchecked
          val v                = parameter(same, "v")
          val r                = use(same, "r")
          flow(v, r)
          returns(same, r)
          val (callA, a)            = call(main, same, "same(a)", "a")
          val (callB, b)            = call(main, same, "same(b)", "b")
          val List(one, two, three) = List("first", "second", "again").map(use(main, _)): @unchecked
          flow(callA, one)
          flow(callB, two)
          flow(callA, three)

          def through(argument: String, sink: String) =
              s"$argument > v > r > return r > result of same > same($argument) > $sink"
          List(one, two, three).permutations.foreach { sinks =>
              flows(sinks, List(a, b)) shouldBe
                  List(through("a", "again"), through("a", "first"), through("b", "second"))
          }
      }
  }
end EngineHeldTasksTests
