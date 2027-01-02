package io.appthreat.dataflowengineoss.queryengine

import io.shiftleft.OverflowDbTestInstance
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{EdgeTypes, NodeTypes, Properties}
import org.scalatest.matchers.should.Matchers.*
import org.scalatest.wordspec.AnyWordSpec
import overflowdb.*

import scala.annotation.nowarn
import scala.collection.mutable

@nowarn(
  "cat=deprecation"
) // builds raw overflowdb nodes; setProperty is the only way without a diff graph
class HeldTaskCompletionTests extends AnyWordSpec:

  /** A task at `middle` that was held on the way from `sink`, whose path from there on is
    * `initialPath`. `known` are the paths that end in `middle`.
    */
  private class Table:
    val graph: Graph = OverflowDbTestInstance.create

    val List(source, a, b, c, check, middle, sink) =
        List("source", "a", "b", "c", "check", "middle", "sink").map(call): @unchecked

    private def call(name: String): Call =
      val created = graph + NodeTypes.CALL
      created.setProperty(Properties.NAME.name, name)
      created.setProperty(Properties.CODE.name, name)
      created.asInstanceOf[Call]

    def tag(node: Call, name: String): Unit =
      val created = graph + NodeTypes.TAG
      created.setProperty(Properties.NAME.name, name)
      node --- EdgeTypes.TAGGED_BY --> created

    def complete(known: List[Call]*)(initialPath: Call*): Set[List[String]] =
      val atSink                 = TaskFingerprint(sink, Nil, 0)
      val atMiddle               = TaskFingerprint(middle, Nil, 0)
      def path(nodes: Seq[Call]) = nodes.map(PathElement(_)).toVector
      val results = mutable.Map(atMiddle -> known.map(p => TableEntry(path(p))).toList)
      val held    = ReachableByTask(TaskStack(atSink, atMiddle), SharedPath.from(path(initialPath)))
      HeldTaskCompletion(List(held), results, CheckedPaths.forQuery(List(sink), List(source)))
          .completeHeldTasks()
      names(results.getOrElse(atSink, Nil))

    def names(entries: List[TableEntry]): Set[List[String]] =
        entries.map(_.path.map(_.node.asInstanceOf[Call].name).toList).toSet
  end Table

  "a held task" should {
      "be completed with the longest path when that repeats no node" in {
          val t = Table()
          import t.*
          complete(List(source, middle), List(source, a, middle))(b, sink) shouldBe
              Set(List("source", "a", "middle", "b", "sink"))
      }

      "be completed with the shortest path when the longest repeats a node" in {
          val t = Table()
          import t.*
          complete(List(source, middle), List(source, a, middle))(a, sink) shouldBe
              Set(List("source", "middle", "a", "sink"))
      }

      "not be completed when every path repeats a node" in {
          val t = Table()
          import t.*
          complete(List(source, a, middle), List(source, a, b, middle))(a, sink) shouldBe Set.empty
      }

      "keep the unchecked flow when the shortest path of all goes through a check" in {
          val t = Table()
          import t.*
          tag(check, "predicate")
          complete(
            List(source, check, middle),
            List(source, b, c, middle),
            List(source, a, b, c, middle)
          )(a, sink) shouldBe Set(List("source", "b", "c", "middle", "a", "sink"))
      }

      "be completed up to the parent before the node that repeats" in {
          val t = Table()
          import t.*
          val List(atSink, atB, atMiddle) =
              List(sink, b, middle).map(TaskFingerprint(_, Nil, 0)): @unchecked
          val known   = TableEntry(Vector(source, a, middle).map(PathElement(_)))
          val results = mutable.Map(atMiddle -> List(known))
          val held = ReachableByTask(
            TaskStack(atSink, atB, atMiddle),
            SharedPath.from(Vector(b, a, sink).map(PathElement(_)))
          )
          val heldAtB =
              ReachableByTask(
                TaskStack(atSink, atB),
                SharedPath.from(Vector(b, a, sink).map(PathElement(_)))
              )
          HeldTaskCompletion(
            List(held, heldAtB),
            results,
            CheckedPaths.forQuery(List(sink), List(source))
          ).completeHeldTasks()
          names(results.getOrElse(atB, Nil)) shouldBe Set(List("source", "a", "middle", "b"))
          results.getOrElse(atSink, Nil) shouldBe empty
      }

      "be completed when a node is on the path once for each of two calls" in {
          val t = Table()
          import t.*
          val List(atSink, atMiddle) =
              List(sink, middle).map(TaskFingerprint(_, Nil, 0)): @unchecked
          val known = TableEntry(Vector(
            PathElement(source),
            PathElement(a, callSiteStack = List(c)),
            PathElement(middle)
          ))
          val results = mutable.Map(atMiddle -> List(known))
          val held =
              ReachableByTask(
                TaskStack(atSink, atMiddle),
                SharedPath.from(Vector(a, sink).map(PathElement(_)))
              )
          HeldTaskCompletion(List(held), results, CheckedPaths.forQuery(List(sink), List(source)))
              .completeHeldTasks()
          names(results.getOrElse(atSink, Nil)) shouldBe
              Set(List("source", "a", "middle", "a", "sink"))
      }
  }
end HeldTaskCompletionTests
