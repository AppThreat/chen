package io.appthreat.dataflowengineoss.queryengine

import io.shiftleft.OverflowDbTestInstance
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{EdgeTypes, NodeTypes, Properties}
import org.scalatest.matchers.should.Matchers.*
import org.scalatest.wordspec.AnyWordSpec
import overflowdb.*

import scala.annotation.nowarn
import scala.collection.mutable

/** What the completion of held tasks must keep when task stacks, table cells or joined paths are
  * stored in another way: every parent gets its results, whatever the number of rounds, and the
  * table does not depend on the order in which tasks and results arrive.
  */
@nowarn(
  "cat=deprecation"
) // builds raw overflowdb nodes; setProperty is the only way without a diff graph
class HeldTaskRoundsTests extends AnyWordSpec:

  /** Calls named `n1` to `n12` with the ids 1 to 12, and a source and a sink. */
  private class Nodes:
    val graph: Graph = OverflowDbTestInstance.create

    private val numbered = (1 to 12).map(i => i -> call(s"n$i", i)).toMap
    val source: Call     = call("source", 100)
    val sink: Call       = call("sink", 101)

    def n(i: Int): Call = numbered(i)

    private def call(name: String, id: Long): Call =
      val created = graph.addNode(id, NodeTypes.CALL)
      created.setProperty(Properties.NAME.name, name)
      created.setProperty(Properties.CODE.name, name)
      created.asInstanceOf[Call]

    /** Makes `call` a check of the arguments. */
    def check(call: Call, arguments: Call*): Unit =
      val tag = graph + NodeTypes.TAG
      tag.setProperty(Properties.NAME.name, "predicate")
      call --- EdgeTypes.TAGGED_BY --> tag
      arguments.foreach(argument => call --- EdgeTypes.ARGUMENT --> argument)

    /** The table after the held tasks are completed. A cell is a list, so that a result that is
      * there twice is seen.
      */
    def complete(
      held: Seq[ReachableByTask],
      known: Seq[(TaskFingerprint, Vector[PathElement])]
    ): Map[TaskFingerprint, List[List[String]]] =
      val table = mutable.Map.from(
        known.groupMap(_._1)(entry => TableEntry(entry._2)).view.mapValues(_.toList)
      )
      val checkedPaths = CheckedPaths.forQuery(List(sink), List(source))
      HeldTaskCompletion(held.toList, table, checkedPaths).completeHeldTasks()
      table.view.mapValues(_.map(text).sortBy(_.mkString(" "))).toMap
          .filter((_, results) => results.nonEmpty)
  end Nodes

  /** The names on a path, with the call sites and the label where they are set. */
  private def text(entry: TableEntry): List[String] =
      entry.path.map { element =>
        val callSites = element.callSiteStack.map(_.name)
        element.node.asInstanceOf[Call].name +
            (if callSites.isEmpty then "" else callSites.mkString("@", ",", "")) +
            (if element.outEdgeLabel.isEmpty then "" else s":${element.outEdgeLabel}")
      }.toList

  private def at(node: Call, callSites: Call*): TaskFingerprint =
      TaskFingerprint(node, callSites.toList, 0)

  private def path(nodes: Call*): Vector[PathElement] = nodes.map(PathElement(_)).toVector

  private def task(stack: Seq[TaskFingerprint], rest: Seq[PathElement]): ReachableByTask =
      ReachableByTask(TaskStack(stack.head, stack.tail*), SharedPath.from(rest))

  private def held(stack: TaskFingerprint*)(rest: PathElement*): ReachableByTask =
      task(stack, rest)

  "held tasks that wait for one another" should {
      "be completed over as many rounds as the chain is long, in any order" in {
          val t = Nodes()
          import t.*
          val chain = List(
            held(at(sink), at(n(4)))(path(sink)*),
            held(at(n(4)), at(n(3)))(path(n(4))*),
            held(at(n(3)), at(n(2)))(path(n(3))*),
            held(at(n(2)), at(n(1)))(path(n(2))*)
          )
          chain.permutations.foreach { tasks =>
            val table = complete(tasks, Seq(at(n(1)) -> path(source, n(1))))
            table(at(n(2))) shouldBe List(List("source", "n1", "n2"))
            table(at(n(3))) shouldBe List(List("source", "n1", "n2", "n3"))
            table(at(n(4))) shouldBe List(List("source", "n1", "n2", "n3", "n4"))
            table(at(sink)) shouldBe List(List("source", "n1", "n2", "n3", "n4", "sink"))
          }
      }

      "replace a result by a longer one that a later round finds, and pass that on" in {
          val t = Nodes()
          import t.*
          val tasks = List(
            held(at(sink), at(n(3)))(path(sink)*),
            held(at(n(3)), at(n(2)))(path(n(3))*),
            held(at(n(2)), at(n(1)))(path(n(2))*)
          )
          val known = List(
            at(n(1)) -> path(source, n(1)),
            at(n(3)) -> path(source, n(3))
          )
          val table = complete(tasks, known)
          table(at(n(3))) shouldBe List(List("source", "n1", "n2", "n3"))
          table(at(sink)) shouldBe List(List("source", "n1", "n2", "n3", "sink"))
      }

      "end when two of them wait for each other" in {
          val t = Nodes()
          import t.*
          val tasks = List(
            held(at(sink), at(n(1)))(path(sink)*),
            held(at(n(1)), at(n(2)))(path(n(1))*),
            held(at(n(2)), at(n(1)))(path(n(2))*)
          )
          val table = complete(tasks, Seq(at(n(1)) -> path(source, n(1))))
          table(at(n(1))) shouldBe List(List("source", "n1"))
          table(at(n(2))) shouldBe List(List("source", "n1", "n2"))
          table(at(sink)) shouldBe List(List("source", "n1", "sink"))
      }
  }

  "the parents on a task stack" should {
      "each get the result up to their own place on the path" in {
          val t = Nodes()
          import t.*
          val stack = List(at(sink), at(n(4)), at(n(3)), at(n(1)))
          val tasks = List(
            task(stack, path(n(2), n(3), n(4), n(5), sink)),
            // Something has to wait for a parent, or its results are not read
            task(stack.take(3), path(n(4), n(5), sink)),
            task(stack.take(2), path(n(5), sink))
          )
          val table = complete(tasks, Seq(at(n(1)) -> path(source, n(1))))
          table(at(n(3))) shouldBe List(List("source", "n1", "n2", "n3"))
          table(at(n(4))) shouldBe List(List("source", "n1", "n2", "n3", "n4"))
          table(at(sink)) shouldBe List(List("source", "n1", "n2", "n3", "n4", "n5", "sink"))
      }

      "each get a result when two tasks with different stacks are held at the same place" in {
          val t = Nodes()
          import t.*
          val other = n(9)
          val tasks = List(
            held(at(sink), at(n(1)))(path(n(2), sink)*),
            held(at(other), at(n(1)))(path(n(3), other)*)
          )
          val table = complete(tasks, Seq(at(n(1)) -> path(source, n(1))))
          table(at(sink)) shouldBe List(List("source", "n1", "n2", "sink"))
          table(at(other)) shouldBe List(List("source", "n1", "n3", "n9"))
      }
  }

  "a node on two call-site stacks" should {
      "be two places that do not share results" in {
          val t = Nodes()
          import t.*
          val (first, second) = (n(11), n(12))
          val tasks = List(
            held(at(sink), at(n(1), first))(path(n(2), sink)*),
            held(at(sink), at(n(1), second))(path(n(3), sink)*)
          )
          val fromFirst = Vector(PathElement(n(5)), PathElement(n(1), List(first)))
          complete(tasks, Seq(at(n(1), first) -> fromFirst))(at(sink)) shouldBe
              List(List("n5", "n1@n11", "n2", "sink"))

          val fromSecond = Vector(PathElement(n(6)), PathElement(n(1), List(second)))
          complete(tasks, Seq(at(n(1), first) -> fromFirst, at(n(1), second) -> fromSecond))(
            at(sink)
          ) shouldBe
              List(
                List("n5", "n1@n11", "n2", "sink"),
                List("n6", "n1@n12", "n3", "sink")
              )
      }

      "be told apart as a parent, and may be on one path once for each stack" in {
          val t = Nodes()
          import t.*
          val (first, second) = (n(11), n(12))
          val rest = Vector(
            PathElement(n(2), List(first)),
            PathElement(n(3)),
            PathElement(n(2), List(second)),
            PathElement(sink)
          )
          val stack = List(at(sink), at(n(2), second), at(n(2), first), at(n(1)))
          val tasks = List(
            task(stack, rest),
            task(stack.take(3), rest.drop(1)),
            task(stack.take(2), rest.drop(3)),
            // Two more sinks, each of which shows what one of the parents was given
            held(at(n(4)), at(n(2), first))(PathElement(n(4))),
            held(at(n(5)), at(n(2), second))(PathElement(n(5)))
          )
          val table = complete(tasks, Seq(at(n(1)) -> path(source, n(1))))
          table(at(n(4))) shouldBe List(List("source", "n1", "n2@n11", "n4"))
          table(at(n(5))) shouldBe List(List("source", "n1", "n2@n11", "n3", "n2@n12", "n5"))
          table(at(sink)) shouldBe
              List(List("source", "n1", "n2@n11", "n3", "n2@n12", "sink"))
      }

      "keep two results that differ only in the call sites of their start" in {
          val t = Nodes()
          import t.*
          val tasks = List(held(at(sink), at(n(1)))(path(sink)*))
          val known = List(n(11), n(12)).map(callSite =>
              at(n(1)) -> Vector(PathElement(source, List(callSite)), PathElement(n(1)))
          )
          complete(tasks, known)(at(sink)) shouldBe
              List(List("source@n11", "n1", "sink"), List("source@n12", "n1", "sink"))
      }
  }

  "a node that is asked about under another field or call depth" should {
      "be another place" in {
          val t = Nodes()
          import t.*
          val asked = List(
            at(n(1)).copy(fieldContext = Some("name")),
            at(n(1)).copy(fieldContext = Some("price")),
            at(n(1)).copy(callDepth = 1)
          )
          val tasks = asked.map(place => held(at(sink), place)(path(n(2), sink)*))
          asked.zipWithIndex.foreach { (place, i) =>
              complete(tasks, Seq(place -> path(n(i + 4), n(1))))(at(sink)) shouldBe
                  List(List(s"n${i + 4}", "n1", "n2", "sink"))
          }
          complete(tasks, Seq(at(n(1)) -> path(source, n(1)))).get(at(sink)) shouldBe None
      }
  }

  "a task or a result that is there twice" should {
      "give one result" in {
          val t = Nodes()
          import t.*
          val task  = held(at(sink), at(n(1)))(path(n(2), sink)*)
          val entry = at(n(1)) -> path(source, n(1))
          val table = complete(List(task, task.copy(), task), List(entry, entry, entry))
          table(at(n(1))) shouldBe List(List("source", "n1"))
          table(at(sink)) shouldBe List(List("source", "n1", "n2", "sink"))
      }

      "not add to a result that the sink has already" in {
          val t = Nodes()
          import t.*
          val table = complete(
            List(held(at(sink), at(n(1)))(path(n(2), sink)*)),
            List(at(n(1)) -> path(source, n(1)), at(sink) -> path(source, n(1), n(2), sink))
          )
          table(at(sink)) shouldBe List(List("source", "n1", "n2", "sink"))
      }
  }

  "a choice between paths of the same length" should {
      "not depend on which one comes first" in {
          val t = Nodes()
          import t.*
          val tasks = List(held(at(sink), at(n(1)))(path(sink)*))
          val known = List(n(3), n(4), n(5), n(6)).map(via => at(n(1)) -> path(source, via, n(1)))
          known.permutations.foreach { entries =>
              complete(tasks, entries)(at(sink)) shouldBe List(List("source", "n3", "n1", "sink"))
          }
      }

      "not depend on which task finds it first" in {
          val t = Nodes()
          import t.*
          // The tasks are completed in the order of these ids, and the second one is the one to keep
          val vias  = List(n(9), n(10), n(11))
          val tasks = vias.map(via => held(at(sink), at(via))(path(n(2), sink)*))
          val known = vias.map(via => at(via) -> path(source, via))
          for held <- tasks.permutations; entries <- known.permutations do
            complete(held, entries)(at(sink)) shouldBe List(List("source", "n10", "n2", "sink"))
      }

      "compare the ids as text, so that 10 comes before 9" in {
          val t = Nodes()
          import t.*
          val tasks = List(held(at(sink), at(n(1)))(path(sink)*))
          val known = List(n(9), n(10)).map(via => at(n(1)) -> path(source, via, n(1)))
          known.permutations.foreach { entries =>
              complete(tasks, entries)(at(sink)) shouldBe List(List("source", "n10", "n1", "sink"))
          }
      }

      "look at the labels of the edges when the nodes are the same" in {
          val t = Nodes()
          import t.*
          val tasks = List(held(at(sink), at(n(1)))(path(sink)*))
          val known = List("a", "b", "c").map(label =>
              at(n(1)) -> Vector(PathElement(source, outEdgeLabel = label), PathElement(n(1)))
          )
          known.permutations.foreach { entries =>
              complete(tasks, entries)(at(sink)) shouldBe List(List("source:a", "n1", "sink"))
          }
      }
  }

  "a check that a path passes where its two parts are joined" should {
      "count, so that a shorter path without one is kept" in {
          val t = Nodes()
          import t.*
          val (isValid, checked, compared) = (n(7), n(8), n(9))
          check(isValid, checked, compared)
          val tasks = List(
            held(at(sink), at(checked))(path(compared, sink)*),
            held(at(sink), at(n(1)))(path(sink)*)
          )
          val known = List(
            at(checked) -> path(source, n(2), n(3), n(4), checked),
            at(n(1))    -> path(source, n(1))
          )
          for held <- tasks.permutations; entries <- known.permutations do
            complete(held, entries)(at(sink)) shouldBe List(List("source", "n1", "sink"))
      }
  }

  "the table" should {
      "be the same for every order of the tasks and the results" in {
          val t = Nodes()
          import t.*
          val isValid = n(7)
          check(isValid)
          val tasks = List(
            held(at(sink), at(n(3)))(path(n(4), sink)*),
            held(at(sink), at(n(3)), at(n(2)))(path(n(3), n(4), sink)*),
            held(at(n(3)), at(n(1)))(path(n(5), n(3))*),
            held(at(n(2)), at(n(1)))(path(n(6), n(2))*)
          )
          val known = List(
            at(n(1)) -> path(source, n(1)),
            at(n(1)) -> path(source, isValid, n(8), n(1)),
            at(n(3)) -> path(source, n(3)),
            at(n(3)) -> path(source, n(9), n(3)),
            at(n(2)) -> path(source, isValid, n(9), n(8), n(2))
          )
          val table = complete(tasks, known)
          table(at(n(1))) shouldBe List(List("source", "n1"))
          table(at(n(2))) shouldBe List(List("source", "n1", "n6", "n2"))
          table(at(n(3))) shouldBe List(List("source", "n1", "n6", "n2", "n3"))
          table(at(sink)) shouldBe List(List("source", "n1", "n6", "n2", "n3", "n4", "sink"))
          for held <- tasks.permutations; entries <- known.permutations do
            complete(held, entries) shouldBe table
      }
  }
end HeldTaskRoundsTests
