package io.appthreat.dataflowengineoss.queryengine

import io.shiftleft.OverflowDbTestInstance
import io.shiftleft.codepropertygraph.generated.NodeTypes
import io.shiftleft.codepropertygraph.generated.nodes.Call
import org.scalatest.matchers.should.Matchers.*
import org.scalatest.wordspec.AnyWordSpec
import overflowdb.*

import scala.util.Random

class TaskStackTests extends AnyWordSpec:

  private val graph = OverflowDbTestInstance.create
  private val calls = Vector.fill(4)((graph + NodeTypes.CALL).asInstanceOf[Call])

  // every fingerprint is a new object, and few enough are different that stacks repeat them
  private def fingerprint(random: Random): TaskFingerprint =
      TaskFingerprint(
        calls(random.nextInt(calls.size)),
        List.fill(random.nextInt(2))(calls(random.nextInt(2))),
        random.nextInt(2),
        Option.when(random.nextInt(4) == 0)("field")
      )

  private def compare(stack: TaskStack, list: List[TaskFingerprint]): Unit =
    stack.size shouldBe list.size
    stack.head shouldBe list.head
    stack.last shouldBe list.last
    stack.toList shouldBe list
    stack.parents shouldBe list.dropRight(1)
    stack.isLastRepeated shouldBe list.dropRight(1).contains(list.last)

  "a task stack" should {
      "hold a single task" in {
          val task = fingerprint(new Random(1))
          compare(TaskStack(task), List(task))
          TaskStack(task) shouldBe TaskStack(task.copy())
      }

      "read like a list with the same tasks" in {
          for seed <- 1 to 50 do
            val random = new Random(seed)
            val first  = fingerprint(random)
            // each step appends to any of the stacks so far, so that stacks share their beginnings
            val known = scala.collection.mutable.ArrayBuffer(TaskStack(first) -> List(first))
            for _ <- 1 to 60 do
              val (stack, list) = known(random.nextInt(known.size))
              val task          = fingerprint(random)
              known += (stack :+ task) -> (list :+ task)
            known.foreach(compare)
            for (stack, list) <- known do
              val task = fingerprint(random)
              compare(stack.withLast(task), list.dropRight(1) :+ task)
            for (stack, list) <- known; (other, otherList) <- known do
              (stack == other) shouldBe (list == otherList)
              if list == otherList then stack.hashCode shouldBe other.hashCode
      }

      "equal a stack that shares nothing with it" in {
          val tasks    = List.fill(20)(fingerprint(new Random(7)))
          def separate = TaskStack(tasks.head.copy(), tasks.tail.map(_.copy())*)
          separate shouldBe separate
          separate.hashCode shouldBe separate.hashCode
          separate should not be (separate :+ tasks.head)
      }

      "find a repetition where dedup finds one" in {
          for seed <- 1 to 200 do
            val random = new Random(seed)
            var stack  = TaskStack(fingerprint(random))
            // as in the engine, a stack with a repetition is not appended to
            while !stack.isLastRepeated do
              stack.toList.distinct.size shouldBe stack.size
              stack = stack :+ fingerprint(random)
            stack.toList.distinct.size shouldBe stack.size - 1
      }
  }
end TaskStackTests
