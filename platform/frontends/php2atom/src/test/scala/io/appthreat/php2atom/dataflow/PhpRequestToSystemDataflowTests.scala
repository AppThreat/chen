package io.appthreat.php2atom.dataflow

import io.appthreat.dataflowengineoss.language.*
import io.appthreat.php2atom.testfixtures.{PhpCode2CpgFixture, PhpTestCpg}
import io.shiftleft.codepropertygraph.generated.nodes.Call
import io.shiftleft.semanticcpg.language.*

import java.util.concurrent.Executors
import scala.concurrent.duration.Duration
import scala.concurrent.{Await, ExecutionContext, Future}
import scala.io.Source
import scala.util.Using

/** Runs the programs of `dataflow/request-to-system.txt`, which says what each one is expected to
  * give.
  */
class PhpRequestToSystemDataflowTests extends PhpCode2CpgFixture(runOssDataflow = true):

  private case class Program(section: String, hasFlow: Boolean, body: String)

  private val programs: List[Program] =
    val lines = Using.resource(Source.fromResource("dataflow/request-to-system.txt")(using
    scala.io.Codec.UTF8))(_.getLines().toList)
    lines.foldLeft(("", List.empty[Program])) { case ((section, found), line) =>
        if line.startsWith("## ") then (line.drop(3), found)
        else if line.startsWith("+ ") || line.startsWith("- ") then
          (section, Program(section, line.head == '+', line.drop(2)) :: found)
        else (section, found)
    }._2.reverse

  private def hasFlow(body: String): Boolean =
    val cpg = new PhpTestCpg(runOssDataflow = true).moreCode(s"<?php\n$body\n")
    try
      val sources = cpg.call.where(_.tag.nameExact("framework-input")).l ++
          cpg.identifier.where(_.tag.nameExact("framework-input")).l
      cpg.call.name("system").reachableByFlows(sources.iterator).nonEmpty
    finally cpg.close()

  // Each program has a graph of its own, and a few of them are built at the same time.
  private lazy val wrong: List[Program] =
    val pool               = Executors.newFixedThreadPool(4)
    given ExecutionContext = ExecutionContext.fromExecutorService(pool)
    try
        Await.result(
          Future.traverse(programs)(p => Future(Option.when(hasFlow(p.body) != p.hasFlow)(p))),
          Duration.Inf
        ).flatten
    finally pool.shutdown()

  programs.map(_.section).distinct.foreach { section =>
      s"request data is followed exactly where it goes: $section" in {
          wrong.filter(_.section == section)
              .map(p => s"${if p.hasFlow then "missed" else "false"}: ${p.body}") shouldBe Nil
      }
  }

  // One sink is solved before the other, and leaves it a part of the walk
  "request data that passes one function in two calls reaches every sink" in {
      Seq(
        "system($l); print $t;",
        "print $t; system($l);",
        "system($t); print $l;",
        "print $l; system($t);"
      ).foreach { sinks =>
        val cpg = code(s"""<?php
          |function show($$t) { $$l = wrap($$t); $sinks }
          |function wrap($$t) { return tag($$t); }
          |function tag($$b) { return "<" . $$b; }
          |show(wrap($$_POST["c"]));
          |""".stripMargin)
        val reached = cpg.call.name("system", "print")
            .reachableByFlows(cpg.call.where(_.tag.nameExact("framework-input")))
            .map(_.elements.last).collect { case c: Call => c.name }.toSet
        withClue(sinks)(reached shouldBe Set("system", "print"))
      }
  }
end PhpRequestToSystemDataflowTests
