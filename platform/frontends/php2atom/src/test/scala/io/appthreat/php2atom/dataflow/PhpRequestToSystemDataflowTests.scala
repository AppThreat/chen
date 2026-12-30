package io.appthreat.php2atom.dataflow

import io.appthreat.dataflowengineoss.language.*
import io.appthreat.php2atom.testfixtures.PhpCode2CpgFixture
import io.shiftleft.semanticcpg.language.*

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
    val cpg = code(s"<?php\n$body\n")
    val sources = cpg.call.where(_.tag.nameExact("framework-input")).l ++
        cpg.identifier.where(_.tag.nameExact("framework-input")).l
    cpg.call.name("system").reachableByFlows(sources.iterator).nonEmpty

  programs.map(_.section).distinct.foreach { section =>
      s"request data is followed exactly where it goes: $section" in {
          val wrong = programs.filter(p => p.section == section && hasFlow(p.body) != p.hasFlow)
          wrong.map(p => s"${if p.hasFlow then "missed" else "false"}: ${p.body}") shouldBe Nil
      }
  }
end PhpRequestToSystemDataflowTests
