package io.appthreat.ruby2atom.dataflow

import io.appthreat.dataflowengineoss.DefaultSemantics
import io.appthreat.dataflowengineoss.language.*
import io.appthreat.dataflowengineoss.layers.dataflows.{OssDataFlow, OssDataFlowOptions}
import io.appthreat.dataflowengineoss.queryengine.EngineContext
import io.appthreat.dataflowengineoss.semanticsloader.Semantics
import io.appthreat.ruby2atom.testfixtures.Ruby2AtomFixture
import io.appthreat.x2cpg.passes.taggers.{ChennaiTagsPass, EasyTagsPass}
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.{Languages, Operators}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.layers.LayerCreatorContext
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

import scala.io.{Codec, Source}
import scala.util.Using

/** Runs the small programs of `dataflow/programs.txt`, which says for each whether data from
  * outside reaches a call that acts on it. `dataflow/programs.jsonl` holds what ruby_ast_gen makes
  * of them, the files of one program in each line, and is written by `ruby/regenerate_fixtures.sh`.
  */
class RubyFlowProgramsTests extends AnyWordSpec with Matchers:

  import RubyFlowProgramsTests.*

  private val programs =
      read("dataflow/programs.txt").zipAll(lines("dataflow/programs.jsonl"), null, null)

  programs.groupBy(_._1.section).toList.sortBy(_._1).foreach { (section, members) =>
      s"Ruby data is followed exactly where it goes: $section" in {
          val wrong = members.filter((program, json) =>
              hasFlow(program, json) != program.hasFlow
          )
          wrong.map((p, _) =>
              s"${if p.hasFlow then "missed" else "false"}: ${p.source}"
          ) shouldBe Nil
      }
  }

object RubyFlowProgramsTests:

  final case class Program(section: String, hasFlow: Boolean, source: String)

  private def lines(resource: String): List[String] =
      Using.resource(Source.fromResource(resource)(using Codec.UTF8))(_.getLines().toList)

  /** A program starts with `+ ` or `- ` and goes on over the lines that are indented by two spaces.
    * `@path` after the sign names its file, which is `program.rb` otherwise, and a line `=== path`
    * starts another one.
    */
  private def read(resource: String): List[Program] =
      lines(resource).foldLeft(("", List.empty[Program])) { case ((section, found), line) =>
          if line.startsWith("## ") then (line.drop(3), found)
          else if line.startsWith("+ ") || line.startsWith("- ") then
            (section, Program(section, line.head == '+', line.drop(2)) :: found)
          else if line.startsWith("  ") then
            val program = found.head
            (section, program.copy(source = s"${program.source}\n${line.drop(2)}") :: found.tail)
          else (section, found)
      }._2.reverse

  /** The sources of a program by their path. */
  private def filesOf(program: Program): Map[String, String] =
    val text =
        if program.source.startsWith("@") then s"=== ${program.source.drop(1)}"
        else s"=== program.rb\n${program.source}"
    text.split("(?m)^=== ").filter(_.nonEmpty).map { file =>
      val end = file.indexWhere(_.isWhitespace)
      file.take(end) -> s"${file.drop(end + 1).stripSuffix("\n")}\n"
    }.toMap

  private val SourceTags = "framework-input|cli-source|framework-route|event-input"
  private val SinkTags =
      "code-execution|shell-exec|sql|file-io|framework-output|reflection|template-injection|" +
          "unsafe-deserialization|http-client|network|regex|mail|ldap|xxe"

  private def hasFlow(program: Program, json: String): Boolean =
    val sources = filesOf(program)
    val files = ujson.read(json).arr.toList.map { file =>
      val path = file("path").str
      (path, sources(path), file("ast"))
    }
    val cpg = Ruby2AtomFixture.buildProgram(files).cpg
    try
      new OssDataFlow(new OssDataFlowOptions()).run(new LayerCreatorContext(cpg))
      new EasyTagsPass(cpg).createAndApply()
      new ChennaiTagsPass(cpg).createAndApply()
      reaches(cpg)
    finally cpg.close()

  private lazy val semantics = Semantics.fromList(
    DefaultSemantics().elements ++ DefaultSemantics.flowsForLanguage(Languages.RUBYSRC)
  )

  private def reaches(cpg: Cpg): Boolean =
    given EngineContext = EngineContext(semantics)
    val sources = cpg.tag.name(SourceTags).parameter.l ++ cpg.tag.name(SourceTags).call.l ++
        cpg.tag.name(SourceTags).identifier.l ++ cpg.typeRef.where(_.tag.name(SourceTags)).l
    // a sink that acts on some of its arguments only has these tagged
    val sinks = cpg.tag.name(SinkTags).call.l.distinct.flatMap { call =>
        // or the statement in the list that `User.exists?(["name = '#{name}'"])` is given
        (call.argument ++ call.argument.isCall.nameExact(Operators.arrayInitializer).argument)
            .where(_.tag.nameExact("sink-argument")).l match
          case Nil if hasOwnResult(call) =>
              call.argument.filterNot(a =>
                  a.isInstanceOf[MethodRef] || a.argumentIndex == 0 && a.code == "self"
              ).l
          case Nil       => call :: Nil
          case arguments => arguments
    } ++ cpg.ret.where(_.tag.name(SinkTags)).l ++ cpg.tag.name(SinkTags).parameter.l
    // `eval(gets)`
    sinks.exists(sources.contains) ||
    sinks.iterator.reachableByFlows(sources.iterator).exists(path => !isSanitized(path.elements))

  /** What a block or a method of the program returns to a call is no value the call acts on. */
  private def hasOwnResult(call: Call): Boolean =
      call.name != "initialize" && call.argument.exists(_.isInstanceOf[MethodRef]) ||
          call._callOut.exists { case m: Method => !m.isExternal; case _ => false }

  /** Whether the path goes through a call that makes its value safe for the sink it ends at. */
  private def isSanitized(path: List[AstNode]): Boolean =
    val call = path.last.inAstMinusLeaf.collectAll[Call].take(1).l
    val kinds = (path.last :: call).flatMap {
        case e: Expression => e.tag.name.l
        case _             => Nil
    }.toSet
    def isListed(node: AstNode) = node match
      case e: Expression =>
          val tags = e.tag.name.l
          tags.contains("sanitizer") && !tags.exists(_.startsWith("sanitizer-"))
      case _ => false
    path.exists(_.inAst.takeWhile(!_.isInstanceOf[Method]).exists(isListed)) || path.exists(
      _.inAst.takeWhile(!_.isInstanceOf[Method]).collectAll[Call].exists(c =>
          !call.contains(c) && c.tag.name.exists(t =>
              t.startsWith("sanitizer-") && kinds.contains(t.stripPrefix("sanitizer-"))
          )
      )
    )
end RubyFlowProgramsTests
