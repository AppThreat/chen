package io.appthreat.php2atom.safetynet

import io.appthreat.php2atom.testfixtures.{BookshopFixture, Snapshot}
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import scala.jdk.CollectionConverters.*

/** Compares the graph of the bookshop project with `safetynet/graph.txt`, so that a faster
  * frontend, linker or data-flow pass cannot lose a node, an edge, a type, a call target or a tag
  * unnoticed.
  */
class PhpGraphSnapshotTests extends BookshopFixture:

  private lazy val cpg: Cpg = bookshop()

  private def section(title: String, lines: Iterator[String]): List[String] =
      s"## $title" :: lines.map(portable).toList.sorted

  private def counts(title: String, keys: Iterator[String]): List[String] =
      section(title, keys.toList.groupBy(identity).iterator.map((key, all) => s"$key ${all.size}"))

  private def types(typeFullName: String, hints: Seq[String]): String =
      if hints.isEmpty then typeFullName else s"$typeFullName hints [${hints.mkString(", ")}]"

  private def owner(method: Method): String = s"${method.filename}#${method.fullName}"

  "the graph of the bookshop project" should {
      "have the nodes, edges, types and call targets of its snapshot" in {
          val nodes = cpg.graph.nodes().asScala.toList
          val edges = cpg.graph.edges().asScala.toList
          val lines =
              counts("nodes per label", nodes.iterator.map(_.label)) ++
                  counts("edges per label", edges.iterator.map(_.label)) ++
                  counts(
                    "edges per label and ends",
                    edges.iterator.map(e => s"${e.label} ${e.outNode.label}->${e.inNode.label}")
                  ) ++
                  section(
                    "methods",
                    cpg.method.map(m =>
                        s"${owner(m)} signature [${m.signature}] external ${m.isExternal} " +
                            s"modifiers [${m.modifier.modifierType.l.sorted.mkString(", ")}] returns " +
                            types(
                              m.methodReturn.typeFullName,
                              m.methodReturn.dynamicTypeHintFullName
                            )
                    )
                  ) ++
                  section(
                    "type declarations",
                    cpg.typeDecl.map(t =>
                        s"${t.filename}#${t.fullName} external ${t.isExternal} inherits " +
                            s"[${t.inheritsFromTypeFullName.mkString(", ")}]"
                    )
                  ) ++
                  section("types", cpg.typ.map(_.fullName)) ++
                  section(
                    "members",
                    cpg.member.map(m =>
                        s"${m.typeDecl.fullName}.${m.name}: " +
                            types(m.typeFullName, m.dynamicTypeHintFullName)
                    )
                  ) ++
                  section(
                    "parameters",
                    cpg.parameter.map(p =>
                        s"${owner(p.method)} ${p.index} ${oneLine(p.code)} " +
                            s"${p.evaluationStrategy} variadic ${p.isVariadic}: " +
                            types(p.typeFullName, p.dynamicTypeHintFullName)
                    )
                  ) ++
                  section(
                    "locals",
                    cpg.local.map(l =>
                        s"${place(l)} ${l.method.fullName.headOption.getOrElse("-")} ${l.name}: " +
                            types(l.typeFullName, l.dynamicTypeHintFullName)
                    )
                  ) ++
                  section(
                    "identifiers",
                    cpg.identifier.map(i =>
                        s"${place(i)} ${i.name}: ${types(i.typeFullName, i.dynamicTypeHintFullName)}"
                    )
                  ) ++
                  section("calls", cpg.call.map(callLine)) ++
                  section("tags of the frontend", tagLines(cpg).iterator)
          Snapshot.check("graph.txt", lines)
      }
  }

  private def callLine(call: Call): String =
    val callees = call.callee(using NoResolve)
        .map(m => s"${m.filename}#${m.fullName}").l.sorted
    s"${describe(call)} -> ${call.methodFullName} ${call.dispatchType} type " +
        s"${types(call.typeFullName, call.dynamicTypeHintFullName)} " +
        s"callees [${callees.mkString(", ")}]"
end PhpGraphSnapshotTests
