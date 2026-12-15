package io.appthreat.x2cpg.passes.taggers

import io.shiftleft.codepropertygraph.generated.nodes.TypeDecl

import scala.collection.mutable

/** The ancestry of a type declaration, shared by the taggers that follow class hierarchies. */
object TypeLineage:

  /** A type and its ancestors, nearest first and each once, following `inheritsFromTypeFullName`
    * breadth first. `resolve` maps a heritage name to the declaration it names, or to nothing when
    * the base is not in the graph.
    */
  def of(td: TypeDecl, resolve: (TypeDecl, String) => Option[TypeDecl]): List[TypeDecl] =
    val seen = mutable.LinkedHashMap[String, TypeDecl](td.fullName -> td)
    var next = List(td)
    while next.nonEmpty do
      next = next
          .flatMap(t => t.inheritsFromTypeFullName.flatMap(resolve(t, _)))
          .filterNot(t => seen.contains(t.fullName))
          .distinctBy(_.fullName)
      next.foreach(t => seen(t.fullName) = t)
    seen.values.toList
