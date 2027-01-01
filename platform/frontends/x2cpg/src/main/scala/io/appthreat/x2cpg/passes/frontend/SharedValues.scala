package io.appthreat.x2cpg.passes.frontend

import io.shiftleft.codepropertygraph.generated.nodes.*
import overflowdb.BatchedUpdate.DiffGraphBuilder
import overflowdb.DetachedNodeGeneric

import java.util.concurrent.ConcurrentHashMap

/** Lets equal property values of a graph be one object. A parser, and the reader of a cached AST,
  * makes a new string for every name, type and piece of code it meets, while a graph holds the same
  * few again and again: every call has a dispatch type, and most names occur many times. The graph
  * keeps these strings as long as it lives.
  *
  * Only the memory differs, not the graph. An instance keeps every value it has seen, so it should
  * live no longer than the pass that adds the nodes. Safe to use from several threads.
  */
final class SharedValues:

  private val known = new ConcurrentHashMap[AnyRef, AnyRef]()

  private def shared[T <: AnyRef](value: T): T =
      if value == null then value
      else
        val before = known.putIfAbsent(value, value)
        if before == null then value else before.asInstanceOf[T]

  /** The number as the graph stores it, a boxed one. */
  private def shared(number: Option[Integer]): Option[Integer] = number.map(shared(_))

  /** Replaces the property values of the nodes that `diff` adds by equal ones seen before. */
  def shareIn(diff: DiffGraphBuilder): Unit =
    val changes = diff.iterator()
    while changes.hasNext do
      changes.next() match
        case node: DetachedNodeGeneric => shareGeneric(node.keyvalues)
        case node: NewNode             => shareTyped(node)
        case _                         =>

  /** Keys and values alternate. */
  private def shareGeneric(keyValues: Array[Object]): Unit =
      if keyValues != null then
        var i = 1
        while i < keyValues.length do
          keyValues(i) match
            case text: String    => keyValues(i) = shared(text)
            case number: Integer => keyValues(i) = shared(number)
            case _               =>
          i += 2

  /** The nodes that make up most of a graph; a node left out here only shares less. A list of types
    * is empty for most nodes, and a parser often makes a new empty one for each.
    */
  private def shareTyped(node: NewNode): Unit =
    node match
      case n: AstNodeNew =>
          n.code = shared(n.code)
          n.lineNumber = shared(n.lineNumber)
          n.columnNumber = shared(n.columnNumber)
      case _ =>
    node match
      case n: DeclarationNew => n.name = shared(n.name)
      case _                 =>
    node match
      case n: NewCall =>
          n.name = shared(n.name)
          n.methodFullName = shared(n.methodFullName)
          n.dispatchType = shared(n.dispatchType)
          n.signature = shared(n.signature)
          n.typeFullName = shared(n.typeFullName)
          n.dynamicTypeHintFullName = shared(n.dynamicTypeHintFullName)
          n.possibleTypes = shared(n.possibleTypes)
      case n: NewIdentifier =>
          n.name = shared(n.name)
          n.typeFullName = shared(n.typeFullName)
          n.dynamicTypeHintFullName = shared(n.dynamicTypeHintFullName)
          n.possibleTypes = shared(n.possibleTypes)
      case n: NewLiteral =>
          n.typeFullName = shared(n.typeFullName)
          n.dynamicTypeHintFullName = shared(n.dynamicTypeHintFullName)
          n.possibleTypes = shared(n.possibleTypes)
      case n: NewBlock =>
          n.typeFullName = shared(n.typeFullName)
          n.dynamicTypeHintFullName = shared(n.dynamicTypeHintFullName)
          n.possibleTypes = shared(n.possibleTypes)
      case n: NewFieldIdentifier => n.canonicalName = shared(n.canonicalName)
      case n: NewLocal =>
          n.typeFullName = shared(n.typeFullName)
          n.dynamicTypeHintFullName = shared(n.dynamicTypeHintFullName)
          n.possibleTypes = shared(n.possibleTypes)
      case n: NewMember  => n.typeFullName = shared(n.typeFullName)
      case n: NewTypeRef => n.typeFullName = shared(n.typeFullName)
      case n: NewMethodRef =>
          n.typeFullName = shared(n.typeFullName)
          n.methodFullName = shared(n.methodFullName)
      case n: NewMethod =>
          n.fullName = shared(n.fullName)
          n.filename = shared(n.filename)
          n.signature = shared(n.signature)
      case n: NewMethodReturn => n.typeFullName = shared(n.typeFullName)
      case n: NewMethodParameterIn =>
          n.typeFullName = shared(n.typeFullName)
          n.dynamicTypeHintFullName = shared(n.dynamicTypeHintFullName)
          n.possibleTypes = shared(n.possibleTypes)
      case n: NewControlStructure => n.parserTypeName = shared(n.parserTypeName)
      case n: NewTypeDecl =>
          n.fullName = shared(n.fullName)
          n.filename = shared(n.filename)
      case n: NewTag =>
          n.name = shared(n.name)
          n.value = shared(n.value)
      case _ =>
    end match
  end shareTyped
end SharedValues
