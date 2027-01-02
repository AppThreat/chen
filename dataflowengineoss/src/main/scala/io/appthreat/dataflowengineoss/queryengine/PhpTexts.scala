package io.appthreat.dataflowengineoss.queryengine

import io.shiftleft.codepropertygraph.generated.Operators
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.ArgumentBinding.isPhp

import scala.annotation.tailrec

/** The places where a PHP program uses a value as text: `"a $x"`, `$a . $x`, `echo $x`. */
private[queryengine] object PhpTexts:

  private val Operations =
      Set("<operator>.concat", "<operator>.assignmentConcat", "encaps", "echo", "print")

  private val Functions = Set(
    "exec",
    "htmlentities",
    "htmlspecialchars",
    "passthru",
    "shell_exec",
    "sprintf",
    "strtolower",
    "strtoupper",
    "strval",
    "system",
    "trim"
  )

  /** No property has this name. */
  private val NoProperty = "\u0004"

  /** Whether `call` uses `value`, an argument of it, as text. */
  def isTextOf(call: Call, value: AstNode): Boolean =
      (Operations.contains(call.name) ||
          Functions.contains(call.name) && call.methodFullName == call.name ||
          call.name == Operators.cast && call.argumentOption(1).exists(
            _.code.toLowerCase == "string"
          )) && call.argument.exists(_ == value) && isPhp(call)

  /** The property of the object `value` that its `__toString` reads, or a name that no property has
    * where it reads none. None where it is not known, or reads several.
    */
  def propertyOfText(value: AstNode): Option[String] =
      PhpReceivers.textMethods(value).flatMap { methods =>
        val read = methods.map(PassedObjects.propertiesRead)
        if methods.forall(_.methodReturn.toReturn.forall(_.astChildren.forall(isFixed))) then
          Some(NoProperty)
        else if read.exists(_.isEmpty) then None
        else
          val accesses = read.flatten.flatten
          val names = accesses.map {
              case access: Call if access.name == Operators.fieldAccess =>
                  ObjectUses.memberName(access)
              case _ => None
          }
          names.distinct match
            case Nil        => Some(NoProperty)
            case List(name) => name
            case _          => None
      }

  /** Whether `value` is a literal or a number, maybe cast to a string. */
  @tailrec
  private def isFixed(value: AstNode): Boolean =
      value match
        case _: Literal => true
        case cast: Call if cast.name == Operators.cast && !PhpPlainValues.isPlain(cast) =>
            cast.argumentOption(2) match
              case Some(inner) => isFixed(inner)
              case None        => false
        case other => PhpPlainValues.isPlain(other)

  /** Whether the value at the head of `path` is used as text next, maybe under other names. */
  @tailrec
  def endsAsText(path: SharedPath): Boolean =
      path.lift(1).map(_.node) match
        case Some(next) =>
            val here = path.head.node
            (here, next) match
              case (value: AstNode, call: Call) if isTextOf(call, value) => true
              case (value: Expression, target: Identifier)
                  if target.argumentIndex == 1 && target.inCall.exists(c =>
                      c.name == Operators.assignment && c.argumentOption(2).contains(value)
                  ) => endsAsText(path.tail)
              case (one: Identifier, other: Identifier) if one.name == other.name =>
                  endsAsText(path.tail)
              case _ => false
        case None => false
end PhpTexts
