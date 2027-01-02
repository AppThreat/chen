package io.appthreat.ruby2atom.astcreation

import io.appthreat.ruby2atom.passes.{Defines, GlobalTypes}
import io.shiftleft.codepropertygraph.generated.nodes.NewNode

import java.util.Objects

object RubyIntermediateAst:

  case class TextSpan(
    line: Option[Integer],
    column: Option[Integer],
    lineEnd: Option[Integer],
    columnEnd: Option[Integer],
    offset: Option[(Integer, Integer)],
    text: String
  ):
    def spanStart(newText: String = ""): TextSpan =
        TextSpan(line, column, line, column, offset, newText)

  /** Most-if-not-all constructs in Ruby evaluate to some value, so we name the base class
    * `RubyExpression`.
    */
  sealed class RubyExpression(val span: TextSpan):
    def line: Option[Integer] = span.line

    def column: Option[Integer] = span.column

    def lineEnd: Option[Integer] = span.lineEnd

    def columnEnd: Option[Integer] = span.columnEnd

    def offset: Option[(Integer, Integer)] = span.offset

    def text: String = span.text

    override def hashCode(): Int = Objects.hash(span)

    override def equals(obj: Any): Boolean =
        obj match
          case o: RubyExpression => o.span == span
          case _                 => false

  /** Ruby statements evaluate to some value (and thus are expressions), but also perform some
    * operation, e.g., assignments, method definitions, etc.
    */
  sealed trait RubyStatement extends RubyExpression

  implicit class RubyExpressionHelper(node: RubyExpression):
    def asStatementList: StatementList = node match
      case stmtList: StatementList => stmtList
      case _                       => StatementList(List(node))(node.span)

  final case class Unknown()(span: TextSpan) extends RubyExpression(span)

  final case class StatementList(statements: List[RubyExpression])(span: TextSpan)
      extends RubyExpression(span)
      with RubyStatement:
    override def text: String = statements.size match
      case 0 | 1 => span.text
      case _     => "(...)"

    def size: Int = statements.size

  final case class SingletonStatementList(statements: List[RubyExpression])(span: TextSpan)
      extends RubyExpression(span)
      with RubyStatement:
    override def text: String = statements.size match
      case 0 | 1 => span.text
      case _     => "(...)"

    def size: Int = statements.size

  sealed trait AllowedTypeDeclarationChild

  sealed trait TypeDeclaration extends AllowedTypeDeclarationChild with RubyStatement:
    def name: RubyExpression
    def baseClass: Option[RubyExpression]
    def body: RubyExpression
    def bodyMemberCall: Option[TypeDeclBodyCall]

  sealed trait NamespaceDeclaration extends RubyStatement:
    def namespaceParts: Option[List[String]]

  final case class ModuleDeclaration(
    name: RubyExpression,
    body: RubyExpression,
    fields: List[RubyExpression & RubyFieldIdentifier],
    bodyMemberCall: Option[TypeDeclBodyCall],
    namespaceParts: Option[List[String]]
  )(span: TextSpan)
      extends RubyExpression(span)
      with TypeDeclaration
      with NamespaceDeclaration:
    def baseClass: Option[RubyExpression] = None

  final case class ClassDeclaration(
    name: RubyExpression,
    baseClass: Option[RubyExpression],
    body: RubyExpression,
    fields: List[RubyExpression & RubyFieldIdentifier],
    bodyMemberCall: Option[TypeDeclBodyCall],
    namespaceParts: Option[List[String]]
  )(span: TextSpan)
      extends RubyExpression(span)
      with TypeDeclaration
      with NamespaceDeclaration

  sealed trait AnonymousTypeDeclaration extends RubyExpression with TypeDeclaration

  final case class AnonymousClassDeclaration(
    name: RubyExpression,
    baseClass: Option[RubyExpression],
    body: RubyExpression,
    bodyMemberCall: Option[TypeDeclBodyCall] = None
  )(span: TextSpan)
      extends RubyExpression(span)
      with AnonymousTypeDeclaration

  final case class SingletonClassDeclaration(
    name: RubyExpression,
    baseClass: Option[RubyExpression],
    body: RubyExpression,
    bodyMemberCall: Option[TypeDeclBodyCall] = None
  )(span: TextSpan)
      extends RubyExpression(span)
      with AnonymousTypeDeclaration

  /** `attr_accessor :name`; `isInSingletonClass` is for one written in `class << self`. */
  final case class FieldsDeclaration(
    fieldNames: List[RubyExpression],
    accessType: String,
    isInSingletonClass: Boolean = false
  )(
    span: TextSpan
  ) extends RubyExpression(span)
      with AllowedTypeDeclarationChild:
    def hasGetter: Boolean = !accessType.endsWith("writer")
    def hasSetter: Boolean = !accessType.endsWith("reader")

    /** `cattr_accessor :level` is about `@@level`. */
    private val isOfClass = accessType.contains("attr_") && !accessType.startsWith("attr_")
    def sigil: String     = if isOfClass then "@@" else "@"

    def variable(name: String): RubyExpression =
      val at = span.spanStart(name)
      if isOfClass then ClassFieldIdentifier()(at) else InstanceFieldIdentifier()(at)

    def isSplattingFieldDecl: Boolean =
        fieldNames.length == 1 && fieldNames.head.isInstanceOf[SplattingRubyNode]
  end FieldsDeclaration

  object FieldsDeclaration:
    /** `attr_reader` of Ruby and the attributes of a class itself in ActiveSupport */
    private val Declares =
        """(?:attr|[cm]attr|thread_[cm]attr)_(?:reader|writer|accessor)|class_attribute""".r

    def isDeclaredBy(method: String): Boolean = Declares.matches(method)

  sealed trait ProcedureDeclaration extends RubyStatement:
    def methodName: String
    def parameters: List[RubyExpression]
    def body: RubyExpression

    /** Sorbet signature resolved from the `sig` block the generator marks with `has_sig`
      * (ruby_ast_gen 2.x); `None` for an untyped method.
      */
    def sig: Option[Sig]

  /** The types of a Sorbet `sig` block: `params(x: X, ...)` names mapped to their type text
    * (`T.nilable(X)` already reduced to `X`, `T.untyped`/`T.any(...)` to `ANY`) and the
    * `.returns(X)` / `.void` answer.
    */
  final case class Sig(parameterTypes: List[(String, String)], returnType: String)

  final case class MethodDeclaration(
    methodName: String,
    parameters: List[RubyExpression],
    body: RubyExpression
  )(
    span: TextSpan,
    signature: Option[Sig] = None
  ) extends RubyExpression(span)
      with ProcedureDeclaration
      with AllowedTypeDeclarationChild:
    def sig: Option[Sig] = signature

  final case class SingletonMethodDeclaration(
    target: RubyExpression,
    methodName: String,
    parameters: List[RubyExpression],
    body: RubyExpression
  )(
    span: TextSpan,
    signature: Option[Sig] = None
  ) extends RubyExpression(span)
      with ProcedureDeclaration
      with AllowedTypeDeclarationChild:
    def sig: Option[Sig] = signature

  final case class SingletonObjectMethodDeclaration(
    methodName: String,
    parameters: List[RubyExpression],
    body: RubyExpression,
    baseClass: RubyExpression
  )(
    span: TextSpan,
    signature: Option[Sig] = None
  ) extends RubyExpression(span)
      with ProcedureDeclaration:
    def sig: Option[Sig] = signature

  sealed trait MethodParameter:
    def name: String

  final case class MandatoryParameter(name: String)(span: TextSpan) extends RubyExpression(span)
      with MethodParameter:
    def toSimpleIdentifier: SimpleIdentifier = SimpleIdentifier()(span)

  final case class OptionalParameter(name: String, defaultExpression: RubyExpression)(
    span: TextSpan
  ) extends RubyExpression(span)
      with MethodParameter

  final case class GroupedParameter(
    name: String,
    tmpParam: RubyExpression,
    multipleAssignment: GroupedParameterDesugaring
  )(span: TextSpan)
      extends RubyExpression(span)
      with MethodParameter

  sealed trait CollectionParameter extends MethodParameter

  final case class ArrayParameter(name: String)(span: TextSpan) extends RubyExpression(span)
      with CollectionParameter

  final case class HashParameter(name: String)(span: TextSpan) extends RubyExpression(span)
      with CollectionParameter

  final case class ProcParameter(name: String)(span: TextSpan) extends RubyExpression(span)
      with MethodParameter

  /** `&nil` declares that a method or block takes no block. It names no parameter. */
  final case class NoBlockParameter()(span: TextSpan) extends RubyExpression(span)

  final case class SingleAssignment(lhs: RubyExpression, op: String, rhs: RubyExpression)(
    span: TextSpan
  ) extends RubyExpression(span)
      with RubyStatement

  trait MultipleAssignment extends RubyStatement:
    def assignments: List[SingleAssignment]

  final case class OperatorAssignment(lhs: RubyExpression, op: String, rhs: RubyExpression)(
    span: TextSpan
  ) extends RubyExpression(span)
      with RubyStatement
      with ControlFlowStatement

  final case class DefaultMultipleAssignment(assignments: List[SingleAssignment])(span: TextSpan)
      extends RubyExpression(span)
      with MultipleAssignment

  final case class GroupedParameterDesugaring(assignments: List[SingleAssignment])(span: TextSpan)
      extends RubyExpression(span)
      with MultipleAssignment

  final case class SplattingRubyNode(target: RubyExpression)(span: TextSpan)
      extends RubyExpression(span)

  final case class AttributeAssignment(
    target: RubyExpression,
    op: String,
    attributeName: String,
    assignmentOperator: String,
    rhs: RubyExpression
  )(span: TextSpan)
      extends RubyExpression(span)

  /** Any structure that conditionally modifies the control flow of the program. These also behave
    * as statements.
    */
  sealed trait ControlFlowStatement extends RubyStatement

  /** A control structure's clause, which may contain an additional control structures.
    */
  sealed trait ControlFlowClause

  /** Any structure that is an Identifier, except self. e.g. `a`, `@a`, `@@a`
    */
  sealed trait RubyIdentifier extends RubyExpression:
    override def toString: String = span.text

  /** Ruby Instance or Class Variable Identifiers: `@a`, `@@a`
    */
  sealed trait RubyFieldIdentifier extends RubyIdentifier:
    def toMemberAccess: MemberAccess =
        MemberAccess(SelfIdentifier()(span), ".", span.text)(span)

  sealed trait SingletonMethodIdentifier

  final case class RescueExpression(
    body: RubyExpression,
    rescueClauses: List[RescueClause],
    elseClause: Option[ElseClause],
    ensureClause: Option[EnsureClause]
  )(span: TextSpan)
      extends RubyExpression(span)
      with ControlFlowStatement

  final case class RescueClause(
    exceptionClassList: Option[RubyExpression],
    variables: Option[RubyExpression],
    thenClause: RubyExpression
  )(span: TextSpan)
      extends RubyExpression(span)
      with ControlFlowClause

  final case class EnsureClause(thenClause: RubyExpression)(span: TextSpan)
      extends RubyExpression(span)
      with ControlFlowClause

  final case class WhileExpression(condition: RubyExpression, body: RubyExpression)(span: TextSpan)
      extends RubyExpression(span)
      with ControlFlowStatement

  final case class DoWhileExpression(condition: RubyExpression, body: RubyExpression)(
    span: TextSpan
  ) extends RubyExpression(span)
      with ControlFlowStatement

  final case class UntilExpression(condition: RubyExpression, body: RubyExpression)(span: TextSpan)
      extends RubyExpression(span)
      with ControlFlowStatement

  final case class IfExpression(
    condition: RubyExpression,
    thenClause: RubyExpression,
    elsifClauses: List[RubyExpression],
    elseClause: Option[RubyExpression]
  )(span: TextSpan)
      extends RubyExpression(span)
      with ControlFlowStatement
      with RubyStatement

  final case class ElsIfClause(condition: RubyExpression, thenClause: RubyExpression)(
    span: TextSpan
  ) extends RubyExpression(span)
      with ControlFlowClause

  final case class ElseClause(thenClause: RubyExpression)(span: TextSpan)
      extends RubyExpression(span)
      with ControlFlowClause

  final case class UnlessExpression(
    condition: RubyExpression,
    trueBranch: RubyExpression,
    falseBranch: Option[RubyExpression]
  )(span: TextSpan)
      extends RubyExpression(span)
      with ControlFlowStatement

  final case class ForExpression(
    forVariable: RubyExpression,
    iterableVariable: RubyExpression,
    doBlock: RubyExpression
  )(span: TextSpan)
      extends RubyExpression(span)
      with ControlFlowStatement

  final case class CaseExpression(
    expression: Option[RubyExpression],
    matchClauses: List[RubyExpression],
    elseClause: Option[RubyExpression]
  )(span: TextSpan)
      extends RubyExpression(span)
      with ControlFlowStatement

  final case class WhenClause(
    matchExpressions: List[RubyExpression],
    matchSplatExpression: Option[RubyExpression],
    thenClause: RubyExpression
  )(span: TextSpan)
      extends RubyExpression(span)
      with ControlFlowClause

  final case class InClause(
    pattern: RubyExpression,
    guard: Option[RubyExpression],
    body: RubyExpression
  )(span: TextSpan)
      extends RubyExpression(span)
      with ControlFlowClause

  final case class ArrayPattern(children: List[RubyExpression])(span: TextSpan)
      extends RubyExpression(span)

  /** `{ key: pattern, ... }` - children are `Association`s, `MatchRest`s or bare `MatchVariable`s
    * (the `{ name: }` shorthand).
    */
  final case class HashPattern(children: List[RubyExpression])(span: TextSpan)
      extends RubyExpression(span)

  /** `[ *prefix, element, *suffix ]` - element positions are not statically known. */
  final case class FindPattern(children: List[RubyExpression])(span: TextSpan)
      extends RubyExpression(span)

  /** `Constant(pattern)` - matches values of the given class and destructures the inner pattern. */
  final case class ConstPattern(const: RubyExpression, pattern: RubyExpression)(span: TextSpan)
      extends RubyExpression(span)

  final case class MatchVariable()(span: TextSpan) extends RubyExpression(span)

  /** `left | right` - matches either alternative. */
  final case class MatchAlt(left: RubyExpression, right: RubyExpression)(span: TextSpan)
      extends RubyExpression(span)

  /** `value pattern => name` - binds the matched value. */
  final case class MatchAs(value: RubyExpression, as: RubyExpression)(span: TextSpan)
      extends RubyExpression(span)

  /** `nil` pattern - matches only nil. */
  final case class MatchNilPattern()(span: TextSpan) extends RubyExpression(span)

  /** `*rest` (or anonymous `*`) - binds the remainder of the matched collection. */
  final case class MatchRest(target: Option[RubyExpression])(span: TextSpan)
      extends RubyExpression(span)

  /** `^value` - equality with an already-bound value; binds nothing. */
  final case class Pin(value: RubyExpression)(span: TextSpan) extends RubyExpression(span)

  /** `if condition` / `unless condition` attached to an `in` clause. */
  final case class GuardClause(condition: RubyExpression, isUnless: Boolean)(span: TextSpan)
      extends RubyExpression(span)

  /** Rightward pattern assignment: `expr => pattern` (raises on no match) and `expr in pattern`
    * (evaluates to the match result). Both may bind pattern variables.
    */
  final case class RightwardMatch(
    value: RubyExpression,
    pattern: RubyExpression,
    raisesOnNoMatch: Boolean
  )(span: TextSpan)
      extends RubyExpression(span)

  final case class NextExpression(value: Option[RubyExpression] = None)(span: TextSpan)
      extends RubyExpression(span)
      with ControlFlowStatement

  final case class BreakExpression(value: Option[RubyExpression] = None)(span: TextSpan)
      extends RubyExpression(span)
      with ControlFlowStatement

  final case class ReturnExpression(expressions: List[RubyExpression])(span: TextSpan)
      extends RubyExpression(span)
      with RubyStatement

  /** Represents an unqualified identifier e.g. `X`, `x`,  `@@x`, `$x`, `$<`, etc. */
  final case class SimpleIdentifier(typeFullName: Option[String] = None)(span: TextSpan)
      extends RubyExpression(span)
      with RubyIdentifier
      with SingletonMethodIdentifier:
    override def toString: String = s"SimpleIdentifier(${span.text}, $typeFullName)"

  /** Represents a type reference successfully determined, e.g. module A; end; A
    */
  final case class TypeIdentifier(typeFullName: String)(span: TextSpan)
      extends RubyExpression(span)
      with RubyIdentifier:
    def isBuiltin: Boolean        = typeFullName.startsWith(GlobalTypes.builtinPrefix)
    override def toString: String = s"TypeIdentifier(${span.text}, $typeFullName)"

  /** Represents a InstanceFieldIdentifier e.g `@x` */
  final case class InstanceFieldIdentifier()(span: TextSpan) extends RubyExpression(span)
      with RubyFieldIdentifier

  /** Represents a ClassFieldIdentifier e.g `@@x` */
  final case class ClassFieldIdentifier()(span: TextSpan) extends RubyExpression(span)
      with RubyFieldIdentifier

  final case class SelfIdentifier()(span: TextSpan) extends RubyExpression(span)
      with SingletonMethodIdentifier

  /** Represents some kind of literal expression.
    */
  sealed trait LiteralExpr:
    def typeFullName: String

  /** Represents a non-interpolated literal. */
  final case class StaticLiteral(typeFullName: String)(span: TextSpan) extends RubyExpression(span)
      with LiteralExpr:
    def isSymbol: Boolean = text.startsWith(":")

    def isString: Boolean = text.startsWith("\"") || text.startsWith("'")

    def innerText: String =
      // Path separators are allowed inside the value so that `require "models/user"` strips its
      // quotes like `require "foo"` always has.
      val strRegex = "['\"]([./:]{0,3}[\\w\\d_/.-]+)(?:\\.rb)?['\"]".r
      text match
        case s":'$content'"                       => content
        case s":$symbol"                          => symbol
        case strRegex(content) if content != null => content
        case s                                    => s

  final case class DynamicLiteral(typeFullName: String, expressions: List[RubyExpression])(
    span: TextSpan
  ) extends RubyExpression(span)
      with LiteralExpr

  final case class RangeExpression(
    lowerBound: RubyExpression,
    upperBound: RubyExpression,
    rangeOperator: RangeOperator
  )(span: TextSpan)
      extends RubyExpression(span)

  final case class RangeOperator(exclusive: Boolean)(span: TextSpan) extends RubyExpression(span)

  final case class ArrayLiteral(
    elements: List[RubyExpression],
    percentArray: Option[String] = None
  )(
    span: TextSpan
  ) extends RubyExpression(span)
      with LiteralExpr:

    /** The generator records the notation ("%w" | "%i" | "%W" | "%I") as the `percent_array` fact;
      * the text checks only serve JSON from generators older than 2.0.
      */
    private def percentArrayOrText: Option[String] = percentArray match
      case Some(p) if p.nonEmpty     => Some(p)
      case _ if text.startsWith("%") => Some(text.take(2))
      case _                         => None

    def isSymbolArray: Boolean = percentArrayOrText.exists(_.equalsIgnoreCase("%i"))

    def isStringArray: Boolean = percentArrayOrText.exists(_.equalsIgnoreCase("%w"))

    def isDynamic: Boolean = percentArrayOrText.exists(p => p.endsWith("I") || p.endsWith("W"))

    def isStatic: Boolean = !isDynamic

    def typeFullName: String = Defines.getBuiltInType(Defines.Array)
  end ArrayLiteral

  sealed trait HashLike extends RubyExpression with LiteralExpr:
    def elements: List[RubyExpression]
    def typeFullName: String = Defines.getBuiltInType(Defines.Hash)

  final case class HashLiteral(elements: List[RubyExpression])(span: TextSpan)
      extends RubyExpression(span)
      with HashLike

  final case class Association(key: RubyExpression, value: RubyExpression)(span: TextSpan)
      extends RubyExpression(span)

  final case class AssociationList(elements: List[RubyExpression])(span: TextSpan)
      extends RubyExpression(span)
      with HashLike

  /** Represents a call.
    */
  sealed trait RubyCall extends RubyExpression:
    def target: RubyExpression
    def arguments: List[RubyExpression]
    def withBlock(block: Block): RubyCallWithBlock[?] =
        SimpleCallWithBlock(target, arguments, block)(span)

  /** Represents traditional calls, e.g. `foo`, `foo x, y`, `foo(x,y)` */
  final case class SimpleCall(target: RubyExpression, arguments: List[RubyExpression])(
    span: TextSpan
  ) extends RubyExpression(span)
      with RubyCall

  final case class RequireCall(
    target: RubyExpression,
    argument: RubyExpression,
    isRelative: Boolean = false,
    isWildCard: Boolean = false,
    constantName: Option[RubyExpression] = None
  )(span: TextSpan)
      extends RubyExpression(span)
      with RubyCall:
    /** `autoload` and `autoload_relative` name a constant before the path. */
    def arguments: List[RubyExpression] = constantName.toList :+ argument
    def asSimpleCall: SimpleCall        = SimpleCall(target, arguments)(span)

  final case class IncludeCall(target: RubyExpression, argument: RubyExpression)(span: TextSpan)
      extends RubyExpression(span)
      with RubyCall:
    def arguments: List[RubyExpression] = List(argument)
    def asSimpleCall: SimpleCall        = SimpleCall(target, arguments)(span)

  final case class RaiseCall(target: RubyExpression, arguments: List[RubyExpression])(
    span: TextSpan
  ) extends RubyExpression(span)
      with RubyCall

  sealed trait AccessModifier extends AllowedTypeDeclarationChild:
    def toSimpleIdentifier: SimpleIdentifier

  sealed trait MethodAccessModifier extends AllowedTypeDeclarationChild:
    def toSimpleIdentifier: SimpleIdentifier
    def method: RubyExpression

  final case class PublicModifier()(span: TextSpan) extends RubyExpression(span)
      with AccessModifier:
    override def toSimpleIdentifier: SimpleIdentifier = SimpleIdentifier(None)(span)

  final case class PrivateModifier()(span: TextSpan) extends RubyExpression(span)
      with AccessModifier:
    override def toSimpleIdentifier: SimpleIdentifier = SimpleIdentifier(None)(span)

  final case class ProtectedModifier()(span: TextSpan) extends RubyExpression(span)
      with AccessModifier:
    override def toSimpleIdentifier: SimpleIdentifier = SimpleIdentifier(None)(span)

  final case class PrivateMethodModifier(method: RubyExpression)(span: TextSpan)
      extends RubyExpression(span)
      with MethodAccessModifier:
    override def toSimpleIdentifier: SimpleIdentifier =
        SimpleIdentifier(None)(span.spanStart("private_class_method"))

  final case class PublicMethodModifier(method: RubyExpression)(span: TextSpan)
      extends RubyExpression(span)
      with MethodAccessModifier:
    override def toSimpleIdentifier: SimpleIdentifier =
        SimpleIdentifier(None)(span.spanStart("public_class_method"))

  /** `private def name ... end`, and the same with `public` and `protected` */
  final case class AccessModifiedMethod(modifier: String, method: RubyExpression)(span: TextSpan)
      extends RubyExpression(span)
      with MethodAccessModifier:
    override def toSimpleIdentifier: SimpleIdentifier =
        SimpleIdentifier(None)(span.spanStart(modifier))

  /** Represents standalone `proc { ... }` or `lambda { ... }` expressions
    */
  final case class ProcOrLambdaExpr(block: Block)(span: TextSpan) extends RubyExpression(span)

  final case class YieldExpr(arguments: List[RubyExpression])(span: TextSpan)
      extends RubyExpression(span)

  /** Represents a call with a block argument.
    */
  sealed trait RubyCallWithBlock[C <: RubyCall] extends RubyCall:

    def block: Block

    def withoutBlock: RubyExpression & C

  final case class SimpleCallWithBlock(
    target: RubyExpression,
    arguments: List[RubyExpression],
    block: Block
  )(
    span: TextSpan
  ) extends RubyExpression(span)
      with RubyCallWithBlock[SimpleCall]:
    def withoutBlock: SimpleCall = SimpleCall(target, arguments)(span)

  /** Represents member calls, e.g. `x.y(z,w)` */
  final case class MemberCall(
    target: RubyExpression,
    op: String,
    methodName: String,
    arguments: List[RubyExpression]
  )(
    span: TextSpan
  ) extends RubyExpression(span)
      with RubyCall:
    override def withBlock(block: Block): RubyCallWithBlock[?] =
        MemberCallWithBlock(target, op, methodName, arguments, block)(span)

  /** Special class for `<body>` calls of type decls.
    */
  final case class TypeDeclBodyCall(target: RubyExpression, typeName: String)(span: TextSpan)
      extends RubyExpression(span)
      with RubyCall:

    def toMemberCall: MemberCall = MemberCall(target, op, Defines.TypeDeclBody, arguments)(span)

    def arguments: List[RubyExpression] = Nil

    def op: String = "::"

  final case class MemberCallWithBlock(
    target: RubyExpression,
    op: String,
    methodName: String,
    arguments: List[RubyExpression],
    block: Block
  )(span: TextSpan)
      extends RubyExpression(span)
      with RubyCallWithBlock[MemberCall]:
    def withoutBlock: MemberCall = MemberCall(target, op, methodName, arguments)(span)

  /** Represents index accesses, e.g. `x[0]`, `self.x.y[1, 2]` */
  final case class IndexAccess(target: RubyExpression, indices: List[RubyExpression])(
    span: TextSpan
  ) extends RubyExpression(span)

  final case class MemberAccess(target: RubyExpression, op: String, memberName: String)(
    span: TextSpan
  ) extends RubyExpression(span):
    override def toString: String = s"${target.text}${op}$memberName"

  /** A Ruby node that instantiates objects.
    */
  sealed trait ObjectInstantiation extends RubyCall

  final case class SimpleObjectInstantiation(
    target: RubyExpression,
    arguments: List[RubyExpression]
  )(span: TextSpan)
      extends RubyExpression(span)
      with ObjectInstantiation:
    override def withBlock(block: Block): RubyCallWithBlock[SimpleObjectInstantiation] =
        ObjectInstantiationWithBlock(target, arguments, block)(span)

  final case class ObjectInstantiationWithBlock(
    target: RubyExpression,
    arguments: List[RubyExpression],
    block: Block
  )(
    span: TextSpan
  ) extends RubyExpression(span)
      with ObjectInstantiation
      with RubyCallWithBlock[SimpleObjectInstantiation]:
    def withoutBlock: SimpleObjectInstantiation = SimpleObjectInstantiation(target, arguments)(span)

  /** Represents a `do` or `{ .. }` (braces) block. */
  final case class Block(parameters: List[RubyExpression], body: RubyExpression)(span: TextSpan)
      extends RubyExpression(span)
      with RubyStatement:

    def toStatementList: StatementList = StatementList(body :: Nil)(span)

    def toMethodDeclaration(
      name: String,
      parameters: Option[List[RubyExpression]]
    ): MethodDeclaration =
        parameters match
          case Some(givenParameters) => MethodDeclaration(name, givenParameters, body)(span)
          case None                  => MethodDeclaration(name, this.parameters, body)(span)

  /** A dummy class for wrapping around `NewNode` and allowing it to integrate with RubyNode
    * classes.
    */
  final case class DummyNode(node: NewNode)(span: TextSpan) extends RubyExpression(span)

  final case class UnaryExpression(op: String, expression: RubyExpression)(span: TextSpan)
      extends RubyExpression(span)

  final case class BinaryExpression(lhs: RubyExpression, op: String, rhs: RubyExpression)(
    span: TextSpan
  ) extends RubyExpression(span)

  final case class HereDocNode(content: String)(span: TextSpan) extends RubyExpression(span)

  final case class AliasStatement(oldName: String, newName: String)(span: TextSpan)
      extends RubyExpression(span)
      with AllowedTypeDeclarationChild
end RubyIntermediateAst
