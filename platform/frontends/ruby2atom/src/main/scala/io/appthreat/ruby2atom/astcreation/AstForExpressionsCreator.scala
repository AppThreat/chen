package io.appthreat.ruby2atom.astcreation

import io.appthreat.ruby2atom.astcreation.RubyIntermediateAst.{Unknown, Block as RubyBlock, *}
import io.appthreat.ruby2atom.datastructures.BlockScope
import io.appthreat.ruby2atom.parser.RubyJsonHelpers
import io.appthreat.ruby2atom.passes.Defines
import io.appthreat.ruby2atom.passes.GlobalTypes
import io.appthreat.ruby2atom.passes.Defines.{RubyOperators, getBuiltInType}
import io.appthreat.x2cpg.{Ast, ValidationMode, Defines as XDefines}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{
    ControlStructureTypes,
    DispatchTypes,
    EdgeTypes,
    NodeTypes,
    Operators,
    PropertyNames
}

import scala.collection.mutable

trait AstForExpressionsCreator(implicit withSchemaValidation: ValidationMode):
  this: AstCreator =>

  /** For tracking aliased calls that occur on the LHS of a member access or call.
    */
  protected val baseAstCache = mutable.Map.empty[Any, String]

  /** `(@a ||= b)` */
  private def withValueOfLast(node: StatementList): StatementList =
      node.statements.lastOption match
        case Some(a: OperatorAssignment) =>
            val value = lowerValueOfAssignmentOperator(a.lhs, a.rhs, a.op, a.span)
            StatementList(node.statements.init :+ value)(node.span)
        case _ => node

  protected def astForExpression(node: RubyExpression): Ast = node match
    case ExternalConstantRef(constant)          => astForExternalConstant(node, constant)
    case node: ControlFlowStatement             => astForControlStructureExpression(node)
    case node: StaticLiteral                    => astForStaticLiteral(node)
    case node: HereDocNode                      => astForHereDoc(node)
    case node: DynamicLiteral                   => astForDynamicLiteral(node)
    case node: UnaryExpression                  => astForUnary(node)
    case node: BinaryExpression                 => astForBinary(node)
    case node: MemberAccess                     => astForMemberAccess(node)
    case node: MemberCall                       => astForMemberCall(node)
    case node: ObjectInstantiation              => astForObjectInstantiation(node)
    case node: IndexAccess                      => astForIndexAccess(node)
    case node: SingleAssignment                 => astForSingleAssignment(node)
    case node: AttributeAssignment              => astForAttributeAssignment(node)
    case node: TypeIdentifier                   => astForTypeIdentifier(node)
    case node: RubyIdentifier                   => astForSimpleIdentifier(node)
    case node: SimpleCall                       => astForSimpleCall(node)
    case node: RequireCall                      => astForRequireCall(node)
    case node: IncludeCall                      => astForIncludeCall(node)
    case node: RaiseCall                        => astForRaiseCall(node)
    case node: YieldExpr                        => astForYield(node)
    case node: RangeExpression                  => astForRange(node)
    case node: ArrayLiteral                     => astForArrayLiteral(node)
    case node: HashLike                         => astForHashLiteral(node)
    case node: Association                      => astForAssociation(node)
    case node: MandatoryParameter               => astForMandatoryParameter(node)
    case node: SplattingRubyNode                => astForSplattingRubyNode(node)
    case node: AnonymousTypeDeclaration         => astForAnonymousTypeDeclaration(node)
    case node: ProcOrLambdaExpr                 => astForProcOrLambdaExpr(node)
    case node: SingletonObjectMethodDeclaration => astForSingletonObjectMethodDeclaration(node)
    case node: RubyCallWithBlock[?]             => astForCallWithBlock(node)
    case node: RightwardMatch                   => astForRightwardMatch(node)
    case node: SelfIdentifier                   => astForSelfIdentifier(node)
    case node: StatementList                    => astForStatementList(withValueOfLast(node))
    case node: MultipleAssignment => blockAst(blockNode(node), astsForStatement(node).toList)
    case node: ReturnExpression   => astForReturnExpression(node)
    case node: AccessModifier     => astForSimpleIdentifier(node.toSimpleIdentifier)
    case node: MethodDeclaration  => astForMethodDeclarationAsValue(node)
    case node: SingletonMethodDeclaration => astForMethodDeclarationAsValue(node)
    case AccessModifiedMethod(_, method)  => astForExpression(method)
    case node: ArrayPattern               => astForArrayPattern(node)
    case node: MatchVariable              => astForMatchVariable(node)
    case node: DummyNode                  => astForMethodReference(node.node)
    case node: Unknown                    => astForUnknown(node)
    case x =>
        astForUnknown(node)

  protected def astForStaticLiteral(node: StaticLiteral): Ast =
      Ast(literalNode(node, code(node), node.typeFullName))

  protected def astForHereDoc(node: HereDocNode): Ast =
      Ast(literalNode(node, code(node), getBuiltInType("String")))

  // Helper for nil literals to put in empty clauses
  protected def astForNilLiteral: Ast =
      Ast(NewLiteral().code("nil").typeFullName(getBuiltInType(Defines.NilClass)))

  protected def astForNilBlock: Ast = blockAst(NewBlock(), List(astForNilLiteral))

  protected def astForDynamicLiteral(node: DynamicLiteral): Ast =
    val fmtValueAsts = node.expressions.map {
        case stmtList: StatementList if stmtList.size == 1 =>
            val expressionAst = astForExpression(stmtList.statements.head)
            val call = callNode(
              node = stmtList,
              code = stmtList.text,
              name = Operators.formattedValue,
              methodFullName = Operators.formattedValue,
              dispatchType = DispatchTypes.STATIC_DISPATCH,
              signature = None,
              typeFullName = Some(node.typeFullName)
            )
            callAst(call, Seq(expressionAst))
        case node =>
            val call = callNode(
              node = node,
              code = node.text,
              name = Operators.formattedValue,
              methodFullName = Operators.formattedValue,
              dispatchType = DispatchTypes.STATIC_DISPATCH,
              signature = None,
              typeFullName = Option(Defines.Any)
            )
            callAst(call, Seq(astForExpression(node)))
    }
    callAst(
      callNode(
        node = node,
        code = code(node),
        name = Operators.formatString,
        methodFullName = Operators.formatString,
        dispatchType = DispatchTypes.STATIC_DISPATCH,
        signature = None,
        typeFullName = Some(node.typeFullName)
      ),
      fmtValueAsts
    )
  end astForDynamicLiteral

  protected def astForUnary(node: UnaryExpression): Ast =
      getUnaryOperatorName(node.op) match
        case None =>
            astForUnknown(node)
        case Some(op) =>
            val expressionAst = astForExpression(node.expression)
            val call          = callNode(node, code(node), op, op, DispatchTypes.STATIC_DISPATCH)
            callAst(call, Seq(expressionAst))

  protected def astForBinary(node: BinaryExpression): Ast =
      getBinaryOperatorName(node.op) match
        case None =>
            astForMemberCall(MemberCall(node.lhs, ".", node.op, List(node.rhs))(node.span))
        case Some(op) =>
            val lhsAst = astForExpression(node.lhs)
            val rhsAst = astForExpression(node.rhs)
            val call   = callNode(node, code(node), op, op, DispatchTypes.STATIC_DISPATCH)
            callAst(call, Seq(lhsAst, rhsAst))

  // Member accesses are checked in RubyNodeCreator, i.e. `x.y` is the call of `y` of `x` without any arguments.
  //  where x.Y is considered a constant access as Y is capitalized.
  protected def astForMemberAccess(node: MemberAccess): Ast = node match
    case ExternalConstantRef(constant) => astForExternalConstant(node, constant)
    case _ =>
        node.target match
          case x: SimpleIdentifier =>
              val newTarget = scope.getSurroundingType(x.text).map(_.fullName) match
                case Some(surroundingType) =>
                    val typeName = surroundingType.split('.').last
                    TypeIdentifier(s"$surroundingType<class>")(x.span.spanStart(typeName))
                case None => x
              astForFieldAccess(node.copy(target = newTarget)(node.span))
          case _ => astForFieldAccess(node)

  /** Attempts to extract a type from the base of a member call.
    */
  protected def typeFromCallTarget(baseNode: RubyExpression): Option[String] =
      baseNode match
        case literal: LiteralExpr => Option(literal.typeFullName)
        case _ =>
            scope.lookupVariable(baseNode.text) match
              // fixme: This should be under type recovery logic
              case Some(decl: NewLocal) if decl.typeFullName != Defines.Any =>
                  Option(decl.typeFullName)
              case Some(decl: NewMethodParameterIn) if decl.typeFullName != Defines.Any =>
                  Option(decl.typeFullName)
              case Some(decl: NewLocal) if decl.dynamicTypeHintFullName.nonEmpty =>
                  decl.dynamicTypeHintFullName.headOption
              case Some(decl: NewMethodParameterIn) if decl.dynamicTypeHintFullName.nonEmpty =>
                  decl.dynamicTypeHintFullName.headOption
              case _ => None

  private def astForTypeIdentifier(node: TypeIdentifier): Ast =
      Ast(typeRefNode(node, code(node), node.typeFullName))

  protected def astForMemberCall(node: MemberCall, isStatic: Boolean = false): Ast =

    def createMemberCall(n: MemberCall): Ast =
      val receiverAst = astForFieldAccess(
        MemberAccess(n.target, ".", n.methodName)(n.span),
        stripLeadingAt = true
      )
      val (baseAst, baseCode) = astForMemberAccessTarget(n.target)
      val builtinType = n.target match
        case MemberAccess(_: SelfIdentifier, _, memberName) if isBundledClass(memberName) =>
            Option(prefixAsBundledType(memberName))
        case x: TypeIdentifier if x.isBuiltin => Option(x.typeFullName)
        case _                                => None
      // `Faraday::Utils.escape(i)` is `Faraday.Utils.escape`, spelled as project calls are. A local
      // that holds an instance of such a class carries the class to its calls.
      val externalReceiver = n.target match
        case ExternalReceiverRef(constant) => Some(constant)
        case _                             => None
      val typedReceiver =
          typedLocalOf(n.target).filter(_ => isPlainMethodName(n.methodName))
      val methodFullName = externalReceiver.map(c => s"${c.fullName}.${n.methodName}")
          .orElse(typedReceiver.map(c => s"${c.fullName}.${n.methodName}"))
          .getOrElse(receiverAst.nodes
              .collectFirst {
                  case _ if builtinType.isDefined => s"${builtinType.get}.${n.methodName}"
                  case x: NewMethodRef            => x.methodFullName
                  case _ =>
                      (n.target match
                        case ma: MemberAccess =>
                            scope.tryResolveTypeReference(ma.memberName).map(_.name)
                        case _ => typeFromCallTarget(n.target)
                      ).map(x => s"$x.${n.methodName}")
                          .getOrElse(XDefines.DynamicCallUnknownFullName)
              }
              .getOrElse(XDefines.DynamicCallUnknownFullName))
      typedReceiver.foreach { c =>
          baseAst.root.collect { case i: NewIdentifier => i.typeFullName(c.fullName) }
      }
      val argumentAsts = n.arguments.map(astForMethodCallArgument)
      val dispatchType =
          if isStatic then DispatchTypes.STATIC_DISPATCH else DispatchTypes.DYNAMIC_DISPATCH

      val callCode = if baseCode.contains("<tmp-") then
        val rhsCode =
            if n.methodName == "new" then n.methodName
            else s"${n.methodName}(${n.arguments.map(code).mkString(", ")})"
        s"$baseCode${n.op}$rhsCode"
      else
        code(n)
      val call = callNode(
        n,
        callCode,
        n.methodName,
        if externalReceiver.isDefined then methodFullName else XDefines.DynamicCallUnknownFullName,
        dispatchType
      )
      if methodFullName != XDefines.DynamicCallUnknownFullName then
        call.possibleTypes(Seq(methodFullName))
      if isStatic then
        callAst(call, argumentAsts, base = Option(baseAst)).copy(receiverEdges = Nil)
      else
        callAst(call, argumentAsts, base = Option(baseAst), receiver = Option(receiverAst))
    end createMemberCall

    def determineMemberAccessBase(target: RubyExpression): RubyExpression = target match
      case ExternalReceiverRef(_) => target // a constant keeps its own reference, at any depth
      case MemberAccess(SelfIdentifier(), _, _) => target
      case x: SimpleIdentifier =>
          scope.getSurroundingType(x.text).map(_.fullName) match
            case Some(surroundingType) =>
                val typeName = surroundingType.split('.').last
                TypeIdentifier(s"$surroundingType<class>")(x.span.spanStart(typeName))
            case None if scope.lookupVariable(x.text).isDefined => x
            case None if x.text.charAt(0).isUpper => // calls have lower-case first character
                MemberAccess(SelfIdentifier()(x.span.spanStart(Defines.Self)), ".", x.text)(x.span)
            case None => MemberCall(
                  SelfIdentifier()(x.span.spanStart(Defines.Self)),
                  ".",
                  x.text,
                  Nil
                )(x.span)
      case x @ MemberAccess(ma, _, _) => x.copy(target = determineMemberAccessBase(ma))(x.span)
      case _                          => target

    node.target match
      case _: LiteralExpr =>
          createMemberCall(node)
      case ExternalReceiverRef(_) =>
          createMemberCall(node)
      case x: SimpleIdentifier if isBundledClass(x.text) =>
          // a constant the parser made up (`Array` for `Array(value)`) was not written: no position
          val span =
              if x.typeFullName.isDefined then
                x.span.copy(line = None, column = None, lineEnd = None, columnEnd = None)
              else x.span
          createMemberCall(
            node.copy(target = TypeIdentifier(prefixAsBundledType(x.text))(span))(node.span)
          )
      case x: SimpleIdentifier =>
          createMemberCall(node.copy(target = determineMemberAccessBase(x))(node.span))
      case memAccess: MemberAccess =>
          createMemberCall(node.copy(target = determineMemberAccessBase(memAccess))(node.span))
      case _ => createMemberCall(node)
  end astForMemberCall

  /** Set while the target of an assignment is lowered, read once by the field access that is it. */
  private var loweringSetterTarget = false

  /** Lowers `body`, whose outermost field access is the target of a setter call (or its echo as the
    * implicit return value of a method ending in `x.k = v`), which is not attributed to a typed
    * `x`.
    */
  protected def asSetterTarget[T](target: RubyExpression)(body: => T): T = target match
    case _: MemberAccess =>
        loweringSetterTarget = true
        try body
        finally loweringSetterTarget = false
    case _ => body

  protected def astForFieldAccess(
    node: MemberAccess,
    stripLeadingAt: Boolean = false,
    carriesType: Boolean = true
  ): Ast =
    val isSetterTarget = loweringSetterTarget
    loweringSetterTarget = false
    val (memberName, memberCode) = node.target match
      case _ if node.memberName == Defines.Initialize => Defines.Initialize -> Defines.Initialize
      case _ if stripLeadingAt => node.memberName -> node.memberName.stripPrefix("@")
      case _: TypeIdentifier   => node.memberName -> node.memberName
      case _ if !node.memberName.startsWith("@") && node.memberName.headOption.exists(_.isLower) =>
          s"@${node.memberName}" -> node.memberName
      case _ => node.memberName -> node.memberName

    val fieldIdentifierAst = Ast(fieldIdentifierNode(node, memberName, memberCode))
    // in `Outer::Inner` the target is a namespace the lookup goes through, not something called on
    val isNamespace        = node.op == "::" && node.memberName.headOption.exists(_.isUpper)
    val (targetAst, _code) = astForMemberAccessTarget(node.target, isNamespace)
    if carriesType && !isSetterTarget && isPlainMethodName(node.memberName.stripPrefix("@")) then
      typedLocalOf(node.target).foreach { constant =>
          targetAst.root.collect { case i: NewIdentifier => i.typeFullName(constant.fullName) }
      }
    val code = s"$_code${node.op}$memberCode"
    val memberType = typeFromCallTarget(node.target)
        .flatMap(scope.tryResolveTypeReference)
        .map(_.fields)
        .getOrElse(List.empty)
        .collectFirst {
            case x if x.name == memberName =>
                scope.tryResolveTypeReference(x.typeName).map(_.name).getOrElse(Defines.Any)
        }
        .orElse(Option(Defines.Any))
    val fieldAccess = callNode(
      node,
      code,
      Operators.fieldAccess,
      Operators.fieldAccess,
      DispatchTypes.STATIC_DISPATCH,
      signature = None,
      typeFullName = Option(Defines.Any)
    ).possibleTypes(IndexedSeq(memberType.get))
    callAst(fieldAccess, Seq(targetAst, fieldIdentifierAst))
  end astForFieldAccess

  private def astForMemberAccessTarget(
    target: RubyExpression,
    isNamespace: Boolean = false
  ): (Ast, String) =
      target match
        case ExternalReceiverRef(constant) if !isNamespace =>
            // keyed by position: every written reference is a use, even a repeat in one statement
            handleTmpGen(
              target,
              astForExternalConstant(target, constant),
              Some((target.line, target.column, target.text))
            )
        case ExternalConstantRef(constant) if isNamespace =>
            handleTmpGen(
              target,
              astForExternalConstant(target, constant),
              Some((target.line, target.column, target.text))
            )
        case simpleLhs: (LiteralExpr | SimpleIdentifier | SelfIdentifier | TypeIdentifier) =>
            astForExpression(simpleLhs) -> code(target)
        // `@list << x` changes what `@list` holds, not a temporary
        case variable if isVariable(variable) => astForExpression(variable) -> code(variable)
        case target: MemberAccess =>
            handleTmpGen(target, astForFieldAccess(target, stripLeadingAt = true))
        case target => handleTmpGen(target, astForExpression(target))

  /** A variable of any kind, or an element of one: reading it twice has no effect of its own. */
  private def isVariable(target: RubyExpression): Boolean = target match
    case _: (RubyFieldIdentifier | SimpleIdentifier) => true
    case IndexAccess(base, indices) =>
        isVariable(base) && indices.forall(_.isInstanceOf[LiteralExpr])
    case _ => false

  private def handleTmpGen(
    target: RubyExpression,
    rhs: Ast,
    cacheKey: Option[Any] = None
  ): (Ast, String) =
    // Check cache
    val key                   = cacheKey.getOrElse(target)
    val createAssignmentToTmp = !baseAstCache.contains(key)
    val tmpName = baseAstCache
        .updateWith(key) {
            case Some(tmpName) =>
                // TODO: Type ref nodes are automatically committed on creation, so if we have found a suitable cached AST,
                //  we want to clean this creation up.
                Option(tmpName)
            case None =>
                val tmpName     = this.tmpGen.fresh
                val tmpGenLocal = NewLocal().name(tmpName).code(tmpName).typeFullName(Defines.Any)
                scope.addToScope(tmpName, tmpGenLocal) match
                  case BlockScope(block) => diffGraph.addEdge(block, tmpGenLocal, EdgeTypes.AST)
                  case _                 =>
                Option(tmpName)
        }
        .get
    val tmpIden = NewIdentifier().name(tmpName).code(tmpName).typeFullName(Defines.Any)
    val tmpIdenAst =
        scope.lookupVariable(tmpName).map(x => Ast(tmpIden).withRefEdge(tmpIden, x)).getOrElse(Ast(
          tmpIden
        ))
    val code = s"$tmpName = ${target.text}"
    if createAssignmentToTmp then
      astForAssignment(tmpIdenAst, rhs, target.line, target.column, Option(code)) -> s"($code)"
    else
      tmpIdenAst -> s"($code)"
  end handleTmpGen

  protected def astForIndexAccess(node: IndexAccess): Ast =
    // Array::[] and Hash::[] looks like an index access to the parser, some other methods may have this name too
    lazy val defaultBehaviour =
      val indexAsts = node.indices.map(astForExpression)
      val targetAst = astForExpression(node.target)
      val call =
          callNode(
            node,
            code(node),
            Operators.indexAccess,
            Operators.indexAccess,
            DispatchTypes.STATIC_DISPATCH
          )
      callAst(call, targetAst +: indexAsts)
    scope.tryResolveTypeReference(node.target.text).map(_.name) match
      case Some(typeReference) =>
          scope
              .tryResolveMethodInvocation("[]", typeFullName = Option(typeReference))
              .map { m =>
                val expr =
                    astForExpression(MemberCall(node.target, ".", "[]", node.indices)(node.span))
                expr.root.collect { case x: NewCall =>
                    x.methodFullName(s"$typeReference.${m.name}")
                    scope.tryResolveTypeReference(m.returnType).map(_.name).foreach(
                      x.typeFullName(_)
                    )
                }
                expr
              }
              .getOrElse(defaultBehaviour)
      case None if node.indices.isEmpty || makesObject(node) =>
          astForExpression(MemberCall(node.target, ".", "[]", node.indices)(node.span))
      case None => defaultBehaviour
  end astForIndexAccess

  /** `Set[a, b]` and `Point[1, 2]` make an object of their arguments, where `COLORS[name]` reads an
    * element. `Dir[pattern]` has neither and is left as it is written, as is
    * `ActiveRecord::Migration[7.2]`.
    */
  private def makesObject(node: IndexAccess): Boolean =
      node.target.text.matches("""(?:::)?(?:[A-Z]\w*::)*[A-Z]\w*[a-z]\w*""") &&
          node.target.text != "Dir" && !node.indices.forall(_.isInstanceOf[StaticLiteral])

  /* `foo(<args>) do <params> <stmts> end` is lowered as a METHOD node shaped like so:
   * ```
   * <method_ref> = def <lambda>0(<params>)
   *   <stmts>
   * end
   * foo(<args>, <method_ref>)
   * ```
   */
  protected def astForCallWithBlock[C <: RubyCall](node: RubyExpression & RubyCallWithBlock[C])
    : Ast =
    val Seq(_, methodRef)  = astForDoBlock(node.block): @unchecked
    val methodRefDummyNode = methodRef.root.map(DummyNode(_)(node.span)).toList

    // Create call with argument referencing the MethodRef
    val callWithLambdaArg = node.withoutBlock match
      case x: SimpleCall =>
          astForSimpleCall(x.copy(arguments = x.arguments ++ methodRefDummyNode)(x.span))
      case x: MemberCall =>
          astForMemberCall(x.copy(arguments = x.arguments ++ methodRefDummyNode)(x.span))
      case x =>
          Ast()

    callWithLambdaArg

  protected def astForObjectInstantiation(node: RubyExpression & ObjectInstantiation): Ast =
    /*
      We short-cut the call edge from `new` call to `initialize` method, however we keep the modelling of the receiver
      as referring to the singleton class.
     */
    val externalClass = node.target match
      case ExternalReceiverRef(constant) => Some(constant)
      case _                             => None
    val (receiverTypeFullName, fullName) = node.target match
      // The class is carried by the constructor call, not by hints on the tmp local, so that a
      // local bound more than once is not typed by its first binding.
      case ExternalReceiverRef(constant) =>
          XDefines.Any -> s"${constant.fullName}.${Defines.Initialize}"
      case x: (SimpleIdentifier | MemberAccess) =>
          scope.tryResolveTypeReference(x.text) match
            case Some(typeMetaData) =>
                s"${typeMetaData.name}<class>" -> s"${typeMetaData.name}.${Defines.Initialize}"
            case None => XDefines.Any -> XDefines.DynamicCallUnknownFullName
      case _ => XDefines.Any -> XDefines.DynamicCallUnknownFullName
    /*
      Similarly to some other frontends, we lower the constructor into two operations, e.g.,
      `return Bar.new`, lowered to
      `return {Bar tmp = Bar.<alloc>(); tmp.<init>(); tmp}`
     */
    val block = blockNode(node)
    scope.pushNewScope(BlockScope(block))

    val tmpName     = this.tmpGen.fresh
    val tmpTypeHint = receiverTypeFullName.stripSuffix("<class>")
    val tmp         = SimpleIdentifier(None)(node.span.spanStart(tmpName))
    val tmpLocal = NewLocal().name(tmpName).code(tmpName).dynamicTypeHintFullName(Seq(tmpTypeHint))
    scope.addToScope(tmpName, tmpLocal)

    def tmpIdentifier =
      val tmpAst = astForSimpleIdentifier(tmp)
      tmpAst.root.collect { case x: NewIdentifier => x.typeFullName(tmpTypeHint) }
      tmpAst

    // Assign tmp to <alloc>
    val allocCall =
        callNode(node, code(node), Operators.alloc, Operators.alloc, DispatchTypes.STATIC_DISPATCH)
    val allocAst = callAst(allocCall, Seq.empty)
    val assignmentCall = callNode(
      node,
      s"${tmp.text} = ${code(node.target)}.${Defines.Initialize}",
      Operators.assignment,
      Operators.assignment,
      DispatchTypes.STATIC_DISPATCH
    )
    val tmpAssignment = callAst(assignmentCall, Seq(tmpIdentifier, allocAst))

    // Call constructor
    val argumentAsts = node match
      case x: SimpleObjectInstantiation => x.arguments.map(astForMethodCallArgument)
      case x: ObjectInstantiationWithBlock =>
          val Seq(_, methodRef) = astForDoBlock(x.block): @unchecked
          x.arguments.map(astForMethodCallArgument) :+ methodRef

    val constructorCall =
        callNode(
          node,
          code(node),
          Defines.Initialize,
          if externalClass.isDefined then fullName else XDefines.DynamicCallUnknownFullName,
          DispatchTypes.DYNAMIC_DISPATCH
        )
    if fullName != XDefines.DynamicCallUnknownFullName then
      constructorCall.dynamicTypeHintFullName(Seq(fullName))
    val constructorRecv =
        astForExpression(MemberAccess(node.target, ".", Defines.Initialize)(node.span))
    val constructorCallAst =
        callAst(constructorCall, argumentAsts, Option(tmpIdentifier), Option(constructorRecv))
    val retIdentifierAst = tmpIdentifier
    scope.popScope()

    // Assemble statements
    blockAst(block, Ast(tmpLocal) :: tmpAssignment :: constructorCallAst :: retIdentifierAst :: Nil)
  end astForObjectInstantiation

  protected def astForSingleAssignment(node: SingleAssignment): Ast =
    val assignmentAst = astForSingleAssignmentOf(node)
    noteLocalAssignment(node)
    assignmentAst

  private def astForSingleAssignmentOf(node: SingleAssignment): Ast =
      node.rhs match
        case x: Unknown if x.span.text == Defines.Undefined =>
            // If the RHS is undefined, then this variable is not defined/placed in the variable table/registry
            Ast()
        case _ =>
            getAssignmentOperatorName(node.op) match
              case None =>
                  astForUnknown(node)
              case Some(op) =>
                  node.rhs match
                    case cfNode: ControlFlowStatement =>
                        def elseAssignNil(span: TextSpan) = Option {
                            ElseClause(
                              StatementList(
                                SingleAssignment(
                                  node.lhs,
                                  node.op,
                                  StaticLiteral(getBuiltInType(Defines.NilClass))(
                                    span.spanStart("nil")
                                  )
                                )(span.spanStart(s"${node.lhs.span.text} ${node.op} nil")) :: Nil
                              )(span.spanStart(s"${node.lhs.span.text} ${node.op} nil"))
                            )(span.spanStart(s"else\n\t${node.lhs.span.text} ${node.op} nil\nend"))
                        }

                        def transform(e: RubyExpression & ControlFlowStatement): RubyExpression =
                            transformLastRubyNodeInControlFlowExpressionBody(
                              e,
                              x => reassign(node.lhs, node.op, x, transform),
                              elseAssignNil
                            )

                        cfNode match
                          case x @ OperatorAssignment(lhs, op, rhs) =>
                              val loweredNode =
                                  lowerValueOfAssignmentOperator(lhs, rhs, op, x.span)
                              astForExpression(transform(loweredNode))
                          case x =>
                              astForExpression(transform(cfNode))

                    case _ =>
                        val rhsAst = astForExpression(node.rhs)
                        // The if the LHS defines a new variable, put the local variable into scope
                        val lhsAst = node.lhs match
                          case x: SimpleIdentifier if scope.lookupVariable(code(x)).isEmpty =>
                              val name  = code(x)
                              val local = localNode(x, name, name, Defines.Any)
                              scope.addToScope(name, local) match
                                case BlockScope(block) =>
                                    diffGraph.addEdge(block, local, EdgeTypes.AST)
                                case _ =>
                              astForExpression(node.lhs)
                          case SplattingRubyNode(nameNode: SimpleIdentifier)
                              if scope.lookupVariable(code(nameNode)).isEmpty =>
                              val name  = code(nameNode)
                              val local = localNode(nameNode, name, name, Defines.Any)
                              scope.addToScope(name, local) match
                                case BlockScope(block) =>
                                    diffGraph.addEdge(block, local, EdgeTypes.AST)
                                case _ =>
                              astForExpression(node.lhs)
                          case x: GroupedParameter =>
                              val asts = astsForStatement(x.multipleAssignment)
                              val call =
                                  callNode(node, code(node), op, op, DispatchTypes.STATIC_DISPATCH)
                              return callAst(call, asts :+ rhsAst)
                          case _ => asSetterTarget(node.lhs)(astForExpression(node.lhs))

                        // If this is a simple object instantiation assignment, we can give the LHS variable a type hint
                        if node.rhs.isInstanceOf[ObjectInstantiation] && lhsAst.root.exists(
                            _.isInstanceOf[NewIdentifier]
                          )
                        then
                          rhsAst.nodes.collectFirst {
                              case tmp: NewIdentifier
                                  if tmp.name.startsWith("<tmp") && tmp.typeFullName != Defines.Any =>
                                  lhsAst.root.collectFirst { case i: NewIdentifier =>
                                      scope.lookupVariable(i.name).foreach {
                                          case x: NewLocal =>
                                              x.dynamicTypeHintFullName(
                                                x.dynamicTypeHintFullName :+ tmp.typeFullName
                                              )
                                          case x: NewMethodParameterIn =>
                                              x.dynamicTypeHintFullName(
                                                x.dynamicTypeHintFullName :+ tmp.typeFullName
                                              )
                                      }
                                      i.dynamicTypeHintFullName(
                                        i.dynamicTypeHintFullName :+ tmp.typeFullName
                                      )
                                  }
                          }
                        end if

                        val call = callNode(node, code(node), op, op, DispatchTypes.STATIC_DISPATCH)
                        callAst(call, Seq(lhsAst, rhsAst))

  private def reassign(
    lhs: RubyExpression,
    op: String,
    rhs: RubyExpression,
    transform: (RubyExpression & ControlFlowStatement) => RubyExpression
  ): RubyExpression =
    def stmtListAssigningLastExpression(stmts: List[RubyExpression]): List[RubyExpression] =
        stmts match
          case (head: ControlFlowClause) :: Nil    => clauseAssigningLastExpression(head) :: Nil
          case (head: ControlFlowStatement) :: Nil => transform(head) :: Nil
          case head :: Nil =>
              SingleAssignment(lhs, op, head)(
                rhs.span.spanStart(s"${lhs.span.text} $op ${head.span.text}")
              ) :: Nil
          // a branch without statements has the value nil
          case Nil =>
              val nil = StaticLiteral(getBuiltInType(Defines.NilClass))(rhs.span.spanStart("nil"))
              SingleAssignment(lhs, op, nil)(
                rhs.span.spanStart(s"${lhs.span.text} $op nil")
              ) :: Nil
          case head :: tail => head :: stmtListAssigningLastExpression(tail)

    def clauseAssigningLastExpression(x: RubyExpression & ControlFlowClause): RubyExpression =
        x match
          case RescueClause(exceptionClassList, assignment, thenClause) =>
              RescueClause(
                exceptionClassList,
                assignment,
                reassign(lhs, op, thenClause, transform)
              )(x.span)
          case EnsureClause(thenClause) =>
              EnsureClause(reassign(lhs, op, thenClause, transform))(x.span)
          case ElsIfClause(condition, thenClause) =>
              ElsIfClause(condition, reassign(lhs, op, thenClause, transform))(x.span)
          case ElseClause(thenClause) =>
              ElseClause(reassign(lhs, op, thenClause, transform))(x.span)
          case WhenClause(matchExpressions, matchSplatExpression, thenClause) =>
              WhenClause(
                matchExpressions,
                matchSplatExpression,
                reassign(lhs, op, thenClause, transform)
              )(x.span)
          case InClause(pattern, guard, body) =>
              InClause(pattern, guard, reassign(lhs, op, body, transform))(x.span)

    rhs match
      case StatementList(statements) =>
          StatementList(stmtListAssigningLastExpression(statements))(rhs.span)
      case clause: ControlFlowClause  => clauseAssigningLastExpression(clause)
      case expr: ControlFlowStatement => transform(expr)
      case _ =>
          SingleAssignment(lhs, op, rhs)(
            rhs.span.spanStart(s"${lhs.span.text} $op ${rhs.span.text}")
          )
  end reassign

  // `x.y = 1` is approximated as `x.y = 1`, i.e. as calling `x.y =` assignment with argument `1`
  // This has the benefit of avoiding unnecessary call resolution
  protected def astForAttributeAssignment(node: AttributeAssignment): Ast =
    val memberAccess = MemberAccess(node.target, ".", s"@${node.attributeName}")(
      node.span.spanStart(s"${node.target.text}.${node.attributeName}")
    )

    val assignmentOp = AssignmentOperatorNames(node.assignmentOperator)

    val lhsAst = astForFieldAccess(memberAccess, stripLeadingAt = true, carriesType = false)
    val rhsAst = astForExpression(node.rhs)
    val call = callNode(node, code(node), assignmentOp, assignmentOp, DispatchTypes.STATIC_DISPATCH)
    callAst(call, Seq(lhsAst, rhsAst))

  protected def astForSimpleIdentifier(node: RubyExpression & RubyIdentifier): Ast =
    val name = code(node)
    if isBundledClass(name) then
      val typeFullName = prefixAsBundledType(name)
      node match
        // the parser made this one up (`StandardError` for `raise "text"`, `Array` for `Array(x)`):
        // nobody wrote it, so it has no position
        case x: SimpleIdentifier if x.typeFullName.isDefined =>
            Ast(NewTypeRef().code(typeFullName).typeFullName(typeFullName))
        case _ => Ast(typeRefNode(node, typeFullName, typeFullName))
    else
      scope.lookupVariable(name) match
        case Some(_) => handleVariableOccurrence(node)
        case None if scope.tryResolveMethodInvocation(node.text).isDefined =>
            astForSimpleCall(SimpleCall(node, List())(node.span))
        case None =>
            astForMemberAccess(
              MemberAccess(SelfIdentifier()(node.span.spanStart(Defines.Self)), ".", node.text)(
                node.span
              )
            )
  end astForSimpleIdentifier

  protected def astForArrayPattern(node: ArrayPattern): Ast =
    val callNode_ =
        callNode(
          node,
          code(node),
          Operators.arrayInitializer,
          Operators.arrayInitializer,
          DispatchTypes.STATIC_DISPATCH
        )
    val childrenAst = node.children.map(astForExpression)

    callAst(callNode_, childrenAst)

  protected def astForMatchVariable(node: MatchVariable): Ast =
    val nodeCode = shortenCode(s"${RubyOperators.arrayPatternMatch}(${node.span.text})")
    val callNode_ = callNode(
      node,
      nodeCode,
      RubyOperators.arrayPatternMatch,
      RubyOperators.arrayPatternMatch,
      DispatchTypes.STATIC_DISPATCH
    )
    val identAst = astForExpression(SimpleIdentifier()(node.span))

    callAst(callNode_, identAst :: Nil)

  protected def astForMandatoryParameter(node: RubyExpression): Ast = handleVariableOccurrence(node)

  protected def astForSimpleCall(node: SimpleCall): Ast =
    noteMixin(node)
    node.target match
      case targetNode: SimpleIdentifier => astForMethodCallWithoutBlock(node, targetNode)
      case targetNode: RubyFieldIdentifier =>
          astForMemberCallWithoutBlock(node, targetNode.toMemberAccess)
      case targetNode: MemberAccess => astForMemberCallWithoutBlock(node, targetNode)
      case targetNode =>
          astForUnknown(targetNode)

  protected def astForRequireCall(node: RequireCall): Ast =
    val pathOpt = node.argument match
      case arg: StaticLiteral if arg.isString => Option(arg.innerText)
      case _                                  => None
    pathOpt.foreach(path =>
        scope.addRequire(projectRoot.get, fileName, path, node.isRelative, node.isWildCard)
    )

    val callName = node.target.text
    val requireCallNode = NewCall()
        .name(node.target.text)
        .code(code(node))
        .methodFullName(getBuiltInType(callName))
        .dispatchType(DispatchTypes.STATIC_DISPATCH)
        .typeFullName(Defines.Any)
    callAst(requireCallNode, node.arguments.map(astForExpression))

  protected def astForIncludeCall(node: IncludeCall): Ast =
    scope.addInclude(
      node.argument.text.replaceAll("::", ".")
    ) // Maybe generate ast and get name in a more structured approach instead
    astForSimpleCall(node.asSimpleCall)

  protected def astForRaiseCall(node: RaiseCall): Ast =
    val throwControlStruct = controlStructureNode(node, ControlStructureTypes.THROW, code(node))
    val args               = node.arguments.map(astForExpression)
    Ast(throwControlStruct).withChildren(args)

  /** A yield in Ruby calls an explicit (or implicit) proc parameter and returns its value. This can
    * be lowered as block.call(), which is effectively how one invokes a proc parameter in any case.
    */
  protected def astForYield(node: YieldExpr): Ast =
      if !scope.acceptsBlock then
        // In a `&nil` method a yield evaluates its arguments and raises `LocalJumpError`
        val throwNode = controlStructureNode(node, ControlStructureTypes.THROW, code(node))
        Ast(throwNode).withChildren(node.arguments.map(astForExpression))
      else
        scope.useProcParam match
          case Some(param) =>
              // We do not know if we necessarily have an explicit proc param here, or if we need to create a new one
              if scope.lookupVariable(param).isEmpty then
                scope.anonProcParam.map { param =>
                  val paramNode = ProcParameter(param)(node.span.spanStart(s"&$param"))
                  astForParameter(paramNode, -1)
                }
              val loweredCall =
                  MemberCall(
                    SimpleIdentifier()(node.span.spanStart(param)),
                    ".",
                    "call",
                    node.arguments
                  )(node.span)
              astForExpression(loweredCall)
          case None =>
              astForUnknown(node)

  protected def astForRange(node: RangeExpression): Ast =
    val lbAst = astForExpression(node.lowerBound)
    val ubAst = astForExpression(node.upperBound)
    val call =
        callNode(node, code(node), Operators.range, Operators.range, DispatchTypes.STATIC_DISPATCH)
    callAst(call, Seq(lbAst, ubAst))

  protected def astForArrayLiteral(node: ArrayLiteral): Ast =
    val arguments = if node.text.startsWith("%") then
      val argumentsType =
          if node.isStringArray then getBuiltInType(Defines.String)
          else getBuiltInType(Defines.Symbol)
      node.elements.map {
          case element @ StaticLiteral(_) => StaticLiteral(argumentsType)(element.span)
          case element @ DynamicLiteral(_, expressions) =>
              DynamicLiteral(argumentsType, expressions)(element.span)
          case element => element
      }
    else
      node.elements
    val argumentAsts = arguments.map(astForExpression)

    val call =
        callNode(
          node,
          code(node),
          Operators.arrayInitializer,
          Operators.arrayInitializer,
          DispatchTypes.STATIC_DISPATCH
        )
    callAst(call, argumentAsts)
  end astForArrayLiteral

  protected def astForHashLiteral(node: HashLike): Ast =
    val tmp = this.tmpGen.fresh

    def tmpAst(tmpNode: Option[RubyExpression] = None) = astForSimpleIdentifier(
      SimpleIdentifier()(tmpNode.map(_.span).getOrElse(node.span).spanStart(tmp))
    )

    val block = blockNode(node)
    scope.pushNewScope(BlockScope(block))
    val tmpLocal = NewLocal().name(tmp).code(tmp)
    scope.addToScope(tmp, tmpLocal)

    val argumentAsts = node.elements.flatMap(elem =>
        elem match
          case associationNode: Association         => astForAssociationHash(associationNode, tmp)
          case splattingRubyNode: SplattingRubyNode =>
              // `{**defaults, name: x}` holds what `defaults` holds
              val hash = SimpleIdentifier()(splattingRubyNode.span.spanStart(tmp))
              astForExpression(
                MemberCall(hash, ".", "update", splattingRubyNode.target :: Nil)(
                  splattingRubyNode.span.spanStart(s"$tmp.update(${splattingRubyNode.target.text})")
                )
              ) :: Nil
          case node =>
              astForUnknown(node) :: Nil
    )

    val hashInitCall = callNode(
      node,
      code(node),
      RubyOperators.hashInitializer,
      RubyOperators.hashInitializer,
      DispatchTypes.STATIC_DISPATCH
    )

    val assignment =
        callNode(
          node,
          code(node),
          Operators.assignment,
          Operators.assignment,
          DispatchTypes.STATIC_DISPATCH
        )
    val tmpAssignment = callAst(assignment, tmpAst() :: Ast(hashInitCall) :: Nil)
    val tmpRetAst     = tmpAst(node.elements.lastOption)

    scope.popScope()
    blockAst(block, tmpAssignment +: argumentAsts :+ tmpRetAst)
  end astForHashLiteral

  protected def astForAssociationHash(node: Association, tmp: String): List[Ast] =
      node.key match
        case mod: AccessModifier =>
            // Modifiers aren't allowed here, will be shadowed by a simple identifier
            astForAssociationHash(node.copy(key = mod.toSimpleIdentifier)(node.span), tmp)
        case iden: SimpleIdentifier =>
            // An identifier here will always be interpreted as a symbol
            val sym =
                StaticLiteral(getBuiltInType(Defines.Symbol))(iden.span.spanStart(s":${iden.text}"))
            astForAssociationHash(node.copy(key = sym)(node.span), tmp)
        case rangeExpr: RangeExpression =>
            val expandedList = generateStaticLiteralsForRange(rangeExpr).map { x =>
                astForSingleKeyValue(x, node.value, tmp)
            }

            if expandedList.nonEmpty then
              expandedList
            else
              astForSingleKeyValue(node.key, node.value, tmp) :: Nil
        case _ => astForSingleKeyValue(node.key, node.value, tmp) :: Nil

  protected def generateStaticLiteralsForRange(node: RangeExpression): List[StaticLiteral] =
      (node.lowerBound, node.upperBound) match
        case (lb: StaticLiteral, ub: StaticLiteral) =>
            (lb.typeFullName, ub.typeFullName) match
              case (
                    s"${GlobalTypes.`kernelPrefix`}.Integer",
                    s"${GlobalTypes.`kernelPrefix`}.Integer"
                  ) =>
                  generateRange(
                    lb.span.text.toInt,
                    ub.span.text.toInt,
                    node.rangeOperator.exclusive
                  )
                      .map(x =>
                          StaticLiteral(lb.typeFullName)(TextSpan(
                            lb.line,
                            lb.column,
                            lb.lineEnd,
                            lb.columnEnd,
                            None,
                            x.toString
                          ))
                      )
                      .toList
              case (
                    s"${GlobalTypes.`kernelPrefix`}.String",
                    s"${GlobalTypes.`kernelPrefix`}.String"
                  ) =>
                  val lbVal = lb.span.text.replaceAll("['\"]", "")
                  val ubVal = ub.span.text.replaceAll("['\"]", "")

                  // TODO: Also might need to check if one is upper case and other is lower, since in Ruby this would not
                  //  create any range but it might with this impl of using ASCII values.
                  if lbVal.length > 1 || ubVal.length > 1 then
                    // Not simulating the case where we have something like "ab"..."ad"
                    return List.empty

                  generateRange(lbVal(0).toInt, ubVal(0).toInt, node.rangeOperator.exclusive)
                      .map(x =>
                          StaticLiteral(lb.typeFullName)(
                            TextSpan(
                              lb.line,
                              lb.column,
                              lb.lineEnd,
                              lb.columnEnd,
                              None,
                              s"\'${x.toChar.toString}\'"
                            )
                          )
                      )
                      .toList
              case _ =>
                  List.empty
        case _ =>
            List.empty

  private def generateRange(lhs: Int, rhs: Int, exclusive: Boolean): Range =
      if exclusive then lhs until rhs
      else lhs to rhs

  protected def astForAssociation(node: Association): Ast =
    val key   = astForExpression(node.key)
    val value = astForExpression(node.value)
    val call =
        callNode(
          node,
          code(node),
          RubyOperators.association,
          RubyOperators.association,
          DispatchTypes.STATIC_DISPATCH
        )
    callAst(call, Seq(key, value))

  protected def astForSingleKeyValue(
    keyNode: RubyExpression,
    valueNode: RubyExpression,
    tmp: String
  ): Ast =
      astForExpression(
        SingleAssignment(
          IndexAccess(
            SimpleIdentifier()(TextSpan(
              keyNode.line,
              keyNode.column,
              keyNode.lineEnd,
              keyNode.columnEnd,
              None,
              tmp
            )),
            List(keyNode)
          )(
            TextSpan(
              keyNode.line,
              keyNode.column,
              keyNode.lineEnd,
              keyNode.columnEnd,
              None,
              s"$tmp[${keyNode.span.text}]"
            )
          ),
          "=",
          valueNode
        )(
          TextSpan(
            keyNode.line,
            keyNode.column,
            keyNode.lineEnd,
            keyNode.columnEnd,
            None,
            s"$tmp[${keyNode.span.text}] = ${valueNode.span.text}"
          )
        )
      )

  protected def astForRescueExpression(node: RescueExpression): Ast =
    // The else clause runs after the body when nothing was raised
    val body = node.body.asStatementList
    val tryAst = astForStatementList(
      StatementList(body.statements ++
          node.elseClause.toList.flatMap(_.thenClause.asStatementList.statements))(body.span)
    )
    val rescueAsts = node.rescueClauses
        .map { x =>
          val classes =
              x.exceptionClassList.map(e =>
                  scope.tryResolveTypeReference(e.text).map(_.name).getOrElse(e.text)
              ).toSeq
          val variables = x.variables
              .flatMap { v =>
                handleVariableOccurrence(v)
                scope.lookupVariable(v.text)
              }
              .collect {
                  case x: NewLocal             => Ast(x.dynamicTypeHintFullName(classes))
                  case x: NewMethodParameterIn => Ast(x.dynamicTypeHintFullName(classes))
              }
              .toList
          val rescueNode      = controlStructureNode(x.thenClause.asStatementList, "CATCH", "catch")
          val externalClasses = x.exceptionClassList.toList.flatMap(externalConstantsIn)
          Ast(rescueNode)
              .withChildren(externalClasses)
              .withChild(
                astForStatementList(x.thenClause.asStatementList).withChildren(variables)
              )
        }
    val ensureAst = node.ensureClause.map { x =>
      val astForEnsureClause =
          controlStructureNode(x.thenClause.asStatementList, "FINALLY", "finally")
      Ast(astForEnsureClause).withChild(astForStatementList(x.thenClause.asStatementList))
    }

    val tryNode = controlStructureNode(node.body.asStatementList, ControlStructureTypes.TRY, "try")
    tryCatchAst(tryNode, tryAst, rescueAsts, ensureAst)
  end astForRescueExpression

  private def astForSelfIdentifier(node: SelfIdentifier): Ast =
    val thisIdentifier =
        identifierNode(
          node,
          Defines.Self,
          code(node),
          scope.surroundingTypeFullName.getOrElse(Defines.Any)
        )

    scope
        .lookupVariable(Defines.Self)
        .map(selfParam => Ast(thisIdentifier).withRefEdge(thisIdentifier, selfParam))
        .getOrElse(Ast(thisIdentifier))

  protected def astForUnknown(node: RubyExpression): Ast =
    val className = node.getClass.getSimpleName
    val text      = code(node)
    Ast(unknownNode(node, text))

  private def astForMemberCallWithoutBlock(node: SimpleCall, memberAccess: MemberAccess): Ast =
    val receiverAst    = astForFieldAccess(memberAccess)
    val methodName     = memberAccess.memberName
    val methodFullName = XDefines.DynamicCallUnknownFullName
    val argumentAsts   = node.arguments.map(astForMethodCallArgument)
    val call =
        callNode(node, code(node), methodName, methodFullName, DispatchTypes.DYNAMIC_DISPATCH)

    callAst(call, argumentAsts, Some(receiverAst))

  private def astForMethodCallWithoutBlock(
    node: SimpleCall,
    methodIdentifier: SimpleIdentifier
  ): Ast =
    val methodName         = methodIdentifier.text
    lazy val defaultResult = Defines.Any -> XDefines.DynamicCallUnknownFullName

    val (receiverType, methodFullNameHint) =
        scope
            .tryResolveMethodInvocation(
              methodName,
              typeFullName = scope.surroundingTypeFullName
            ) //  Check if this is a method invocation of a method define within this scope
            .orElse(
              scope.tryResolveMethodInvocation(methodName)
            ) // Check if this is a method invocation of a member imported into scope
        match
          case Some(m) =>
              scope.typeForMethod(m).map(t => t.name -> s"${t.name}.${m.name}").getOrElse(
                defaultResult
              )
          case None => defaultResult

    val argumentAst = node.arguments.map(astForMethodCallArgument)
    val (dispatchType, methodFullName) =
        if receiverType.startsWith(GlobalTypes.builtinPrefix) then
          (DispatchTypes.STATIC_DISPATCH, methodFullNameHint)
        else (DispatchTypes.DYNAMIC_DISPATCH, XDefines.DynamicCallUnknownFullName)

    val call = callNode(node, code(node), methodName, methodFullName, dispatchType)

    if methodFullName != methodFullNameHint then call.possibleTypes(IndexedSeq(methodFullNameHint))

    val receiverAst = astForFieldAccess(
      MemberAccess(SelfIdentifier()(node.span.spanStart(Defines.Self)), ".", call.name)(node.span),
      stripLeadingAt = true
    )
    val selfIdentifier = identifierNode(node, Defines.Self, Defines.Self, receiverType)
    val baseAst = scope
        .lookupVariable(Defines.Self)
        .map(selfParam => Ast(selfIdentifier).withRefEdge(selfIdentifier, selfParam))
        .getOrElse(Ast(selfIdentifier))
    callAst(call, argumentAst, Option(baseAst), Option(receiverAst))
  end astForMethodCallWithoutBlock

  private def astForProcOrLambdaExpr(node: ProcOrLambdaExpr): Ast =
    val Seq(_, methodRef) = astForDoBlock(node.block): @unchecked
    methodRef

  /** A method declared where a value is expected, as in `memoize def total ... end`: the value is
    * the name of the method.
    */
  private def astForMethodDeclarationAsValue(
    node: RubyExpression & ProcedureDeclaration
  ): Ast =
    astsForStatement(node)
    Ast(literalNode(node, s":${node.methodName}", getBuiltInType(Defines.Symbol)))

  private def astForSingletonObjectMethodDeclaration(node: SingletonObjectMethodDeclaration): Ast =
    val methodAstsWithRefs = astForMethodDeclaration(node, isSingletonObjectMethod = true)

    // Set span contents
    methodAstsWithRefs.flatMap(_.nodes).foreach {
        case m: NewMethodRef => DummyNode(m.copy)(node.body.span.spanStart(m.code))
        case _               =>
    }

    val Seq(typeRef, _) = methodAstsWithRefs

    typeRef

  private def astForMethodCallArgument(node: RubyExpression): Ast =
      node match
        // Associations in method calls are keyword arguments
        case assoc: Association => astForKeywordArgument(assoc)
        case block: RubyBlock =>
            val Seq(_, methodRef) = astForDoBlock(block): @unchecked
            methodRef
        case selfMethod: SingletonMethodDeclaration =>
            // Last element is the method declaration, the prefix methods would be `foo = def foo (...)` pointers in other
            // contexts, but this would be empty as a method call argument
            val Seq(_, methodDeclAst) = astForSingletonMethodDeclaration(selfMethod)
            scope.surroundingTypeFullName.foreach { tfn =>
                methodDeclAst.root.collect { case m: NewMethod =>
                    m.astParentType(NodeTypes.TYPE_DECL).astParentFullName(s"$tfn<class>")
                }
            }
            Ast.storeInDiffGraph(methodDeclAst, diffGraph)
            scope.surroundingScopeFullName
                .map(s =>
                    Ast(methodRefNode(
                      node,
                      selfMethod.span.text,
                      s"$s.${selfMethod.methodName}",
                      Defines.Any
                    ))
                )
                .getOrElse(Ast())
        case _ => astForExpression(node)

  private def astForKeywordArgument(assoc: Association): Ast =

    def setArgumentName(argumentAst: Ast, name: String): Ast =
      argumentAst.root.collectFirst { case x: ExpressionNew =>
          x.argumentName_=(Option(name))
          x.argumentIndex_=(-1)
      }
      argumentAst

    val value = astForExpression(assoc.value)
    assoc.key match
      case keyIdentifier: SimpleIdentifier => setArgumentName(value, keyIdentifier.text)
      case symbol @ StaticLiteral(typ) if typ == getBuiltInType(Defines.Symbol) =>
          setArgumentName(value, symbol.text.stripPrefix(":"))
      case _: (LiteralExpr | RubyCall | ProcOrLambdaExpr | MemberAccess | IndexAccess) =>
          astForExpression(assoc)
      case x =>
          astForExpression(assoc)

  protected def astForSplattingRubyNode(node: SplattingRubyNode): Ast =
    val splattingCall =
        callNode(
          node,
          code(node),
          RubyOperators.splat,
          RubyOperators.splat,
          DispatchTypes.STATIC_DISPATCH
        )
    // `**opts` unpacks into the keywords: named like Python's `f(**opts)` (ArgumentBinding)
    if splattingCall.code.startsWith("**") then splattingCall.argumentName = Option("**")
    val argumentAst = astsForStatement(node.target)
    callAst(splattingCall, argumentAst)

  private def getBinaryOperatorName(op: String): Option[String] = BinaryOperatorNames.get(op)

  private def getUnaryOperatorName(op: String): Option[String] = UnaryOperatorNames.get(op)

  private def getAssignmentOperatorName(op: String): Option[String] =
      AssignmentOperatorNames.get(op)
end AstForExpressionsCreator
