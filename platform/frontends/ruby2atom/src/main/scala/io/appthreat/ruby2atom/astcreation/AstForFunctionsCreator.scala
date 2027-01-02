package io.appthreat.ruby2atom.astcreation

import io.appthreat.ruby2atom.astcreation.RubyIntermediateAst.*
import io.appthreat.ruby2atom.datastructures.{ConstructorScope, MethodScope}
import io.appthreat.ruby2atom.passes.Defines
import io.appthreat.x2cpg.utils.NodeBuilders.{
    newBindingNode,
    newClosureBindingNode,
    newLocalNode,
    newModifierNode,
    newThisParameterNode
}
import io.appthreat.x2cpg.{Ast, AstEdge, ValidationMode, Defines as XDefines}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{
    DispatchTypes,
    EdgeTypes,
    EvaluationStrategies,
    ModifierTypes,
    NodeTypes,
    Operators
}
import io.appthreat.ruby2atom.utils.FreshNameGenerator

import scala.collection.mutable

trait AstForFunctionsCreator(implicit withSchemaValidation: ValidationMode):
  this: AstCreator =>

  /** As expressions may be discarded, we cannot store closure ASTs in the diffgraph at the point of
    * creation. So we assume every reference to this map means that the closure AST was successfully
    * propagated.
    */
  protected val closureToRefs = mutable.Map.empty[RubyExpression, Seq[NewNode]]

  /** The bindings of the variables that the method behind a reference shares with the code around.
    */
  private val capturedBy = new java.util.IdentityHashMap[NewNode, List[NewClosureBinding]]

  protected def astForMethodReference(ref: NewNode): Ast =
      Ast(ref).withCaptureEdges(ref, capturedBy.getOrDefault(ref, Nil))

  protected def copyOfMethodReference(ref: NewNode): NewNode =
    val copied = ref.copy
    capturedBy.put(copied, capturedBy.getOrDefault(ref, Nil))
    copied

  /** Creates method declaration related structures.
    * @param node
    *   the node to create the AST structure from.
    * @param isClosure
    *   if true, will generate a type decl, type ref, and method ref, as well as add the `c`
    *   modifier.
    * @return
    *   a method declaration with additional refs and types if specified.
    */
  protected def astForMethodDeclaration(
    node: RubyExpression & ProcedureDeclaration,
    isClosure: Boolean = false,
    isSingletonObjectMethod: Boolean = false,
    useSurroundingTypeFullName: Boolean = false,
    isOfClassItself: Boolean = false
  ): Seq[Ast] =
      outsideLoops(astForMethodDeclarationOutsideLoops(
        node,
        isClosure,
        isSingletonObjectMethod,
        useSurroundingTypeFullName,
        isOfClassItself
      ))

  private def astForMethodDeclarationOutsideLoops(
    node: RubyExpression & ProcedureDeclaration,
    isClosure: Boolean,
    isSingletonObjectMethod: Boolean,
    useSurroundingTypeFullName: Boolean,
    isOfClassItself: Boolean
  ): Seq[Ast] =
    val isInTypeDecl  = scope.surroundingAstLabel.contains(NodeTypes.TYPE_DECL)
    val isConstructor = (node.methodName == Defines.Initialize) && isInTypeDecl
    val methodName    = node.methodName

    val fullName =
        node match
          case x: SingletonObjectMethodDeclaration =>
              computeFullName(
                s"class<<${x.baseClass.span.text}.$methodName",
                useSurroundingTypeFullName = useSurroundingTypeFullName
              )
          case _ =>
              computeFullName(methodName, useSurroundingTypeFullName = useSurroundingTypeFullName)

    val astParentType =
        if useSurroundingTypeFullName || shouldUseSurroundingTypeFullName then
          Some(NodeTypes.TYPE_DECL)
        else scope.surroundingAstLabel

    val astParentFullName =
        if useSurroundingTypeFullName || shouldUseSurroundingTypeFullName then
          scope.surroundingTypeFullName
        else scope.surroundingScopeFullName

    val method = methodNode(
      node = node,
      name = methodName,
      fullName = fullName,
      code = code(node),
      signature = None,
      fileName = relativeFileName,
      astParentType = astParentType,
      astParentFullName = astParentFullName
    )

    val isSurroundedByProgramScope = scope.isSurroundedByProgramScope
    // A yield in a block calls the block of the enclosing method, so a closure inherits from it
    val acceptsBlock =
        if isClosure then scope.acceptsBlock else !declaresNoBlock(node.parameters)
    if isConstructor then
      scope.pushNewScope(
        ConstructorScope(fullName, this.procParamGen.fresh, acceptsBlock = acceptsBlock)
      )
    else
      scope.pushNewScope(
        MethodScope(fullName, this.procParamGen.fresh, acceptsBlock = acceptsBlock)
      )

    val thisParameterNode = newThisParameterNode(
      name = Defines.Self,
      code = Defines.Self,
      typeFullName = scope.surroundingTypeFullName.getOrElse(Defines.Any),
      line = method.lineNumber,
      column = method.columnNumber
    )
    val thisParameterAst = Ast(thisParameterNode)
    scope.addToScope(Defines.Self, thisParameterNode)
    val parameterAsts = thisParameterAst :: astForParameters(node.parameters)

    val optionalStatementList = statementListForOptionalParams(node.parameters)

    val methodReturn = methodReturnNode(node, Defines.Any)

    val typeRef =
        if isClosure then typeRefNode(node, s"$methodName&Proc", s"$fullName&Proc")
        else typeRefNode(node, methodName, fullName)
    val methodRef = methodRefNode(node, methodName, fullName, fullName)

    // Consider which variables are captured from the outer scope
    val (stmtBlockAst, capturedBindings) = if isClosure || isSingletonObjectMethod then
      val baseStmtBlockAst = astForMethodBody(node.body, optionalStatementList)
      transformAsClosureBody(baseStmtBlockAst)
    else if methodName == Defines.TypeDeclBody then
      val stmtList = node.body.asInstanceOf[StatementList]
      astForStatementList(
        StatementList(stmtList.statements ++ optionalStatementList.statements)(stmtList.span)
      ) -> Nil
    else if methodName != Defines.Initialize then
      astForMethodBody(node.body, optionalStatementList) -> Nil
    else
      astForConstructorMethodBody(node.body, optionalStatementList) -> Nil

    // The call is given the reference to the method, which carries the variables along
    capturedBy.put(methodRef, capturedBindings)
    val refs = List(Ast(typeRef), astForMethodReference(methodRef))

    // For yield statements where there isn't an explicit proc parameter
    val anonProcParam = scope.procParamName.map { p =>
      val nextIndex =
          parameterAsts.flatMap(_.root).lastOption.map { case m: NewMethodParameterIn =>
              m.index + 1
          }.getOrElse(0)

      Ast(p.index(nextIndex))
    }

    scope.popScope()

    val methodTypeDeclAst =
      val typeDeclNode_ = typeDeclNode(node, methodName, fullName, relativeFileName, code(node))
      astParentType.foreach(typeDeclNode_.astParentType(_))
      astParentFullName.foreach(typeDeclNode_.astParentFullName(_))
      createMethodTypeBindings(method, typeDeclNode_)
      if isClosure then Ast(typeDeclNode_).withChild(Ast(newModifierNode("LAMBDA")))
      else Ast(typeDeclNode_)

    // Due to lambdas being invoked by `call()`, this additional type ref holding that member is created.
    val lambdaTypeDeclAst = if isClosure then
      val typeDeclNode_ =
          typeDeclNode(node, s"$methodName&Proc", s"$fullName&Proc", relativeFileName, code(node))
      astParentType.foreach(typeDeclNode_.astParentType(_))
      astParentFullName.foreach(typeDeclNode_.astParentFullName(_))
      Ast(typeDeclNode_)
          .withChild(
            // This member refers back to itself, as itself is the type decl bound to the respective method
            Ast(NewMember().name("call").code("call").dynamicTypeHintFullName(Seq(fullName))
                .typeFullName(Defines.Any))
          )
    else Ast()

    val accessModifier =
        // Initialize is guaranteed `private` by the Ruby interpreter (we include our <body> method here)
        if methodName == Defines.Initialize || methodName == Defines.TypeDeclBody then
          ModifierTypes.PRIVATE
        // <main> functions are private functions on the Object class
        else if isSurroundedByProgramScope then ModifierTypes.PRIVATE
        // Else, use whatever modifier has been user-defined (or is default for current scope)
        else currentAccessModifier
    val modifiers = mutable.Buffer(ModifierTypes.VIRTUAL, accessModifier)
    if isClosure then modifiers.addOne("LAMBDA")
    if isConstructor then modifiers.addOne(ModifierTypes.CONSTRUCTOR)
    if isOfClassItself then modifiers.addOne(ModifierTypes.STATIC)

    val prefixMemberAst =
        if isClosure || isSingletonObjectMethod || isSurroundedByProgramScope then
          Ast() // program scope members are set elsewhere
        else
          // Singleton constructors that initialize @@ fields should have their members linked under the singleton class
          val methodMember = scope.surroundingTypeFullName match
            case Some(astParentTfn) =>
                memberForMethod(method, Option(NodeTypes.TYPE_DECL), Option(astParentTfn))
            case None =>
                memberForMethod(method, scope.surroundingAstLabel, scope.surroundingScopeFullName)
          Ast(memberForMethod(method, Option(NodeTypes.TYPE_DECL), astParentFullName))
    // For closures, we also want the method/type refs for upstream use
    val methodAst_ =
      val mAst = methodAst(
        method,
        parameterAsts ++ anonProcParam,
        stmtBlockAst,
        methodReturn,
        modifiers.map(newModifierNode).toSeq
      )
      mAst

    // Each of these ASTs are linked via AstLinker as per the astParent* properties
    (prefixMemberAst :: methodAst_ :: methodTypeDeclAst :: lambdaTypeDeclAst :: Nil)
        .foreach(Ast.storeInDiffGraph(_, diffGraph))
    // In the case of a closure, we expect this method to return a method ref, otherwise, we bind a pointer to a
    // method ref, e.g. self.foo = def foo(...)
    if isClosure || isSingletonObjectMethod then refs else createMethodRefPointer(method) :: Nil
  end astForMethodDeclarationOutsideLoops

  protected def astForMethodAccessModifier(node: MethodAccessModifier): Seq[Ast] =
    val originalAccessModifier = currentAccessModifier
    popAccessModifier()

    node match
      case _: PrivateMethodModifier =>
          pushAccessModifier(ModifierTypes.PRIVATE)
      case _: PublicMethodModifier =>
          pushAccessModifier(ModifierTypes.PUBLIC)
      case AccessModifiedMethod(modifier, _) =>
          pushAccessModifier(modifier.toUpperCase)

    val methodAst = node.method match
      case m: ProcedureDeclaration => astsForStatement(m)
      case x                       =>
          // Not sure how we should represent dynamically setting access modifiers based on method refs
          Nil

    popAccessModifier()
    pushAccessModifier(originalAccessModifier)

    methodAst
  end astForMethodAccessModifier

  /** The body of a closure with locals of its own for the variables it shares with the code around
    * it, and the bindings of these.
    */
  private def transformAsClosureBody(baseStmtBlockAst: Ast): (Ast, List[NewClosureBinding]) =
    // Determine which locals are captured. A parameter of the closure hides the variable of that
    // name around it, and a variable of a nearer scope that of an outer one.
    val capturedLocalNodes = baseStmtBlockAst.nodes
        .collect {
            case x: NewIdentifier if x.name != Defines.Self => x
        } // Self identifiers are handled separately
        .distinctBy(_.name)
        .filterNot(i => scope.isInnermost(i.name))
        .flatMap(i => scope.lookupVariableInOuterScope(i.name).headOption)
        .toSet

    val capturedIdentifiers = baseStmtBlockAst.nodes.collect {
        case i: NewIdentifier if capturedLocalNodes.map(_.name).contains(i.name) => i
    }
    // Copy AST block detaching the REF nodes between parent locals/params and identifiers, with the closures' one
    val capturedBlockAst = baseStmtBlockAst.copy(refEdges = baseStmtBlockAst.refEdges.filterNot {
        case AstEdge(_: NewIdentifier, dst: DeclarationNew) => capturedLocalNodes.contains(dst)
        case _                                              => false
    })

    val astChildren = mutable.Buffer.empty[NewNode]
    val refEdges    = mutable.Buffer.empty[(NewNode, NewNode)]
    val bindings    = mutable.Buffer.empty[NewClosureBinding]
    capturedLocalNodes
        .collect {
            case local: NewLocal =>
                val closureBindingId =
                    scope.variableScopeFullName(local.name).map(x => s"$x.${local.name}")
                (local, local.name, local.code, closureBindingId)
            case param: NewMethodParameterIn =>
                val closureBindingId =
                    scope.variableScopeFullName(param.name).map(x => s"$x.${param.name}")
                (param, param.name, param.code, closureBindingId)
        }
        .collect { case (capturedLocal, name, code, Some(closureBindingId)) =>
            val capturingLocal =
                newLocalNode(
                  name = name,
                  typeFullName = Defines.Any,
                  closureBindingId = Option(closureBindingId)
                )

            val closureBinding = newClosureBindingNode(
              closureBindingId = closureBindingId,
              originalName = name,
              evaluationStrategy = EvaluationStrategies.BY_REFERENCE
            )

            // Create new local node for lambda, with corresponding REF edges to identifiers and closure binding
            val _refEdges =
                capturedIdentifiers.filter(_.name == name).map(i => i -> capturingLocal) :+ (
                  closureBinding,
                  capturedLocal
                )

            astChildren.addOne(capturingLocal)
            refEdges.addAll(_refEdges.toList)
            bindings.addOne(closureBinding)
        }

    val astWithAstChildren = astChildren.foldLeft(capturedBlockAst) { case (ast, child) =>
        ast.withChild(Ast(child))
    }
    val astWithRefEdges = refEdges.foldLeft(astWithAstChildren) { case (ast, (src, dst)) =>
        ast.withRefEdge(src, dst)
    }
    astWithRefEdges -> bindings.toList
  end transformAsClosureBody

  /** Creates the bindings between the method and its types. This is useful for resolving function
    * pointers and imports.
    */
  protected def createMethodTypeBindings(method: NewMethod, typeDecl: NewTypeDecl): Unit =
    val bindingNode = newBindingNode("", "", method.fullName)
    diffGraph.addEdge(typeDecl, bindingNode, EdgeTypes.BINDS)
    diffGraph.addEdge(bindingNode, method, EdgeTypes.REF)

  // TODO: remaining cases
  protected def astForParameter(node: RubyExpression, index: Int): Ast =
      node match
        case node: (MandatoryParameter | OptionalParameter) =>
            val parameterIn = parameterInNode(
              node = node,
              name = node.name,
              code = code(node),
              index = index,
              // `def foo(...)` takes every argument, positional, keyword and block
              isVariadic = node.name == "...",
              evaluationStrategy = EvaluationStrategies.BY_REFERENCE,
              typeFullName = None
            )
            scope.addToScope(node.name, parameterIn)
            Ast(parameterIn)
        case _: NoBlockParameter => Ast()
        case node: ProcParameter =>
            val parameterIn = parameterInNode(
              node = node,
              name = node.name,
              code = code(node),
              index = index,
              isVariadic = false,
              evaluationStrategy = EvaluationStrategies.BY_REFERENCE,
              typeFullName = None
            )
            scope.setProcParam(node.name, parameterIn)
            Ast() // The proc parameter is retrieved later under method AST creation
        case node: CollectionParameter =>
            val typeFullName = node match
              case ArrayParameter(_) => prefixAsKernelDefined("Array")
              case HashParameter(_)  => prefixAsKernelDefined("Hash")
            val parameterIn = parameterInNode(
              node = node,
              name = node.name,
              code = code(node),
              index = index,
              isVariadic = true,
              evaluationStrategy = EvaluationStrategies.BY_REFERENCE,
              typeFullName = Option(typeFullName)
            )
            scope.addToScope(node.name, parameterIn)
            Ast(parameterIn)
        case node: GroupedParameter =>
            val parameterIn = parameterInNode(
              node = node.tmpParam,
              name = node.name,
              code = code(node.tmpParam),
              index = index,
              isVariadic = false,
              evaluationStrategy = EvaluationStrategies.BY_REFERENCE,
              typeFullName = None
            )
            scope.addToScope(node.name, parameterIn)
            Ast(parameterIn)
        case node =>
            astForUnknown(node)

  private def generateTextSpan(node: RubyExpression, text: String): TextSpan =
      TextSpan(
        node.span.line,
        node.span.column,
        node.span.lineEnd,
        node.span.columnEnd,
        node.span.offset,
        text
      )

  protected def statementForOptionalParam(node: OptionalParameter): RubyExpression =
    val defaultExprNode = node.defaultExpression

    IfExpression(
      UnaryExpression(
        "!",
        SimpleCall(
          SimpleIdentifier(None)(generateTextSpan(defaultExprNode, "defined?")),
          List(SimpleIdentifier(None)(generateTextSpan(defaultExprNode, node.name)))
        )(generateTextSpan(defaultExprNode, s"defined?(${node.name})"))
      )(generateTextSpan(defaultExprNode, s"!defined?(${node.name})")),
      StatementList(
        List(
          SingleAssignment(
            SimpleIdentifier(None)(generateTextSpan(defaultExprNode, node.name)),
            "=",
            node.defaultExpression
          )(generateTextSpan(defaultExprNode, s"${node.name}=${node.defaultExpression.span.text}"))
        )
      )(generateTextSpan(defaultExprNode, "")),
      List.empty,
      None
    )(
      generateTextSpan(
        defaultExprNode,
        s"if !defined?(${node.name})  \t${node.name}=${node.defaultExpression.span.text}\n  end"
      )
    )
  end statementForOptionalParam

  protected def astForAnonymousTypeDeclaration(node: AnonymousTypeDeclaration): Ast =

    // This will link the type decl to the surrounding context via base overlays
    val Seq(typeRefAst) = astForClassDeclaration(node).take(1)

    typeRefAst.nodes
        .collectFirst { case typRef: NewTypeRef =>
            val typeIdentifier = SimpleIdentifier()(node.span.spanStart(typRef.code))
            // Takes the `Class.new` before the block starts or any other keyword
            val newSpanText = typRef.code
            astForMemberCall(
              MemberCall(typeIdentifier, ".", "new", List.empty)(node.span.spanStart(newSpanText))
            )
        }
        .getOrElse(Ast())

  protected def astForSingletonMethodDeclaration(node: SingletonMethodDeclaration): Seq[Ast] =
      node.target match
        case targetNode: SingletonMethodIdentifier =>
            val fullName = computeFullName(node.methodName)

            val (astParentType, astParentFullName, thisParamCode, addEdge) = targetNode match
              // an argument of a call in the class body, as in `memoize def self.total ... end`
              case _: SelfIdentifier if shouldUseSurroundingTypeFullName =>
                  (
                    Option(NodeTypes.TYPE_DECL),
                    scope.surroundingTypeFullName,
                    Defines.Self,
                    false
                  )
              case _: SelfIdentifier =>
                  (scope.surroundingAstLabel, scope.surroundingScopeFullName, Defines.Self, false)
              case _: SimpleIdentifier =>
                  val baseType = node.target.span.text
                  scope.surroundingTypeFullName.map(_.split("[.]").last) match
                    case Some(typ) if typ == baseType =>
                        (scope.surroundingAstLabel, scope.surroundingScopeFullName, baseType, false)
                    case Some(typ) =>
                        scope.tryResolveTypeReference(baseType) match
                          case Some(typ) =>
                              (Option(NodeTypes.TYPE_DECL), Option(typ.name), baseType, true)
                          case None => (None, None, Defines.Self, false)
                    case None => (None, None, Defines.Self, false)

            scope.pushNewScope(
              MethodScope(
                fullName,
                this.procParamGen.fresh,
                acceptsBlock = !declaresNoBlock(node.parameters)
              )
            )
            val method = methodNode(
              node = node,
              name = node.methodName,
              fullName = fullName,
              code = code(node),
              signature = None,
              fileName = relativeFileName
            )
            val methodTypeDecl_ =
                typeDeclNode(node, node.methodName, fullName, relativeFileName, code(node))
            val methodTypeDeclAst = Ast(methodTypeDecl_)

            createMethodTypeBindings(method, methodTypeDecl_)

            val thisNodeTypeFullName = astParentFullName match
              case Some(fn) => s"$fn<class>"
              case None     => Defines.Any

            val thisNode = newThisParameterNode(
              name = Defines.Self,
              code = thisParamCode,
              typeFullName = thisNodeTypeFullName,
              line = method.lineNumber,
              column = method.columnNumber
            )
            val thisParameterAst = Ast(thisNode)
            scope.addToScope(Defines.Self, thisNode)

            val parameterAsts         = thisParameterAst :: astForParameters(node.parameters)
            val optionalStatementList = statementListForOptionalParams(node.parameters)
            val stmtBlockAst          = astForMethodBody(node.body, optionalStatementList)

            val anonProcParam = scope.procParamName.map { p =>
              val nextIndex =
                  parameterAsts.flatMap(_.root).lastOption.map { case m: NewMethodParameterIn =>
                      m.index + 1
                  }.getOrElse(0)

              Ast(p.index(nextIndex))
            }

            scope.popScope()

            astParentType.orElse(scope.surroundingAstLabel).foreach { t =>
              methodTypeDecl_.astParentType(t)
              method.astParentType(t)
            }
            astParentFullName.orElse(scope.surroundingScopeFullName).foreach { fn =>
              methodTypeDecl_.astParentFullName(fn)
              method.astParentFullName(fn)
            }

            // The member for these types refers to the singleton class
            val member = memberForMethod(
              method,
              Option(NodeTypes.TYPE_DECL),
              astParentFullName.map(x => s"$x<class>")
            )
            diffGraph.addNode(member)

            val _methodAst =
                methodAst(
                  method,
                  parameterAsts ++ anonProcParam,
                  stmtBlockAst,
                  methodReturnNode(node, Defines.Any),
                  newModifierNode(ModifierTypes.VIRTUAL) :: newModifierNode(
                    currentAccessModifier
                  ) :: newModifierNode(ModifierTypes.STATIC) :: Nil
                )

            (_methodAst :: methodTypeDeclAst :: Nil).foreach(Ast.storeInDiffGraph(_, diffGraph))
            if addEdge then
              Nil
            else
              createMethodRefPointer(method) :: Nil
        case targetNode =>
            astForUnknown(node) :: Nil

  private def createMethodRefPointer(method: NewMethod): Ast =
      if scope.isSurroundedByProgramScope then
        val methodRefNode = Ast(
          NewMethodRef()
              .code(s"def ${method.name} (...)")
              .methodFullName(method.fullName)
              .typeFullName(method.fullName)
              .lineNumber(method.lineNumber)
              .columnNumber(method.columnNumber)
        )

        val methodRefIdent =
          val self = NewIdentifier().name(Defines.Self).code(Defines.Self).typeFullName(Defines.Any)
          val fi = NewFieldIdentifier()
              .code(method.name)
              .canonicalName(method.name)
              .lineNumber(method.lineNumber)
              .columnNumber(method.columnNumber)
          val fieldAccess = NewCall()
              .name(Operators.fieldAccess)
              .code(s"${Defines.Self}.${method.name}")
              .methodFullName(Operators.fieldAccess)
              .dispatchType(DispatchTypes.STATIC_DISPATCH)
              .typeFullName(Defines.Any)
          val selfAst = scope
              .lookupVariable(Defines.Self)
              .map(selfParam => Ast(self).withRefEdge(self, selfParam))
              .getOrElse(Ast(self))
          callAst(fieldAccess, Seq(selfAst, Ast(fi)))

        astForAssignment(methodRefIdent, methodRefNode, method.lineNumber, method.columnNumber)
      else
        Ast()

  private def declaresNoBlock(parameters: List[RubyExpression]): Boolean =
      parameters.exists(_.isInstanceOf[NoBlockParameter])

  private def astForParameters(parameters: List[RubyExpression]): List[Ast] =
      parameters.zipWithIndex.map { case (parameterNode, index) =>
          astForParameter(parameterNode, index + 1)
      }

  private def statementListForOptionalParams(params: List[RubyExpression]): StatementList =
      StatementList(
        params
            .collect { case x: OptionalParameter =>
                x
            }
            .map(statementForOptionalParam)
      )(TextSpan(None, None, None, None, None, ""))

  private def astForMethodBody(
    body: RubyExpression,
    optionalStatementList: StatementList,
    returnLastExpression: Boolean = true
  ): Ast =
      if this.parseLevel == AstParseLevel.SIGNATURES then
        Ast()
      else
        body match
          case stmtList: StatementList =>
              val combinedStmtList =
                  StatementList(optionalStatementList.statements ++ stmtList.statements)(
                    stmtList.span
                  )
              if returnLastExpression then
                astForStatementListReturningLastExpression(combinedStmtList)
              else astForStatementList(combinedStmtList)
          case rescueExpr: RescueExpression =>
              astForRescueExpression(rescueExpr)
          case _: (StaticLiteral | BinaryExpression | SingleAssignment | SimpleIdentifier | ArrayLiteral | HashLiteral |
                  SimpleCall | MemberAccess | MemberCall) =>
              val combinedStmtList =
                  StatementList(optionalStatementList.statements ++ List(body))(body.span)
              if returnLastExpression then
                astForStatementListReturningLastExpression(combinedStmtList)
              else astForStatementList(combinedStmtList)
          case body =>
              astForUnknown(body)

  private def astForConstructorMethodBody(
    body: RubyExpression,
    optionalStatementList: StatementList
  ): Ast =
      if this.parseLevel == AstParseLevel.SIGNATURES then
        Ast()
      else
        body match
          case stmtList: StatementList =>
              astForStatementList(StatementList(
                optionalStatementList.statements ++ stmtList.statements
              )(stmtList.span))
          case _: (StaticLiteral | BinaryExpression | SingleAssignment | SimpleIdentifier | ArrayLiteral | HashLiteral |
                  SimpleCall | MemberAccess | MemberCall) =>
              astForStatementList(
                StatementList(optionalStatementList.statements ++ List(body))(body.span)
              )
          case body =>
              astForUnknown(body)

  private val accessModifierStack: mutable.Stack[String] = mutable.Stack.empty

  protected def currentAccessModifier: String =
      accessModifierStack.headOption.getOrElse(ModifierTypes.PUBLIC)

  protected def pushAccessModifier(name: String): Unit =
      accessModifierStack.push(name)

  protected def popAccessModifier(): Unit =
      if accessModifierStack.nonEmpty then accessModifierStack.pop()

  private def shouldUseSurroundingTypeFullName: Boolean =
    val inBodyMethodScope =
        scope.surroundingScopeFullName.exists(x =>
            x.split("[.]").takeRight(1).contains(Defines.TypeDeclBody)
        )

    scope.surroundingAstLabel match
      case Some(NodeTypes.METHOD) => inBodyMethodScope
      case _                      => false
end AstForFunctionsCreator
