package io.appthreat.jssrc2cpg.astcreation

import io.appthreat.jssrc2cpg.datastructures.{BlockScope, MethodScope}
import io.appthreat.jssrc2cpg.parser.BabelNodeInfo
import io.appthreat.jssrc2cpg.parser.BabelAst.*
import io.appthreat.x2cpg.{Ast, ValidationMode}
import io.appthreat.x2cpg.datastructures.Stack.*
import io.appthreat.x2cpg.utils.NodeBuilders.{newBindingNode, newLocalNode}
import io.shiftleft.codepropertygraph.generated.nodes.{Identifier as _, *}
import io.shiftleft.codepropertygraph.generated.{
    DispatchTypes,
    EdgeTypes,
    EvaluationStrategies,
    ModifierTypes
}
import ujson.Value

import scala.collection.mutable
import scala.util.Try

trait AstForFunctionsCreator(implicit withSchemaValidation: ValidationMode):
  this: AstCreator =>

  case class MethodAst(ast: Ast, methodNode: NewMethod, methodAst: Ast)

  private def handleRestInParameters(
    elementNodeInfo: BabelNodeInfo,
    paramNodeInfo: BabelNodeInfo,
    paramName: String
  ): Ast =
    val ast         = astForNodeWithFunctionReferenceAndCall(elementNodeInfo.json("argument"))
    val defaultName = codeForNodes(ast.nodes.toSeq)
    val restName    = nameForBabelNodeInfo(paramNodeInfo, defaultName)
    ast.root match
      case Some(_: NewIdentifier) =>
          val keyNode = createFieldIdentifierNode(
            restName,
            elementNodeInfo.lineNumber,
            elementNodeInfo.columnNumber
          )
          val paramNode = identifierNode(elementNodeInfo, paramName)
          val accessAst =
              createFieldAccessCallAst(
                paramNode,
                keyNode,
                elementNodeInfo.lineNumber,
                elementNodeInfo.columnNumber
              )
          createAssignmentCallAst(
            ast,
            accessAst,
            s"$restName = ${codeOf(accessAst.nodes.head)}",
            elementNodeInfo.lineNumber,
            elementNodeInfo.columnNumber
          )
      case _ =>
          val localParamNode = identifierNode(elementNodeInfo, restName)
          createAssignmentCallAst(
            Ast(localParamNode),
            ast,
            s"$restName = ${codeOf(ast.nodes.head)}",
            elementNodeInfo.lineNumber,
            elementNodeInfo.columnNumber
          )
    end match
  end handleRestInParameters

  /** The names a parameter pattern binds: `a`, `b` and `c` of `{ a, x: [b], ...c }`. */
  private def boundNamesOf(pattern: Value): Seq[Value] =
      pattern("type").str match
        case "Identifier"        => Seq(pattern)
        case "AssignmentPattern" => boundNamesOf(pattern("left"))
        case "RestElement"       => boundNamesOf(pattern("argument"))
        case "ObjectPattern" =>
            pattern("properties").arr.toSeq.flatMap { property =>
                if property("type").str == "RestElement" then boundNamesOf(property)
                else boundNamesOf(property("value"))
            }
        case "ArrayPattern" =>
            pattern("elements").arr.toSeq.filterNot(_.isNull).flatMap(boundNamesOf)
        case _ => Nil

  private def declareBoundNames(pattern: Value): Unit =
      boundNamesOf(pattern).map(createBabelNodeInfo).foreach { nodeInfo =>
        val name      = nodeInfo.json("name").str
        val localNode = newLocalNode(name, typeFor(nodeInfo)).order(0)
        diffGraph.addEdge(localAstParentStack.head, localNode, EdgeTypes.AST)
        scope.addVariable(name, localNode, MethodScope)
      }

  private def handleParameters(
    parameters: Seq[Value],
    additionalBlockStatements: mutable.ArrayBuffer[Ast],
    createLocals: Boolean = true
  ): Seq[NewMethodParameterIn] =
    // `createLocals` is false for a signature without a body, such as a `declare function` or an
    // overload. It has no scope of its own, so whatever it added would be seen around it.
    def bind(name: String, node: NewNode): Unit =
        if createLocals then scope.addVariable(name, node, MethodScope)

    withIndex(parameters) { case (param, index) =>
        val nodeInfo = createBabelNodeInfo(param)
        val paramNode = nodeInfo.node match
          case RestElement =>
              val argument = createBabelNodeInfo(nodeInfo.json("argument"))
              val isPattern = argument.node match
                case ObjectPattern | ArrayPattern => true
                case _                            => false
              val paramName = argument.node match
                case Identifier     => argument.json("name").str
                case _ if isPattern => generateUnusedVariableName(usedVariableNames, s"param$index")
                case _              => nodeInfo.code.replace("...", "")
              val tpe = typeFor(nodeInfo)
              if createLocals then
                val localNode = newLocalNode(paramName, tpe).order(0)
                diffGraph.addEdge(localAstParentStack.head, localNode, EdgeTypes.AST)
              val param = parameterInNode(
                nodeInfo,
                paramName,
                nodeInfo.code,
                index,
                true,
                EvaluationStrategies.BY_VALUE,
                Option(tpe)
              )
              bind(paramName, param)
              if createLocals && isPattern then
                declareBoundNames(argument.json)
                val source = identifierNode(argument, paramName)
                scope.addVariableReference(paramName, source)
                additionalBlockStatements.addOne(
                  astForDeconstruction(argument, Ast(source), nodeInfo.code)
                )
              param
          case AssignmentPattern =>
              val lhsElement  = nodeInfo.json("left")
              val rhsElement  = nodeInfo.json("right")
              val lhsNodeInfo = createBabelNodeInfo(lhsElement)
              lhsNodeInfo.node match
                case ObjectPattern | ArrayPattern =>
                    val paramName =
                        generateUnusedVariableName(usedVariableNames, s"param$index")
                    val param = parameterInNode(
                      nodeInfo,
                      paramName,
                      nodeInfo.code,
                      index,
                      isVariadic = false,
                      EvaluationStrategies.BY_VALUE
                    )
                    bind(paramName, param)
                    // declared before the deconstruction reads them, so that a closure that
                    // reads one finds it in this function
                    if createLocals then
                      declareBoundNames(lhsElement)
                      val rhsAst = astForNodeWithFunctionReference(rhsElement)
                      additionalBlockStatements.addOne(
                        astForDeconstruction(
                          lhsNodeInfo,
                          rhsAst,
                          nodeInfo.code,
                          Option(paramName)
                        )
                      )
                    param
                case _ =>
                    if createLocals then
                      additionalBlockStatements.addOne(convertParamWithDefault(nodeInfo))
                    val tpe = typeFor(lhsNodeInfo)
                    val name = lhsNodeInfo.node match
                      case Identifier => lhsNodeInfo.json("name").str
                      case _          => lhsNodeInfo.code
                    val param = parameterInNode(
                      lhsNodeInfo,
                      name,
                      nodeInfo.code,
                      index,
                      false,
                      EvaluationStrategies.BY_VALUE,
                      Option(tpe)
                    )
                    bind(name, param)
                    param
              end match
          case ArrayPattern =>
              val paramName = generateUnusedVariableName(usedVariableNames, s"param$index")
              val tpe       = typeFor(nodeInfo)
              val param = parameterInNode(
                nodeInfo,
                paramName,
                nodeInfo.code,
                index,
                isVariadic = false,
                EvaluationStrategies.BY_VALUE,
                Option(tpe)
              )
              bind(paramName, param)
              val elements =
                  if createLocals then nodeInfo.json("elements").arr.toList else Nil
              additionalBlockStatements.addAll(elements.zipWithIndex.map {
                  case (element, position) if !element.isNull =>
                      val elementNodeInfo = createBabelNodeInfo(element)
                      elementNodeInfo.node match
                        case Identifier =>
                            val elemName       = code(elementNodeInfo.json)
                            val tpe            = typeFor(elementNodeInfo)
                            val localParamNode = identifierNode(elementNodeInfo, elemName)
                            localParamNode.typeFullName = tpe

                            val localNode = newLocalNode(elemName, tpe).order(0)
                            diffGraph.addEdge(
                              localAstParentStack.head,
                              localNode,
                              EdgeTypes.AST
                            )
                            scope.addVariable(elemName, localNode, MethodScope)
                            scope.addVariableReference(elemName, localParamNode)

                            val paramNode = identifierNode(elementNodeInfo, paramName)
                            scope.addVariableReference(paramName, paramNode)

                            val keyNode =
                                createFieldIdentifierNode(
                                  elemName,
                                  elementNodeInfo.lineNumber,
                                  elementNodeInfo.columnNumber
                                )
                            val accessAst =
                                createFieldAccessCallAst(
                                  paramNode,
                                  keyNode,
                                  elementNodeInfo.lineNumber,
                                  elementNodeInfo.columnNumber
                                )
                            createAssignmentCallAst(
                              Ast(localParamNode),
                              accessAst,
                              s"$elemName = ${codeOf(accessAst.nodes.head)}",
                              elementNodeInfo.lineNumber,
                              elementNodeInfo.columnNumber
                            )
                        case RestElement =>
                            declareBoundNames(element)
                            handleRestInParameters(elementNodeInfo, nodeInfo, paramName)
                        case AssignmentPattern =>
                            declareBoundNames(element)
                            convertDestructingArrayElementWithDefault(
                              elementNodeInfo,
                              position,
                              paramName
                            )
                        case _ => astForNodeWithFunctionReference(elementNodeInfo.json)
                      end match
                  case _ => Ast()
              })
              param
          case ObjectPattern =>
              val paramName = generateUnusedVariableName(usedVariableNames, s"param$index")
              // Handle de-structured parameters declared as `{ username: string; password: string; }`
              val typeDecl = astForTypeAlias(nodeInfo)
              val tpe = typeDecl.root.collect { case t: NewTypeDecl => t.fullName }.getOrElse(
                typeFor(nodeInfo)
              )
              val param = parameterInNode(
                nodeInfo,
                paramName,
                nodeInfo.code,
                index,
                isVariadic = false,
                EvaluationStrategies.BY_VALUE,
                Option(tpe)
              )
              Ast.storeInDiffGraph(typeDecl, diffGraph)
              bind(paramName, param)

              // `local = base.key`, with `local` declared in the function
              def bindMember(at: BabelNodeInfo, local: String, base: String, key: String): Ast =
                val tpe            = typeFor(at)
                val localParamNode = identifierNode(at, local)
                localParamNode.typeFullName = tpe
                val localNode = newLocalNode(local, tpe).order(0)
                diffGraph.addEdge(localAstParentStack.head, localNode, EdgeTypes.AST)
                scope.addVariable(local, localNode, MethodScope)
                val baseNode = identifierNode(at, base)
                scope.addVariableReference(base, baseNode)
                val keyNode = createFieldIdentifierNode(key, at.lineNumber, at.columnNumber)
                val accessAst =
                    createFieldAccessCallAst(baseNode, keyNode, at.lineNumber, at.columnNumber)
                val assignmentCallAst = createAssignmentCallAst(
                  Ast(localParamNode),
                  accessAst,
                  s"$local = ${codeOf(accessAst.nodes.head)}",
                  at.lineNumber,
                  at.columnNumber
                )
                // Handle identifiers referring to locals created by destructured parameters
                assignmentCallAst.nodes
                    .collect { case i: NewIdentifier if localNode.name == i.name => i }
                    .map(i => assignmentCallAst.withRefEdge(i, localNode))
                    .reduce(_.merge(_))
              end bindMember

              // `{ data: postId }` binds `postId` to the `data` member; a default (`{ data: postId
              // = '' }`) binds the left side; a nested pattern (`{ search: { q } }`) binds
              // `search` and then each of its own members (`q = search.q`)
              def boundName(value: ujson.Value): Option[String] =
                val bound =
                    if value("type").str == "AssignmentPattern" then value("left") else value
                Option.when(bound("type").str == "Identifier")(bound("name").str)

              val properties =
                  if createLocals then nodeInfo.json("properties").arr.toList else Nil
              additionalBlockStatements.addAll(properties.flatMap {
                  element =>
                    val elementNodeInfo = createBabelNodeInfo(element)
                    elementNodeInfo.node match
                      case ObjectProperty =>
                          val keyName  = code(elementNodeInfo.json("key"))
                          val value    = Try(elementNodeInfo.json("value")).toOption
                          val elemName = value.flatMap(boundName).getOrElse(keyName)
                          val outer    = bindMember(elementNodeInfo, elemName, paramName, keyName)
                          val nested = value.filter(_("type").str == "ObjectPattern").toList
                              .flatMap(_("properties").arr.toList)
                              .map(createBabelNodeInfo)
                              .filter(_.node == ObjectProperty)
                              .map { inner =>
                                val innerKey = code(inner.json("key"))
                                val innerName = Try(inner.json("value")).toOption
                                    .flatMap(boundName).getOrElse(innerKey)
                                bindMember(inner, innerName, elemName, innerKey)
                              }
                          outer :: nested
                      case RestElement =>
                          declareBoundNames(element)
                          List(handleRestInParameters(elementNodeInfo, nodeInfo, paramName))
                      case _ => List(astForNodeWithFunctionReference(elementNodeInfo.json))
                    end match
              })
              param
          case Identifier =>
              // Handle types declared as `credentials: { username: string; password: string; }`
              val tpe =
                  Try(createBabelNodeInfo(nodeInfo.json("typeAnnotation")("typeAnnotation")))
                      .map(x =>
                          x.node match
                            case TSTypeLiteral =>
                                val typeDecl = astForTypeAlias(x)
                                Ast.storeInDiffGraph(typeDecl, diffGraph)
                                typeDecl.root.collect { case t: NewTypeDecl =>
                                    t.fullName
                                }.getOrElse(typeFor(nodeInfo))
                            case _ => typeFor(nodeInfo)
                      )
                      .getOrElse(typeFor(nodeInfo))

              val name = nodeInfo.json("name").str
              val node =
                  parameterInNode(
                    nodeInfo,
                    name,
                    nodeInfo.code,
                    index,
                    false,
                    EvaluationStrategies.BY_VALUE,
                    Option(tpe)
                  )
              bind(name, node)
              node
          case TSParameterProperty =>
              val unpackedParam = createBabelNodeInfo(nodeInfo.json("parameter"))
              val tpe           = typeFor(unpackedParam)

              val name = unpackedParam.node match
                case AssignmentPattern =>
                    createBabelNodeInfo(unpackedParam.json("left")).code
                case _ => unpackedParam.json("name").str
              val node =
                  parameterInNode(
                    nodeInfo,
                    name,
                    nodeInfo.code,
                    index,
                    false,
                    EvaluationStrategies.BY_VALUE,
                    Option(tpe)
                  )
              bind(name, node)
              node
          case FunctionTypeParam =>
              val nameNode = nodeInfo.json("name")
              val name = if !nameNode.isNull && hasKey(nameNode, "name") then
                nameNode("name").str
              else
                generateUnusedVariableName(usedVariableNames, s"param$index")
              val tpe = typeFor(nodeInfo)
              val node = parameterInNode(
                nodeInfo,
                name,
                nodeInfo.code,
                index,
                false,
                EvaluationStrategies.BY_VALUE,
                Option(tpe)
              )
              bind(name, node)
              node
          case _ =>
              val tpe = typeFor(nodeInfo)
              val node =
                  parameterInNode(
                    nodeInfo,
                    nodeInfo.code,
                    nodeInfo.code,
                    index,
                    isVariadic = false,
                    EvaluationStrategies.BY_VALUE,
                    Option(tpe)
                  )
              bind(nodeInfo.code, node)
              node
        val decoratorAsts = astsForDecorators(nodeInfo)
        decoratorAsts.foreach { decoratorAst =>
          Ast.storeInDiffGraph(decoratorAst, diffGraph)
          decoratorAst.root.foreach(diffGraph.addEdge(paramNode, _, EdgeTypes.AST))
        }
        paramNode
    }
  end handleParameters

  private def convertParamWithDefault(element: BabelNodeInfo): Ast =
    val lhsElement = element.json("left")
    val rhsElement = element.json("right")

    val rhsAst = astForNodeWithFunctionReference(rhsElement)
    val lhsAst = astForNode(lhsElement)
    val lhsCode = if lhsAst.nodes.nonEmpty then
      codeOf(lhsAst.nodes.head)
    else
      createBabelNodeInfo(lhsElement).code

    val testAst =
      val keyNode = identifierNode(element, lhsCode)
      val voidCallNode =
          callNode(element, "void 0", "<operator>.void", DispatchTypes.STATIC_DISPATCH)
      val equalsCallAst = createEqualsCallAst(
        Ast(keyNode),
        Ast(voidCallNode),
        element.lineNumber,
        element.columnNumber
      )
      equalsCallAst
    val falseNode = identifierNode(element, lhsCode)
    val ternaryNodeAst =
        createTernaryCallAst(
          testAst,
          rhsAst,
          Ast(falseNode),
          element.lineNumber,
          element.columnNumber
        )
    createAssignmentCallAst(
      lhsAst,
      ternaryNodeAst,
      s"$lhsCode = ${codeOf(ternaryNodeAst.nodes.head)}",
      element.lineNumber,
      element.columnNumber
    )
  end convertParamWithDefault

  private def getParentTypeDecl: NewTypeDecl =
      methodAstParentStack.collectFirst { case n: NewTypeDecl => n }.getOrElse(rootTypeDecl.head)

  protected def astForTSDeclareFunction(func: BabelNodeInfo): Ast =
    val functionNode = createMethodDefinitionNode(func)
    val bindingNode  = newBindingNode("", "", "")
    diffGraph.addEdge(getParentTypeDecl, bindingNode, EdgeTypes.BINDS)
    diffGraph.addEdge(bindingNode, functionNode, EdgeTypes.REF)
    addModifier(functionNode, func.json)
    Ast(functionNode)

  protected def createMethodDefinitionNode(
    func: BabelNodeInfo,
    methodBlockContent: List[Ast] = List.empty
  ): NewMethod =
    val (methodName, methodFullName) = calcMethodNameAndFullName(func)
    val methodNode_ =
        methodNode(func, methodName, func.code, methodFullName, None, parserResult.filename)
    val virtualModifierNode = NewModifier().modifierType(ModifierTypes.VIRTUAL)
    methodAstParentStack.push(methodNode_)

    val thisNode =
        parameterInNode(func, "this", "this", 0, false, EvaluationStrategies.BY_VALUE)
            .dynamicTypeHintFullName(typeHintForThisExpression())
    // A constructor made up for field initialisers has them as its content, and their `this`
    // resolves to its parameter. A signature alone has nothing that reads it.
    if methodBlockContent.nonEmpty then scope.addVariable("this", thisNode, MethodScope)
    val paramJsonArr = if hasKey(func.json, "parameters") then
      func.json("parameters").arr.toSeq
    else if hasKey(func.json, "params") then
      func.json("params").arr.toSeq
    else if func.node == DeclareFunction &&
      hasKey(func.json, "id") &&
      hasKey(func.json("id"), "typeAnnotation") &&
      hasKey(func.json("id")("typeAnnotation"), "typeAnnotation") &&
      hasKey(func.json("id")("typeAnnotation")("typeAnnotation"), "params")
    then
      func.json("id")("typeAnnotation")("typeAnnotation")("params").arr.toSeq
    else
      Seq.empty
    val paramNodes = handleParameters(
      paramJsonArr,
      mutable.ArrayBuffer.empty[Ast],
      createLocals = false
    )

    val methodReturnNode = createMethodReturnNode(func)

    methodAstParentStack.pop()

    val functionTypeAndTypeDeclAst =
        createFunctionTypeAndTypeDeclAst(
          func,
          methodNode_,
          methodAstParentStack.head,
          methodName,
          methodFullName,
          parserResult.filename
        )

    val mAst = if methodBlockContent.isEmpty then
      methodStubAst(
        methodNode_,
        thisNode +: paramNodes,
        methodReturnNode,
        List(virtualModifierNode)
      )
    else
      setArgumentIndices(methodBlockContent)
      val bodyAst = blockAst(NewBlock(), methodBlockContent)
      methodAstWithAnnotations(
        methodNode_,
        (thisNode +: paramNodes).map(Ast(_)),
        bodyAst,
        methodReturnNode,
        annotations = astsForDecorators(func)
      )

    Ast.storeInDiffGraph(mAst, diffGraph)
    Ast.storeInDiffGraph(functionTypeAndTypeDeclAst, diffGraph)
    diffGraph.addEdge(methodAstParentStack.head, methodNode_, EdgeTypes.AST)

    methodNode_
  end createMethodDefinitionNode

  protected def createMethodAstAndNode(
    func: BabelNodeInfo,
    shouldCreateFunctionReference: Boolean = false,
    shouldCreateAssignmentCall: Boolean = false,
    methodBlockContent: List[Ast] = List.empty
  ): MethodAst =
    val (methodName, methodFullName) = calcMethodNameAndFullName(func)
    val methodRefNode_ = if !shouldCreateFunctionReference then
      None
    else Option(methodRefNode(func, methodName, methodFullName, methodFullName))

    val callAst = if shouldCreateAssignmentCall && shouldCreateFunctionReference then
      val idNode  = identifierNode(func, methodName)
      val idLocal = newLocalNode(methodName, methodFullName).order(0)
      diffGraph.addEdge(localAstParentStack.head, idLocal, EdgeTypes.AST)
      scope.addVariable(methodName, idLocal, BlockScope)
      scope.addVariableReference(methodName, idNode)
      val code = s"function $methodName = ${func.code}"
      val assignment = createAssignmentCallAst(
        idNode,
        methodRefNode_.get,
        code,
        func.lineNumber,
        func.columnNumber
      )
      assignment
    else
      Ast()

    val methodNode_ =
        methodNode(func, methodName, func.code, methodFullName, None, parserResult.filename)
    val virtualModifierNode = NewModifier().modifierType(ModifierTypes.VIRTUAL)

    methodAstParentStack.push(methodNode_)

    val bodyJson                  = func.json("body")
    val bodyNodeInfo              = createBabelNodeInfo(bodyJson)
    val blockNode                 = createBlockNode(bodyNodeInfo)
    val additionalBlockStatements = mutable.ArrayBuffer.empty[Ast]

    val capturingRefNode =
        if shouldCreateFunctionReference then
          methodRefNode_
        else
          typeRefIdStack.headOption
    scope.pushNewMethodScope(methodFullName, methodName, blockNode, capturingRefNode)
    localAstParentStack.push(blockNode)

    val thisNode =
        parameterInNode(func, "this", "this", 0, false, EvaluationStrategies.BY_VALUE)
            .dynamicTypeHintFullName(typeHintForThisExpression())
    scope.addVariable("this", thisNode, MethodScope)

    val paramNodes = handleParameters(func.json("params").arr.toSeq, additionalBlockStatements)

    val bodyStmtAsts = func.node match
      case ArrowFunctionExpression =>
          bodyNodeInfo.node match
            case BlockStatement =>
                // when body contains more than one statement, use bodyJson("body")) to avoid double Block node
                astsForDirectives(bodyJson) ++ createBlockStatementAsts(bodyJson("body"))
            case _ =>
                // when body is just one expression like const foo = () => 42, generate a Return node
                val retCode = bodyNodeInfo.code.stripSuffix(";")
                returnAst(
                  returnNode(bodyNodeInfo, retCode),
                  List(astForNodeWithFunctionReference(bodyJson))
                ) :: Nil
      case _ => astsForDirectives(bodyJson) ++ createBlockStatementAsts(bodyJson("body"))
    val methodBlockChildren =
        methodBlockContent ++ additionalBlockStatements.toList ++ bodyStmtAsts
    setArgumentIndices(methodBlockChildren)

    val methodReturnNode = createMethodReturnNode(func)

    localAstParentStack.pop()
    scope.popScope()
    methodAstParentStack.pop()

    val functionTypeAndTypeDeclAst =
        createFunctionTypeAndTypeDeclAst(
          func,
          methodNode_,
          methodAstParentStack.head,
          methodName,
          methodFullName,
          parserResult.filename
        )

    // An arrow function has the `this` of the function it is written in, which the data-flow
    // pass needs to tell apart from a `function` with a `this` of its own.
    val modifiers = func.node match
      case ArrowFunctionExpression =>
          List(virtualModifierNode, NewModifier().modifierType("LAMBDA"))
      case _ => List(virtualModifierNode)

    val mAst =
        methodAstWithAnnotations(
          methodNode_,
          (thisNode +: paramNodes).map(Ast(_)),
          blockAst(blockNode, methodBlockChildren),
          methodReturnNode,
          modifiers,
          astsForDecorators(func)
        )
    Ast.storeInDiffGraph(mAst, diffGraph)
    Ast.storeInDiffGraph(functionTypeAndTypeDeclAst, diffGraph)
    diffGraph.addEdge(methodAstParentStack.head, methodNode_, EdgeTypes.AST)

    methodRefNode_ match
      case Some(ref) if callAst.nodes.isEmpty =>
          MethodAst(Ast(ref), methodNode_, mAst)
      case _ =>
          MethodAst(callAst, methodNode_, mAst)
  end createMethodAstAndNode

  protected def astForFunctionDeclaration(
    func: BabelNodeInfo,
    shouldCreateFunctionReference: Boolean = false,
    shouldCreateAssignmentCall: Boolean = false
  ): Ast =
      createMethodAstAndNode(func, shouldCreateFunctionReference, shouldCreateAssignmentCall).ast
end AstForFunctionsCreator
