package io.appthreat.jssrc2cpg.astcreation

import io.appthreat.jssrc2cpg.datastructures.{BlockScope, MethodScope, ScopeType}
import io.appthreat.jssrc2cpg.parser.BabelNodeInfo
import io.appthreat.jssrc2cpg.parser.BabelAst.*
import io.appthreat.jssrc2cpg.passes.Defines
import io.appthreat.x2cpg.{Ast, ValidationMode}
import io.appthreat.x2cpg.datastructures.Stack.*
import io.appthreat.x2cpg.utils.NodeBuilders.{newDependencyNode, newLocalNode}
import io.shiftleft.codepropertygraph.generated.nodes.{
    NewCall,
    NewIdentifier,
    NewImport,
    NewTypeDecl
}
import io.shiftleft.codepropertygraph.generated.{DispatchTypes, EdgeTypes}
import ujson.Value

import scala.util.Try

trait AstForDeclarationsCreator(implicit withSchemaValidation: ValidationMode):
  this: AstCreator =>

  private val DefaultsKey    = "default"
  private val ExportKeyword  = "exports"
  private val RequireKeyword = "require"
  private val ImportKeyword  = "import"

  private def hasName(json: Value): Boolean = hasKey(json, "id") && !json("id").isNull

  protected def codeForBabelNodeInfo(obj: BabelNodeInfo): Seq[String] =
    val codes = obj.node match
      case Identifier                               => Seq(obj.code)
      case NumericLiteral                           => Seq(obj.code)
      case StringLiteral                            => Seq(obj.code)
      case AssignmentExpression                     => Seq(code(obj.json("left")))
      case ClassDeclaration                         => Seq(code(obj.json("id")))
      case TSTypeAliasDeclaration                   => Seq(code(obj.json("id")))
      case TSInterfaceDeclaration                   => Seq(code(obj.json("id")))
      case TSEnumDeclaration                        => Seq(code(obj.json("id")))
      case TSModuleDeclaration                      => Seq(code(obj.json("id")))
      case TSDeclareFunction if hasName(obj.json)   => Seq(obj.json("id")("name").str)
      case FunctionDeclaration if hasName(obj.json) => Seq(obj.json("id")("name").str)
      case FunctionExpression if hasName(obj.json)  => Seq(obj.json("id")("name").str)
      case ClassExpression if hasName(obj.json)     => Seq(obj.json("id")("name").str)
      case VariableDeclarator if hasName(obj.json) =>
          createBabelNodeInfo(obj.json("id")).node match
            case ArrayPattern =>
                obj.json("id")("elements").arr.toSeq.map(createBabelNodeInfo).map(_.code)
            case ObjectPattern =>
                obj.json("id")("properties").arr.toSeq.flatMap(p =>
                    codeForBabelNodeInfo(createBabelNodeInfo(p))
                )
            case _ =>
                Seq(obj.json("id")("name").str)
      case VariableDeclarator => Seq(code(obj.json("id")))
      case MemberExpression   => Seq(code(obj.json("property")))
      case ObjectProperty     => Seq(code(obj.json("key")))
      case ObjectExpression =>
          obj.json("properties").arr.toSeq.flatMap(d =>
              codeForBabelNodeInfo(createBabelNodeInfo(d))
          )
      case VariableDeclaration =>
          obj.json("declarations").arr.toSeq.flatMap(d =>
              codeForBabelNodeInfo(createBabelNodeInfo(d))
          )
      case _ => Seq.empty
    codes.map(_.replace("...", ""))
  end codeForBabelNodeInfo

  private def createExportCallAst(
    name: String,
    exportName: String,
    declaration: BabelNodeInfo
  ): Ast =
    val exportCallAst = if name == DefaultsKey then
      createIndexAccessCallAst(
        identifierNode(declaration, exportName),
        literalNode(declaration, s"\"$DefaultsKey\"", Option(Defines.String)),
        declaration.lineNumber,
        declaration.columnNumber
      )
    else
      createFieldAccessCallAst(
        identifierNode(declaration, exportName),
        createFieldIdentifierNode(name, declaration.lineNumber, declaration.columnNumber),
        declaration.lineNumber,
        declaration.columnNumber
      )
    exportCallAst
  end createExportCallAst

  private def createExportAssignmentCallAst(
    name: String,
    exportCallAst: Ast,
    declaration: BabelNodeInfo,
    from: Option[String],
    exportedType: String = Defines.Any
  ): Ast =
      from match
        case Some(value) =>
            val call = createFieldAccessCallAst(
              identifierNode(declaration, value, Seq.empty),
              createFieldIdentifierNode(name, declaration.lineNumber, declaration.columnNumber),
              declaration.lineNumber,
              declaration.columnNumber
            )
            createAssignmentCallAst(
              exportCallAst,
              call,
              s"${codeOf(exportCallAst.nodes.head)} = ${codeOf(call.nodes.head)}",
              declaration.lineNumber,
              declaration.columnNumber
            )
        case None =>
            val assignment = createAssignmentCallAst(
              exportCallAst,
              Ast(identifierNode(declaration, name).typeFullName(exportedType)),
              s"${codeOf(exportCallAst.nodes.head)} = $name",
              declaration.lineNumber,
              declaration.columnNumber
            )
            if exportedType != Defines.Any then
              (assignment.root.toList ++ exportCallAst.root.toList).foreach {
                  case c: NewCall if c.typeFullName == Defines.Any => c.typeFullName(exportedType)
                  case _                                           =>
              }
            assignment

  private def extractDeclarationsFromExportDecl(
    declaration: BabelNodeInfo,
    key: String
  ): Option[(Ast, Seq[String])] =
      safeObj(declaration.json, key)
          .map { d =>
            val nodeInfo    = createBabelNodeInfo(d)
            val ast         = astForNodeWithFunctionReferenceAndCall(d)
            val defaultName = codeForNodes(ast.nodes.toSeq)
            val codes       = codeForBabelNodeInfo(nodeInfo)
            val names       = if codes.isEmpty then defaultName.toSeq else codes
            (ast, names)
          }

  private def extractExportFromNameFromExportDecl(declaration: BabelNodeInfo): String =
      safeObj(declaration.json, "source")
          .map(d => s"_${stripQuotes(code(d))}")
          .getOrElse(ExportKeyword)

  private def cleanImportName(name: String): String = if name.contains("/") then
    val stripped = name.stripSuffix("/")
    stripped.substring(stripped.lastIndexOf("/") + 1)
  else name

  private def createAstForFrom(fromName: String, declaration: BabelNodeInfo): Ast =
      if fromName == ExportKeyword then
        Ast()
      else
        val strippedCode = cleanImportName(fromName).stripPrefix("_")
        val id           = identifierNode(declaration, s"_$strippedCode")
        val localNode    = newLocalNode(id.code, Defines.Any).order(0)
        scope.addVariable(id.code, localNode, BlockScope)
        scope.addVariableReference(id.code, id)
        diffGraph.addEdge(localAstParentStack.head, localNode, EdgeTypes.AST)

        val sourceCallArgNode =
            literalNode(declaration, s"\"${fromName.stripPrefix("_")}\"", None)
        val sourceCall =
            callNode(
              declaration,
              s"$RequireKeyword(${sourceCallArgNode.code})",
              RequireKeyword,
              DispatchTypes.STATIC_DISPATCH
            )
        val sourceAst =
            callAst(sourceCall, List(Ast(sourceCallArgNode)))
        val assignmentCallAst = createAssignmentCallAst(
          Ast(id),
          sourceAst,
          s"var ${codeOf(id)} = ${codeOf(sourceAst.nodes.head)}",
          declaration.lineNumber,
          declaration.columnNumber
        )
        assignmentCallAst

  protected def astsForDecorators(elem: BabelNodeInfo): Seq[Ast] =
      if hasKey(elem.json, "decorators") && !elem.json("decorators").isNull then
        elem.json("decorators").arr.toList.map(d => astForDecorator(createBabelNodeInfo(d)))
      else Seq.empty

  private def namesForDecoratorExpression(code: String): (String, String) =
    val dotLastIndex = code.lastIndexOf(".")
    if dotLastIndex != -1 then
      (code.substring(dotLastIndex + 1), code)
    else
      (code, code)

  private def astForDecorator(decorator: BabelNodeInfo): Ast =
    val exprNode = createBabelNodeInfo(decorator.json("expression"))
    exprNode.node match
      case Identifier | MemberExpression =>
          val (name, fullName) = namesForDecoratorExpression(code(exprNode.json))
          annotationAst(annotationNode(decorator, decorator.code, name, fullName), List.empty)
      case CallExpression =>
          val (name, fullName) = namesForDecoratorExpression(code(exprNode.json("callee")))
          val node             = annotationNode(decorator, decorator.code, name, fullName)
          val assignmentAsts = exprNode.json("arguments").arr.toList.map { arg =>
              createBabelNodeInfo(arg).node match
                case AssignmentExpression =>
                    annotationAssignmentAst(
                      code(arg("left")),
                      code(arg),
                      astForNodeWithFunctionReference(arg("right"))
                    )
                case _ =>
                    annotationAssignmentAst(
                      "value",
                      code(arg),
                      astForNodeWithFunctionReference(arg)
                    )
          }
          annotationAst(node, assignmentAsts)
      case _ => Ast()
    end match
  end astForDecorator

  protected def astForExportNamedDeclaration(declaration: BabelNodeInfo): Ast =
    val specifiers = declaration
        .json("specifiers")
        .arr
        .toList
        .map { spec =>
            if createBabelNodeInfo(spec).node == ExportNamespaceSpecifier then
              val exported = createBabelNodeInfo(spec("exported"))
              (None, Option(exported))
            else
              val exported = createBabelNodeInfo(spec("exported"))
              val local = if hasKey(spec, "local") then
                createBabelNodeInfo(spec("local"))
              else
                exported
              (Option(local), Option(exported))
        }

    val exportName      = extractExportFromNameFromExportDecl(declaration)
    val fromAst         = createAstForFrom(exportName, declaration)
    val declAstAndNames = extractDeclarationsFromExportDecl(declaration, "declaration")
    val declAsts = declAstAndNames.toList.flatMap { case (ast, names) =>
        ast +: names.map { name =>
          if exportName != ExportKeyword then
            diffGraph.addNode(newDependencyNode(
              name,
              exportName.stripPrefix("_"),
              RequireKeyword
            ))
          val exportCallAst = createExportCallAst(name, exportName, declaration)
          createExportAssignmentCallAst(name, exportCallAst, declaration, None)
        }
    }

    val specifierAsts = specifiers.map {
        case (Some(name), Some(alias)) =>
            val strippedCode  = cleanImportName(exportName).stripPrefix("_")
            val exportCallAst = createExportCallAst(alias.code, ExportKeyword, declaration)
            if exportName != ExportKeyword then
              diffGraph.addNode(newDependencyNode(
                alias.code,
                exportName.stripPrefix("_"),
                RequireKeyword
              ))
              createExportAssignmentCallAst(
                name.code,
                exportCallAst,
                declaration,
                Option(s"_$strippedCode")
              )
            else
              createExportAssignmentCallAst(name.code, exportCallAst, declaration, None)
        case (None, Some(alias)) =>
            diffGraph.addNode(newDependencyNode(
              alias.code,
              exportName.stripPrefix("_"),
              RequireKeyword
            ))
            val exportCallAst = createExportCallAst(alias.code, ExportKeyword, declaration)
            createExportAssignmentCallAst(exportName, exportCallAst, declaration, None)
        case _ => Ast()
    }

    val asts = fromAst +: (specifierAsts ++ declAsts)
    setArgumentIndices(asts)
    blockAst(createBlockNode(declaration), asts)
  end astForExportNamedDeclaration

  protected def astForExportAssignment(assignment: BabelNodeInfo): Ast =
    val expressionAstWithNames = extractDeclarationsFromExportDecl(assignment, "expression")
    val declAsts = expressionAstWithNames.toList.flatMap { case (ast, names) =>
        ast +: names.map { name =>
          val exportCallAst = createExportCallAst(name, ExportKeyword, assignment)
          createExportAssignmentCallAst(name, exportCallAst, assignment, None)
        }
    }

    setArgumentIndices(declAsts)
    blockAst(createBlockNode(assignment), declAsts)

  protected def astForExportDefaultDeclaration(declaration: BabelNodeInfo): Ast =
    val exportName      = extractExportFromNameFromExportDecl(declaration)
    val declAstAndNames = extractDeclarationsFromExportDecl(declaration, "declaration")
    // `export default value`: the exports hold what the checker typed the value with (a function
    // or class declaration is typed by its return or construct signature, not as a value)
    val exportedType = safeObj(declaration.json, "declaration").map(d => createBabelNodeInfo(d))
        .filter(isExpressionNode).map(spanTypeOrAny).getOrElse(Defines.Any)
    val declAsts = declAstAndNames.toList.flatMap { case (ast, names) =>
        ast +: names.map { name =>
          val exportCallAst = createExportCallAst(DefaultsKey, exportName, declaration)
          createExportAssignmentCallAst(name, exportCallAst, declaration, None, exportedType)
        }
    }
    setArgumentIndices(declAsts)
    blockAst(createBlockNode(declaration), declAsts)

  protected def astForExportAllDeclaration(declaration: BabelNodeInfo): Ast =
    val exportName = extractExportFromNameFromExportDecl(declaration)
    val depGroupId = stripQuotes(code(declaration.json("source")))
    val name       = cleanImportName(depGroupId)
    if exportName != ExportKeyword then
      diffGraph.addNode(newDependencyNode(name, depGroupId, RequireKeyword))

    val fromCallAst   = createAstForFrom(exportName, declaration)
    val exportCallAst = createExportCallAst(name, ExportKeyword, declaration)
    val assignmentCallAst =
        createExportAssignmentCallAst(s"_$name", exportCallAst, declaration, None)

    val childrenAsts = List(fromCallAst, assignmentCallAst)
    setArgumentIndices(childrenAsts)
    blockAst(createBlockNode(declaration), childrenAsts)

  protected def astForVariableDeclaration(declaration: BabelNodeInfo): Ast =
    val kind = declaration.json("kind").str
    val scopeType = if kind == "let" then
      BlockScope
    else
      MethodScope
    val declAsts = declaration.json("declarations").arr.toList.map(astForVariableDeclarator(
      _,
      scopeType,
      kind
    ))
    declAsts match
      case Nil         => Ast()
      case head :: Nil => head
      case _           => blockAst(createBlockNode(declaration), declAsts)

  private def isRequireCall(node: ujson.Obj): Boolean =
      node.value.get("type").flatMap(_.strOpt).contains("CallExpression") &&
          node.value.get("callee").flatMap(_.objOpt).exists(callee =>
              callee.get("type").flatMap(_.strOpt).contains("Identifier") &&
                  callee.get("name").flatMap(_.strOpt).contains(RequireKeyword)
          )

  private def requireCallStartingAt(node: Value, position: Int): Option[ujson.Obj] =
      node match
        case obj: ujson.Obj if pos(obj).contains(position) =>
            if isRequireCall(obj) then Some(obj)
            else obj.value.valuesIterator.flatMap(requireCallStartingAt(_, position)).nextOption()
        case arr: ujson.Arr =>
            arr.value.iterator.flatMap(requireCallStartingAt(_, position)).nextOption()
        case _ => None

  private def requireSpecifier(init: Value): Option[String] =
      pos(init)
          .flatMap(requireCallStartingAt(init, _))
          .flatMap(_.value.get("arguments").flatMap(_.arrOpt).flatMap(_.headOption))
          .flatMap { argument =>
              createBabelNodeInfo(argument).node match
                case StringLiteral => argument("value").strOpt
                case TemplateLiteral if argument("expressions").arr.isEmpty =>
                    argument("quasis").arr.headOption.flatMap(_("value")("cooked").strOpt)
                case _ => None
          }

  private def handleRequireCallForDependencies(
    declarator: BabelNodeInfo,
    lhs: Value,
    rhs: Value,
    call: Option[NewCall]
  ): Unit =
      requireSpecifier(rhs).foreach { groupId =>
        val nodeInfo = createBabelNodeInfo(lhs)
        val names = nodeInfo.node match
          case ArrayPattern  => nodeInfo.json("elements").arr.toList.map(code)
          case ObjectPattern => nodeInfo.json("properties").arr.toList.map(code)
          case _             => List(code(lhs))
        names.foreach { name =>
          val _dependencyNode = newDependencyNode(name, groupId, RequireKeyword)
          diffGraph.addNode(_dependencyNode)
          val importNode = createImportNodeAndAttachToCall(declarator, groupId, name, call)
          diffGraph.addEdge(importNode, _dependencyNode, EdgeTypes.IMPORTS)
        }
      }
  end handleRequireCallForDependencies

  private def astForVariableDeclarator(
    declarator: Value,
    scopeType: ScopeType,
    kind: String
  ): Ast =
    val idNodeInfo     = createBabelNodeInfo(declarator("id"))
    val declNodeInfo   = createBabelNodeInfo(declarator)
    val initNodeInfo   = Try(createBabelNodeInfo(declarator("init"))).toOption
    val declaratorCode = s"$kind ${code(declarator)}"
    val typeFullName   = typeFor(declNodeInfo)

    // Check for inline ObjectTypeAnnotation/TSTypeLiteral
    val actualTypeFullName =
        if hasKey(idNodeInfo.json, "typeAnnotation") && hasKey(
            idNodeInfo.json("typeAnnotation"),
            "typeAnnotation"
          )
        then
          val innerType = createBabelNodeInfo(idNodeInfo.json("typeAnnotation")("typeAnnotation"))
          innerType.node match
            case ObjectTypeAnnotation | TSTypeLiteral =>
                val idName = idNodeInfo.node match
                  case Identifier => idNodeInfo.json("name").str
                  case _          => idNodeInfo.code
                val typeDecl = astForTypeAlias(innerType, Option(idName))
                Ast.storeInDiffGraph(typeDecl, diffGraph)
                typeDecl.root.collect { case t: NewTypeDecl => t.fullName }.getOrElse(typeFullName)
            case _ => typeFullName
        else
          typeFullName

    val idName = idNodeInfo.node match
      case Identifier => idNodeInfo.json("name").str
      case _          => idNodeInfo.code
    val localNode = newLocalNode(idName, actualTypeFullName).order(0)
    scope.addVariable(idName, localNode, scopeType)
    diffGraph.addEdge(localAstParentStack.head, localNode, EdgeTypes.AST)

    if initNodeInfo.isEmpty then
      Ast()
    else
      val sourceAst = initNodeInfo.get match
        case requireCall if requireCall.code.startsWith(s"$RequireKeyword(") =>
            val call = astForNodeWithFunctionReference(requireCall.json)
            handleRequireCallForDependencies(
              createBabelNodeInfo(declarator),
              idNodeInfo.json,
              initNodeInfo.get.json,
              call.root.map(_.asInstanceOf[NewCall])
            )
            call
        case initExpr =>
            astForNodeWithFunctionReference(initExpr.json)
      val nodeInfo = createBabelNodeInfo(idNodeInfo.json)
      nodeInfo.node match
        case ObjectPattern | ArrayPattern =>
            astForDeconstruction(nodeInfo, sourceAst, declaratorCode)
        case _ =>
            val destAst = idNodeInfo.node match
              case Identifier => astForIdentifier(idNodeInfo, Option(actualTypeFullName))
              case _          => astForNode(idNodeInfo.json)

            val assignmentCallAst =
                createAssignmentCallAst(
                  destAst,
                  sourceAst,
                  declaratorCode,
                  line = line(declarator),
                  column = column(declarator)
                )
            if hasTypeSpans && actualTypeFullName != Defines.Any then
              assignmentCallAst.root.foreach {
                  case c: NewCall if c.typeFullName == Defines.Any =>
                      c.typeFullName(actualTypeFullName)
                  case _ =>
              }
            assignmentCallAst
      end match
    end if
  end astForVariableDeclarator

  protected def astForTSImportEqualsDeclaration(impDecl: BabelNodeInfo): Ast =
    val name          = impDecl.json("id")("name").str
    val referenceNode = createBabelNodeInfo(impDecl.json("moduleReference"))
    val referenceName = referenceNode.node match
      case TSExternalModuleReference => referenceNode.json("expression")("value").str
      case _                         => referenceNode.code
    val _dependencyNode = newDependencyNode(name, referenceName, ImportKeyword)
    diffGraph.addNode(_dependencyNode)
    val assignment =
        astForRequireCallFromImport(name, None, referenceName, isImportN = false, impDecl)
    val call = assignment.nodes.collectFirst { case x: NewCall if x.name == "require" => x }
    val importNode =
        createImportNodeAndAttachToCall(impDecl, referenceName, name, call)
    diffGraph.addEdge(importNode, _dependencyNode, EdgeTypes.IMPORTS)
    assignment

  private def astForRequireCallFromImport(
    name: String,
    alias: Option[String],
    from: String,
    isImportN: Boolean,
    nodeInfo: BabelNodeInfo,
    importedType: String = Defines.Any
  ): Ast =
    val destName  = alias.getOrElse(name)
    val destNode  = identifierNode(nodeInfo, destName).typeFullName(importedType)
    val localNode = newLocalNode(destName, importedType).order(0)
    scope.addVariable(destName, localNode, BlockScope)
    scope.addVariableReference(destName, destNode)
    diffGraph.addEdge(localAstParentStack.head, localNode, EdgeTypes.AST)

    val destAst           = Ast(destNode)
    val sourceCallArgNode = literalNode(nodeInfo, s"\"$from\"", None)
    val sourceCall =
        callNode(
          nodeInfo,
          s"$RequireKeyword(${sourceCallArgNode.code})",
          RequireKeyword,
          DispatchTypes.DYNAMIC_DISPATCH
        )

    val receiverNode = identifierNode(nodeInfo, RequireKeyword)
    val thisNode =
        identifierNode(nodeInfo, "this").dynamicTypeHintFullName(typeHintForThisExpression())
    scope.addVariableReference(thisNode.name, thisNode)
    val cAst = callAst(
      sourceCall,
      List(Ast(sourceCallArgNode)),
      receiver = Option(Ast(receiverNode)),
      base = Option(Ast(thisNode))
    )
    val sourceAst = if isImportN then
      val fieldAccessCall = createFieldAccessCallAst(
        cAst,
        createFieldIdentifierNode(name, nodeInfo.lineNumber, nodeInfo.columnNumber),
        nodeInfo.lineNumber,
        nodeInfo.columnNumber
      )
      fieldAccessCall
    else
      cAst
    val assigmentCallAst =
        createAssignmentCallAst(
          destAst,
          sourceAst,
          s"var ${codeOf(destAst.nodes.head)} = ${codeOf(sourceAst.nodes.head)}",
          nodeInfo.lineNumber,
          nodeInfo.columnNumber
        )
    assigmentCallAst
  end astForRequireCallFromImport

  /** Creates IMPORT nodes for an ESM `import` declaration.
    *
    * The `importedEntity` is `"<package>:<name>"` for imports with specifiers (default, named and
    * namespace alike, e.g. `import Vue from 'vue'` → `"vue:Vue"`, `import { useRoute } from
    * 'vue-router'` → `"vue-router:useRoute"`, `import * as Vue from 'vue'` → `"vue:Vue"`), and the
    * '''bare specifier''' for side-effect-only imports with no specifiers (`import 'vue'` →
    * `"vue"`). `require(...)` imports (see `passes.ImportsPass`) always use the bare specifier;
    * consumers must handle both shapes (see `XImportResolverPass.optionalResolveImport`).
    */
  protected def astForImportDeclaration(impDecl: BabelNodeInfo): Ast =
    val source     = impDecl.json("source")("value").str
    val specifiers = impDecl.json("specifiers").arr

    if specifiers.isEmpty then
      val _dependencyNode = newDependencyNode(source, source, ImportKeyword)
      diffGraph.addNode(_dependencyNode)
      val assignment =
          astForRequireCallFromImport(source, None, source, isImportN = false, impDecl)
      val call       = assignment.nodes.collectFirst { case x: NewCall if x.name == "require" => x }
      val importNode = createImportNodeAndAttachToCall(impDecl, source, source, call)
      diffGraph.addEdge(importNode, _dependencyNode, EdgeTypes.IMPORTS)
      assignment
    else
      val specs = impDecl.json("specifiers").arr.toList
      val requireCalls = specs.map { importSpecifier =>
        val isImportN = createBabelNodeInfo(importSpecifier).node match
          case ImportSpecifier => true
          case _               => false
        val name             = importSpecifier("local")("name").str
        val (alias, reqName) = reqNameFromImportSpecifier(importSpecifier, name)
        val assignment = astForRequireCallFromImport(
          reqName,
          alias,
          source,
          isImportN = isImportN,
          impDecl,
          spanTypeOrAny(createBabelNodeInfo(importSpecifier))
        )
        val importedName = importSpecifier("local")("name").str
        val call =
            assignment.nodes.collectFirst { case x: NewCall if x.name == "require" => x }
        val importNode = createImportNodeAndAttachToCall(
          impDecl,
          s"$source:$reqName",
          importedName,
          call
        )
        val _dependencyNode = newDependencyNode(importedName, source, ImportKeyword)
        diffGraph.addEdge(importNode, _dependencyNode, EdgeTypes.IMPORTS)
        diffGraph.addNode(_dependencyNode)
        assignment
      }
      if requireCalls.isEmpty then
        Ast()
      else if requireCalls.sizeIs == 1 then
        requireCalls.head
      else
        blockAst(createBlockNode(impDecl), requireCalls)
    end if
  end astForImportDeclaration

  private def reqNameFromImportSpecifier(importSpecifier: Value, name: String) =
      if hasKey(importSpecifier, "imported") then
        (Option(name), importSpecifier("imported")("name").str)
      else
        (None, name)

  private def createImportNodeAndAttachToCall(
    impDecl: BabelNodeInfo,
    importedEntity: String,
    importedAs: String,
    call: Option[NewCall]
  ): NewImport =
      createImportNodeAndAttachToCall(
        impDecl.code.stripSuffix(";"),
        importedEntity,
        importedAs,
        call
      )

  private def createImportNodeAndAttachToCall(
    code: String,
    importedEntity: String,
    importedAs: String,
    call: Option[NewCall]
  ): NewImport =
    val impNode = NewImport()
        .code(code)
        .importedEntity(importedEntity)
        .importedAs(importedAs)
        .lineNumber(call.flatMap(_.lineNumber))
        .columnNumber(call.flatMap(_.lineNumber))
    call.foreach { c => diffGraph.addEdge(c, impNode, EdgeTypes.IS_CALL_FOR_IMPORT) }
    impNode

  private def convertDestructingObjectElement(
    element: BabelNodeInfo,
    key: BabelNodeInfo,
    localTmpName: String
  ): Ast =
    val valueAst = astForNode(element.json)

    val localNode = newLocalNode(element.code, spanTypeOrAny(element)).order(0)
    diffGraph.addEdge(localAstParentStack.head, localNode, EdgeTypes.AST)
    scope.addVariable(element.code, localNode, MethodScope)

    val fieldAccessTmpNode = tmpReference(element, localTmpName)
    val keyNode            = createFieldIdentifierNode(key.code, key.lineNumber, key.columnNumber)
    val accessAst = createFieldAccessCallAst(
      fieldAccessTmpNode,
      keyNode,
      element.lineNumber,
      element.columnNumber
    )
    createAssignmentCallAst(
      valueAst,
      accessAst,
      s"${codeOf(valueAst.nodes.head)} = ${codeOf(accessAst.nodes.head)}",
      element.lineNumber,
      element.columnNumber
    )
  end convertDestructingObjectElement

  private def convertDestructingArrayElement(
    element: BabelNodeInfo,
    index: Int,
    localTmpName: String
  ): Ast =
    val valueAst = astForNode(element.json)

    val localNode = newLocalNode(element.code, spanTypeOrAny(element)).order(0)
    diffGraph.addEdge(localAstParentStack.head, localNode, EdgeTypes.AST)
    scope.addVariable(element.code, localNode, MethodScope)

    val fieldAccessTmpNode = tmpReference(element, localTmpName)
    val keyNode            = literalNode(element, index.toString, Option(Defines.Number))
    val accessAst = createIndexAccessCallAst(
      fieldAccessTmpNode,
      keyNode,
      element.lineNumber,
      element.columnNumber
    )
    createAssignmentCallAst(
      valueAst,
      accessAst,
      s"${codeOf(valueAst.nodes.head)} = ${codeOf(accessAst.nodes.head)}",
      element.lineNumber,
      element.columnNumber
    )
  end convertDestructingArrayElement

  protected def convertDestructingArrayElementWithDefault(
    element: BabelNodeInfo,
    index: Int,
    localTmpName: String
  ): Ast =
    val rhsElement = element.json("right")
    val rhsAst     = astForNodeWithFunctionReference(rhsElement)

    val lhsElement = element.json("left")
    val nodeInfo   = createBabelNodeInfo(lhsElement)
    val lhsAst = nodeInfo.node match
      case ObjectPattern | ArrayPattern =>
          val sourceAst =
              astForNodeWithFunctionReference(createBabelNodeInfo(rhsElement).json)
          astForDeconstruction(nodeInfo, sourceAst, element.code)
      case _ => astForNodeWithFunctionReference(lhsElement)

    val testAst =
      val fieldAccessTmpNode = tmpReference(element, localTmpName)
      val keyNode            = literalNode(element, index.toString, Option(Defines.Number))
      val accessAst =
          createIndexAccessCallAst(
            fieldAccessTmpNode,
            keyNode,
            element.lineNumber,
            element.columnNumber
          )
      val voidCallNode = createVoidCallNode(element.lineNumber, element.columnNumber)
      createEqualsCallAst(
        accessAst,
        Ast(voidCallNode),
        element.lineNumber,
        element.columnNumber
      )
    val falseAst =
      val fieldAccessTmpNode = tmpReference(element, localTmpName)
      val keyNode            = literalNode(element, index.toString, Option(Defines.Number))
      createIndexAccessCallAst(
        fieldAccessTmpNode,
        keyNode,
        element.lineNumber,
        element.columnNumber
      )
    val ternaryNodeAst =
        createTernaryCallAst(
          testAst,
          rhsAst,
          falseAst,
          element.lineNumber,
          element.columnNumber
        )
    createAssignmentCallAst(
      lhsAst,
      ternaryNodeAst,
      s"${codeOf(lhsAst.nodes.head)} = ${codeOf(ternaryNodeAst.nodes.head)}",
      element.lineNumber,
      element.columnNumber
    )
  end convertDestructingArrayElementWithDefault

  private def convertDestructingObjectElementWithDefault(
    element: BabelNodeInfo,
    key: BabelNodeInfo,
    localTmpName: String
  ): Ast =
    val rhsElement = element.json("right")
    val rhsAst     = astForNodeWithFunctionReference(rhsElement)

    val lhsElement = element.json("left")
    val nodeInfo   = createBabelNodeInfo(lhsElement)
    val lhsAst = nodeInfo.node match
      case ObjectPattern | ArrayPattern =>
          val sourceAst =
              astForNodeWithFunctionReference(createBabelNodeInfo(rhsElement).json)
          astForDeconstruction(nodeInfo, sourceAst, element.code)
      case _ => astForNodeWithFunctionReference(lhsElement)

    val testAst =
      val fieldAccessTmpNode = tmpReference(element, localTmpName)
      val keyNode            = createFieldIdentifierNode(key.code, key.lineNumber, key.columnNumber)
      val accessAst =
          createFieldAccessCallAst(
            fieldAccessTmpNode,
            keyNode,
            element.lineNumber,
            element.columnNumber
          )
      val voidCallNode = createVoidCallNode(element.lineNumber, element.columnNumber)
      createEqualsCallAst(
        accessAst,
        Ast(voidCallNode),
        element.lineNumber,
        element.columnNumber
      )
    val falseAst =
      val fieldAccessTmpNode = tmpReference(element, localTmpName)
      val keyNode            = createFieldIdentifierNode(key.code, key.lineNumber, key.columnNumber)
      createFieldAccessCallAst(
        fieldAccessTmpNode,
        keyNode,
        element.lineNumber,
        element.columnNumber
      )
    val ternaryNodeAst =
        createTernaryCallAst(
          testAst,
          rhsAst,
          falseAst,
          element.lineNumber,
          element.columnNumber
        )
    createAssignmentCallAst(
      lhsAst,
      ternaryNodeAst,
      s"${codeOf(lhsAst.nodes.head)} = ${codeOf(ternaryNodeAst.nodes.head)}",
      element.lineNumber,
      element.columnNumber
    )
  end convertDestructingObjectElementWithDefault

  private def createParamAst(pattern: BabelNodeInfo, keyName: String, sourceAst: Ast): Ast =
    val testAst =
      val lhsNode = identifierNode(pattern, keyName)
      scope.addVariableReference(keyName, lhsNode)
      val rhsNode =
          callNode(pattern, "void 0", "<operator>.void", DispatchTypes.STATIC_DISPATCH)
      createEqualsCallAst(
        Ast(lhsNode),
        Ast(rhsNode),
        pattern.lineNumber,
        pattern.columnNumber
      )

    val falseNode =
      val initNode = identifierNode(pattern, keyName)
      scope.addVariableReference(keyName, initNode)
      initNode
    createTernaryCallAst(
      testAst,
      sourceAst,
      Ast(falseNode),
      pattern.lineNumber,
      pattern.columnNumber
    )
  end createParamAst

  /** A destructuring target that is neither a name nor a default: a member (`{ a: this.h } = x`
    * writes `this.h`) or a nested pattern (`{ a: { b } } = x`), assigned its part of the source.
    * Emitted as a bare expression, the target's write was lost.
    */
  private def convertDestructingTarget(target: BabelNodeInfo, part: Ast, code: String): Ast =
      target.node match
        case ObjectPattern | ArrayPattern => astForDeconstruction(target, part, code)
        case _ =>
            val lhsAst = astForNode(target.json)
            createAssignmentCallAst(
              lhsAst,
              part,
              s"${codeOf(lhsAst.nodes.head)} = ${codeOf(part.nodes.head)}",
              target.lineNumber,
              target.columnNumber
            )

  private def tmpReference(node: BabelNodeInfo, localTmpName: String): NewIdentifier =
    val tmp = identifierNode(node, localTmpName)
    scope.addVariableReference(localTmpName, tmp)
    tmp

  protected def astForDeconstruction(
    pattern: BabelNodeInfo,
    sourceAst: Ast,
    code: String,
    paramName: Option[String] = None
  ): Ast =
    val localTmpName = generateUnusedVariableName(usedVariableNames, "_tmp")

    val blockNode = createBlockNode(pattern, Option(code))
    scope.pushNewBlockScope(blockNode)
    localAstParentStack.push(blockNode)

    val localNode = newTmpLocal(localTmpName, pattern).order(0)
    val tmpNode   = tmpIdentifierNode(pattern, localTmpName)
    diffGraph.addEdge(localAstParentStack.head, localNode, EdgeTypes.AST)
    scope.addVariable(localTmpName, localNode, BlockScope)
    scope.addVariableReference(localTmpName, tmpNode)

    val rhsAssignmentAst =
        paramName.map(createParamAst(pattern, _, sourceAst)).getOrElse(sourceAst)
    val assignmentTmpCallAst =
        createAssignmentCallAst(
          Ast(tmpNode),
          rhsAssignmentAst,
          s"$localTmpName = ${codeOf(rhsAssignmentAst.nodes.head)}",
          pattern.lineNumber,
          pattern.columnNumber
        )

    val subTreeAsts = pattern.node match
      case ObjectPattern =>
          pattern.json("properties").arr.toList.map { element =>
            val nodeInfo = createBabelNodeInfo(element)
            nodeInfo.node match
              case RestElement =>
                  val arg1Ast = Ast(tmpReference(nodeInfo, localTmpName))
                  astForSpreadOrRestElement(nodeInfo, Option(arg1Ast))
              case _ =>
                  val nodeInfo = createBabelNodeInfo(element("value"))
                  nodeInfo.node match
                    case Identifier =>
                        convertDestructingObjectElement(
                          nodeInfo,
                          createBabelNodeInfo(element("key")),
                          localTmpName
                        )
                    case AssignmentPattern =>
                        convertDestructingObjectElementWithDefault(
                          nodeInfo,
                          createBabelNodeInfo(element("key")),
                          localTmpName
                        )
                    case _ =>
                        val key = createBabelNodeInfo(element("key"))
                        convertDestructingTarget(
                          nodeInfo,
                          createFieldAccessCallAst(
                            tmpReference(nodeInfo, localTmpName),
                            createFieldIdentifierNode(key.code, key.lineNumber, key.columnNumber),
                            nodeInfo.lineNumber,
                            nodeInfo.columnNumber
                          ),
                          code
                        )
                  end match
            end match
          }
      case ArrayPattern =>
          pattern.json("elements").arr.toList.zipWithIndex.map {
              case (element, index) if !element.isNull =>
                  val nodeInfo = createBabelNodeInfo(element)
                  nodeInfo.node match
                    case RestElement =>
                        val fieldAccessTmpNode = tmpReference(nodeInfo, localTmpName)
                        val keyNode =
                            literalNode(nodeInfo, index.toString, Option(Defines.Number))
                        val accessAst =
                            createIndexAccessCallAst(
                              fieldAccessTmpNode,
                              keyNode,
                              nodeInfo.lineNumber,
                              nodeInfo.columnNumber
                            )
                        astForSpreadOrRestElement(nodeInfo, Option(accessAst))
                    case Identifier =>
                        convertDestructingArrayElement(nodeInfo, index, localTmpName)
                    case AssignmentPattern =>
                        convertDestructingArrayElementWithDefault(
                          nodeInfo,
                          index,
                          localTmpName
                        )
                    case _ =>
                        convertDestructingTarget(
                          nodeInfo,
                          createIndexAccessCallAst(
                            tmpReference(nodeInfo, localTmpName),
                            literalNode(nodeInfo, index.toString, Option(Defines.Number)),
                            nodeInfo.lineNumber,
                            nodeInfo.columnNumber
                          ),
                          code
                        )
                  end match
              case _ => Ast()
          }
      case _ =>
          List(convertDestructingObjectElement(pattern, pattern, localTmpName))

    val returnTmpNode = tmpReference(pattern, localTmpName)
    scope.popScope()
    localAstParentStack.pop()

    val blockChildren = assignmentTmpCallAst +: subTreeAsts :+ Ast(returnTmpNode)
    setArgumentIndices(blockChildren)
    blockAst(blockNode, blockChildren)
  end astForDeconstruction
end AstForDeclarationsCreator
