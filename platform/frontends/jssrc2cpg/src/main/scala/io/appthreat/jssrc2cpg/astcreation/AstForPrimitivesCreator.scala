package io.appthreat.jssrc2cpg.astcreation

import io.appthreat.jssrc2cpg.parser.BabelNodeInfo
import io.appthreat.jssrc2cpg.parser.BabelAst.*
import io.appthreat.jssrc2cpg.passes.Defines
import io.appthreat.x2cpg.{Ast, ValidationMode}
import io.shiftleft.codepropertygraph.generated.{DispatchTypes, Operators}

trait AstForPrimitivesCreator(implicit withSchemaValidation: ValidationMode):
  this: AstCreator =>

  protected def astForIdentifier(ident: BabelNodeInfo, typeFullName: Option[String] = None): Ast =
    val name      = ident.json("name").str
    val identNode = identifierNode(ident, name)
    val tpe = typeFullName match
      case Some(Defines.Any) => typeFor(ident)
      case Some(otherType)   => otherType
      case None              => typeFor(ident)
    identNode.typeFullName = tpe
    scope.addVariableReference(name, identNode)
    Ast(identNode)

  protected def astForSuperKeyword(superKeyword: BabelNodeInfo): Ast =
      Ast(identifierNode(superKeyword, "super"))

  protected def astForImportKeyword(importKeyword: BabelNodeInfo): Ast =
      Ast(identifierNode(importKeyword, "import"))

  protected def astForNullLiteral(nullLiteral: BabelNodeInfo): Ast =
      Ast(literalNode(nullLiteral, nullLiteral.code, Option(Defines.Null)))

  protected def astForStringLiteral(stringLiteral: BabelNodeInfo): Ast =
    val code = s"\"${stringLiteral.json("value").str}\""
    Ast(literalNode(stringLiteral, code, Option(Defines.String)))

  protected def astForPrivateName(privateName: BabelNodeInfo): Ast =
      astForIdentifier(createBabelNodeInfo(privateName.json("id")))

  protected def astForSpreadOrRestElement(
    spreadElement: BabelNodeInfo,
    arg1Ast: Option[Ast] = None
  ): Ast =
    val ast = astForNodeWithFunctionReference(spreadElement.json("argument"))
    val callNode_ =
        callNode(
          spreadElement,
          spreadElement.code,
          "<operator>.spread",
          DispatchTypes.STATIC_DISPATCH
        )
    // The rest element of a pattern takes from its first argument into its second. It is told apart
    // from a spread in a literal, which takes from the second, by its method name.
    if spreadElement.node == RestElement then callNode_.methodFullName("<operator>.rest")
    callAst(callNode_, arg1Ast.toList :+ ast)

  protected def astForTemplateElement(templateElement: BabelNodeInfo): Ast =
      Ast(literalNode(
        templateElement,
        s"\"${templateElement.json("value")("raw").str}\"",
        Option(Defines.String)
      ))

  protected def astForRegExpLiteral(regExpLiteral: BabelNodeInfo): Ast =
      Ast(literalNode(regExpLiteral, regExpLiteral.code, Option(Defines.String)))

  protected def astForRegexLiteral(regexLiteral: BabelNodeInfo): Ast =
      Ast(literalNode(regexLiteral, regexLiteral.code, Option(Defines.String)))

  protected def astForNumberLiteral(numberLiteral: BabelNodeInfo): Ast =
      Ast(literalNode(numberLiteral, numberLiteral.code, Option(Defines.Number)))

  protected def astForNumericLiteral(numericLiteral: BabelNodeInfo): Ast =
      Ast(literalNode(numericLiteral, numericLiteral.code, Option(Defines.Number)))

  protected def astForDecimalLiteral(decimalLiteral: BabelNodeInfo): Ast =
      Ast(literalNode(decimalLiteral, decimalLiteral.code, Option(Defines.Number)))

  protected def astForBigIntLiteral(bigIntLiteral: BabelNodeInfo): Ast =
      Ast(literalNode(bigIntLiteral, bigIntLiteral.code, Option(Defines.Number)))

  protected def astForBooleanLiteral(booleanLiteral: BabelNodeInfo): Ast =
      Ast(literalNode(booleanLiteral, booleanLiteral.code, Option(Defines.Boolean)))

  protected def astForTemplateLiteral(templateLiteral: BabelNodeInfo): Ast =
    val expressions = templateLiteral.json("expressions").arr.toList
    val quasis      = templateLiteral.json("quasis").arr.toList.filterNot(_("tail").bool)
    val quasisTail  = templateLiteral.json("quasis").arr.toList.filter(_("tail").bool).head

    if expressions.isEmpty && quasis.isEmpty then
      astForTemplateElement(createBabelNodeInfo(quasisTail))
    else
      val callName = Operators.formatString
      val argsCodes = expressions.zip(quasis).flatMap { case (expression, quasi) =>
          List(s"\"${quasi("value")("raw").str}\"", code(expression))
      }
      val callCode =
          s"$callName${(argsCodes :+ s"\"${quasisTail("value")("raw").str}\"").mkString("(", ", ", ")")}"
      val templateCall =
          callNode(templateLiteral, callCode, callName, DispatchTypes.STATIC_DISPATCH)
      val argumentAsts = expressions.zip(quasis).flatMap { case (expression, quasi) =>
          List(
            astForNodeWithFunctionReference(quasi),
            astForNodeWithFunctionReference(expression)
          )
      }
      val argAsts = argumentAsts :+ astForNodeWithFunctionReference(quasisTail)
      callAst(templateCall, argAsts)
    end if
  end astForTemplateLiteral

  protected def astForImportExpression(importExpr: BabelNodeInfo): Ast =
    val sourceJson = importExpr.json("source")
    val sourceAst  = astForNodeWithFunctionReference(sourceJson)

    val args = if hasKey(importExpr.json, "options") && !importExpr.json("options").isNull then
      List(sourceAst, astForNodeWithFunctionReference(importExpr.json("options")))
    else
      List(sourceAst)

    // `import.source(...)` and `import.defer(...)` (source phase and deferred imports) are
    // ImportExpression nodes with a `phase`; the call keeps the name `import`.
    val callee   = safeStr(importExpr.json, "phase").map(p => s"import.$p").getOrElse("import")
    val callCode = s"$callee(${args.map(a => codeOf(a.nodes.head)).mkString(", ")})"
    val importCallNode = callNode(
      importExpr,
      callCode,
      "import",
      DispatchTypes.DYNAMIC_DISPATCH
    )

    callAst(importCallNode, args)
  end astForImportExpression

  protected def astForTSInstantiationExpression(instantiationExpr: BabelNodeInfo): Ast =
    val exprAst = astForNodeWithFunctionReference(instantiationExpr.json("expression"))
    // Babel 8 renames call-site type parameters to `typeArguments`
    // (Babel 7 used `typeParameters`).
    val typeArgsKey =
        if hasKey(instantiationExpr.json, "typeArguments") then Some("typeArguments")
        else if hasKey(instantiationExpr.json, "typeParameters") then Some("typeParameters")
        else None
    typeArgsKey.foreach { key =>
      val typeParams = instantiationExpr.json(key)
      if hasKey(typeParams, "params") then
        typeParams("params").arr.foreach { param =>
            typeFor(createBabelNodeInfo(param))
        }
    }
    exprAst
end AstForPrimitivesCreator
