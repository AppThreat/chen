package io.appthreat.jssrc2cpg.passes

import io.appthreat.x2cpg.Defines as XDefines
import io.appthreat.x2cpg.Defines.ConstructorMethodName
import io.appthreat.x2cpg.passes.frontend.*
import io.appthreat.x2cpg.passes.taggers.js.JsModules
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{Operators, PropertyNames}
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.language.operatorextension.OpNodes.{Assignment, FieldAccess}
import overflowdb.BatchedUpdate.DiffGraphBuilder

import java.util.concurrent.ConcurrentHashMap
import scala.collection.mutable

class JavaScriptTypeRecoveryPass(cpg: Cpg, config: XTypeRecoveryConfig = XTypeRecoveryConfig())
    extends XTypeRecoveryPass[File](cpg, config):
  private lazy val declarationPackageAliases: Map[String, String] =
      JavaScriptTypeRecovery.computeDeclarationPackageAliases(cpg)
  private val originalDeclarationTypes = new ConcurrentHashMap[Long, String]()

  override protected def generateRecoveryPass(state: XTypeRecoveryState): XTypeRecovery[File] =
      new JavaScriptTypeRecovery(cpg, state, declarationPackageAliases, originalDeclarationTypes)

private object JavaScriptTypeRecovery:

  private[passes] def isBareExternalPackage(entity: String): Boolean =
      entity.nonEmpty &&
          !entity.startsWith(".") &&
          !entity.startsWith("/") &&
          !entity.contains("::program") &&
          (!entity.contains(':') || (entity.startsWith("node:") && entity.indexOf(':', 5) == -1))

  private[passes] def externalPackageOf(entity: String): Option[String] =
      if entity.isEmpty || entity.startsWith(".") || entity.startsWith("/") ||
        entity.contains("::program")
      then None
      else if entity.startsWith("node:") then
        val secondColon = entity.indexOf(':', 5)
        Some(if secondColon == -1 then entity else entity.substring(0, secondColon))
      else
        val colon = entity.indexOf(':')
        val pkg   = if colon == -1 then entity else entity.substring(0, colon)
        Option.when(pkg.nonEmpty)(pkg)

  /** Maps declaration-only backing packages (such as `express-serve-static-core`, introduced by
    * `@types/express`) to the runtime package imported by the project (`express`) when calls on
    * that imported package unambiguously return types from the unimported declaration package.
    */
  def computeDeclarationPackageAliases(cpg: Cpg): Map[String, String] =
    val allImportedPackages = cpg.imports.importedEntity.flatMap(externalPackageOf).toSet
    if allImportedPackages.isEmpty then Map.empty
    else
      val candidates = mutable.HashMap.empty[String, mutable.Set[String]]
      cpg.file.foreach { cu =>
        val bindingToPkg = cu.method
            .flatMap(_._callViaContainsOut)
            .referencedImports
            .flatMap { imp =>
                for
                  entity <- imp.importedEntity
                  pkg    <- externalPackageOf(entity)
                  alias  <- imp.importedAs
                yield alias -> pkg
            }
            .toMap
        if bindingToPkg.nonEmpty then
          cu.ast.isCall
              .filterNot(c =>
                  c.name.startsWith("<operator>") || c.name == "require" || c.name == "import"
              )
              .foreach { c =>
                val invokedPkg = c.argumentOption(0) match
                  case Some(id: Identifier) if id.name != "this" => bindingToPkg.get(id.name)
                  case _                                         => bindingToPkg.get(c.name)
                invokedPkg.foreach { runtimePkg =>
                  val assignedTypes = c.inAssignment.target.collect { case id: Identifier =>
                      id.typeFullName +: id.refsTo.collectAll[Local].typeFullName.l
                  }.flatten.l
                  val observedTypes = (c.typeFullName +: assignedTypes)
                      .filter(t => t.nonEmpty && t != Defines.Any)
                  observedTypes.foreach { tpe =>
                    val colon = tpe.indexOf(':')
                    if colon > 0 && !tpe.startsWith("node:") && !tpe.contains("::program") then
                      val declPkg = tpe.substring(0, colon)
                      if declPkg.nonEmpty && declPkg != runtimePkg &&
                        !allImportedPackages.contains(declPkg) &&
                        !declPkg.startsWith("__") &&
                        !declPkg.startsWith(".") &&
                        !declPkg.startsWith("/") &&
                        !JsModules.isNodeBuiltin(declPkg)
                      then
                        candidates.getOrElseUpdate(declPkg, mutable.Set.empty) += runtimePkg
                  }
                }
              }
        end if
      }
      candidates.collect {
          case (declPkg, runtimePkgs) if runtimePkgs.size == 1 =>
              declPkg -> runtimePkgs.head
      }.toMap
    end if
  end computeDeclarationPackageAliases
end JavaScriptTypeRecovery

private class JavaScriptTypeRecovery(
  cpg: Cpg,
  state: XTypeRecoveryState,
  declarationPackageAliases: Map[String, String],
  originalDeclarationTypes: ConcurrentHashMap[Long, String]
) extends XTypeRecovery[File](cpg, state):

  override def compilationUnit: Iterator[File] = cpg.file.iterator

  /** TYPE_DECL full names grouped by their (short) name, computed once per recovery iteration and
    * shared by all per-file tasks. This replaces a `cpg.typeDecl.nameExact(...)` whole-graph scan
    * that was previously performed once per symbol during symbol-table prepopulation - the dominant
    * cost of JS type recovery on large projects.
    */
  private lazy val typeDeclFullNamesByName: Map[String, Set[String]] =
    val acc = mutable.HashMap.empty[String, mutable.LinkedHashSet[String]]
    cpg.typeDecl.foreach { td =>
        acc.getOrElseUpdate(td.name, mutable.LinkedHashSet.empty) += td.fullName
    }
    acc.view.mapValues(_.toSet).toMap

  override def generateRecoveryForCompilationUnitTask(
    unit: File,
    builder: DiffGraphBuilder
  ): RecoverForXCompilationUnit[File] =
    val newConfig = state.config.copy(enabledDummyTypes =
        state.isFinalIteration && state.config.enabledDummyTypes
    )
    new RecoverForJavaScriptFile(
      cpg,
      unit,
      builder,
      state.copy(config = newConfig),
      typeDeclFullNamesByName,
      declarationPackageAliases,
      originalDeclarationTypes
    )
end JavaScriptTypeRecovery

private class RecoverForJavaScriptFile(
  cpg: Cpg,
  cu: File,
  builder: DiffGraphBuilder,
  state: XTypeRecoveryState,
  typeDeclFullNamesByName: Map[String, Set[String]],
  declarationPackageAliases: Map[String, String],
  originalDeclarationTypes: ConcurrentHashMap[Long, String]
) extends RecoverForXCompilationUnit[File](cpg, cu, builder, state):

  private lazy val exportedIdentifiers = cu.method
      .nameExact(":program")
      .flatMap(_._callViaContainsOut)
      .nameExact(Operators.assignment)
      .filter(_.code.startsWith("exports.*"))
      .argument
      .isIdentifier
      .name
      .toSet
  override protected val pathSep = ':'

  /** The methods of the file that declare a parameter of each name. */
  private lazy val parameterMethods: Map[String, Set[String]] =
      cu.ast.isParameter.flatMap(p => enclosingMethod(p).map(p.name -> _)).toSeq
          .groupBy(_._1).map { case (name, ps) => name -> ps.map(_._2).toSet }

  private def enclosingMethod(node: AstNode): Option[String] =
      Iterator.single(node).inAst.isMethod.headOption.map(_.fullName)

  /** The method that declares the parameter `node` is, or refers to, when the file has a parameter
    * of that name in more than one method.
    *
    * The symbol table is keyed by name for the whole file, so the parameter `doc: Node` of one
    * method and the variable `doc` of another were one entry, and a call on the variable was
    * resolved by the parameter type (`doc.querySelectorAll` on a DOM document became a call of
    * `prosemirror-model:Node`). A parameter and the identifiers that refer to it are keyed with
    * their method. The names the frontend invents (`this`, `_tmp_0`, `param1_0`) are the same in
    * every method on purpose, and are not scoped.
    */
  private def parameterScope(node: AstNode): Option[String] =
    val name = node match
      case p: MethodParameterIn => p.name
      case i: Identifier        => i.name
      case _                    => ""
    val synthetic = name == "this" || name.startsWith("_") || name.matches("param\\d+_\\d+")
    if name.isEmpty || synthetic || !parameterMethods.get(name).exists(_.sizeIs > 1) then None
    else
      node match
        case p: MethodParameterIn => enclosingMethod(p)
        case i: Identifier =>
            i.refsTo.headOption.collect { case p: MethodParameterIn => p }.flatMap(enclosingMethod)
        case _ => None

  override protected def localKeyOf(node: AstNode): Option[LocalKey] = node match
    case i: Identifier =>
        parameterScope(i).fold(super.localKeyOf(node))(m => Some(LocalVar(s"${i.name}@$m")))
    case p: MethodParameterIn =>
        parameterScope(p).fold(super.localKeyOf(node))(m => Some(LocalVar(s"${p.name}@$m")))
    case _ => super.localKeyOf(node)

  /** The frontend gives the access of a field the checker's type string (`Box<User>`), which is no
    * type declaration of the graph: a call on it is resolved through the field, as when the access
    * has no type, unless the type is one the graph declares.
    */
  override protected def callTypeIsReceiverType(receiver: Call): Boolean =
      !receiver.name.startsWith("<operator>.") ||
          cpg.typeDecl.fullNameExact(receiver.typeFullName).nonEmpty

  /** The frontend types an operator call (`await x`, `a.b`, `a + b`) with the checker's type, which
    * is the type of its value and no entry for the symbol table: it would store the operator's name
    * as a type hint of the call.
    */
  override protected def hasTypes(node: AstNode): Boolean = node match
    case c: Call if c.name.startsWith("<operator>.") && c.methodFullName.startsWith("<operator>") =>
        false
    case _ => super.hasTypes(node)

  /** A heuristic method to determine if a call is a constructor or not.
    */
  override protected def isConstructor(c: Call): Boolean =
      c.name.endsWith("factory") && c.inCall.astParent.headOption.exists(_.isInstanceOf[Block])

  override protected def isConstructor(name: String): Boolean =
      !name.isBlank && (name.charAt(0).isUpper || name.endsWith("factory"))

  private val setTypesCalled = mutable.HashSet.empty[Long]

  /** Direct CommonJS module bindings (`const express = require("express")`), excluding destructured
    * requires (`const { Router } = require("express")`) and property accesses.
    */
  private lazy val directCjsRequireInfo: (Map[String, String], Map[Long, String]) =
    val byAlias = mutable.HashMap.empty[String, String]
    val byLocal = mutable.HashMap.empty[Long, String]
    importNodes.foreach { imp =>
        if imp.call.nameExact("require").nonEmpty then
          for
            entity <- imp.importedEntity if JavaScriptTypeRecovery.isBareExternalPackage(entity)
            alias  <- imp.importedAs
            lhs    <- imp.call.inAssignment.target.isIdentifier.headOption if lhs.name == alias
          do
            byAlias.put(alias, entity)
            lhs.refsTo.collectAll[Local].foreach(l => byLocal.put(l.id(), entity))
    }
    (byAlias.toMap, byLocal.toMap)

  private def directCjsRequires: Map[String, String]    = directCjsRequireInfo._1
  private def directCjsRequireLocals: Map[Long, String] = directCjsRequireInfo._2

  private def directRequirePackageOf(node: AstNode): Option[String] = node match
    case l: Local => directCjsRequireLocals.get(l.id())
    case i: Identifier =>
        i.refsTo.collectAll[Local].headOption.flatMap(l => directCjsRequireLocals.get(l.id()))
    case _ => None

  private def remapDeclarationType(tpe: String): Option[(String, String)] =
      if declarationPackageAliases.isEmpty then None
      else
        val colon = tpe.indexOf(':')
        if colon <= 0 || tpe.startsWith("node:") || tpe.contains("::program") then None
        else
          declarationPackageAliases.get(tpe.substring(0, colon)).map { runtimePkg =>
              (s"$runtimePkg${tpe.substring(colon)}", tpe)
          }

  override protected def visitImport(i: Import): Unit =
    val isDirectExternalRequire = (for
      entity <- i.importedEntity
      alias  <- i.importedAs
      if directCjsRequires.get(alias).contains(entity)
    yield ()).isDefined
    for
      resolvedImport <- i.call.tag
      alias          <- i.importedAs
    do
      import io.appthreat.x2cpg.passes.frontend.ImportsPass.*
      ResolvedImport.tagToResolvedImport(resolvedImport).foreach {
          case UnknownMethod(fullName, a, receiver, _)
              if isDirectExternalRequire && i.importedEntity.contains(fullName) =>
              symbolTable.append(CallAlias(a, receiver), s"$fullName${pathSep}default")
          case UnknownMethod(fullName, a, receiver, _) =>
              symbolTable.append(CallAlias(a, receiver), fullName)
          case UnknownTypeDecl(fullName, _) =>
              symbolTable.append(LocalVar(alias), fullName)
          case ResolvedMethod(fullName, a, receiver, _) =>
              symbolTable.append(CallAlias(a, receiver), fullName)
          case ResolvedTypeDecl(fullName, _) =>
              symbolTable.append(LocalVar(alias), fullName)
          case ResolvedMember(basePath, memberName, _) =>
              val matchingIdentifiers = cpg.method.fullNameExact(basePath).local
              val matchingMembers     = cpg.typeDecl.fullNameExact(basePath).member
              val memberTypes = (matchingMembers ++ matchingIdentifiers)
                  .nameExact(memberName)
                  .getKnownTypes
              symbolTable.append(LocalVar(alias), memberTypes)
          case UnknownImport(path, _) =>
              symbolTable.append(CallAlias(alias), path)
              symbolTable.append(LocalVar(alias), path)
      }
    end for
  end visitImport

  override protected def prepopulateSymbolTableEntry(x: AstNode): Unit = x match
    case x @ (_: Identifier | _: Local) if directRequirePackageOf(x).isDefined =>
        val pkg = directRequirePackageOf(x).get
        symbolTable.put(x, Set(pkg))
        if x.property(PropertyNames.TYPE_FULL_NAME, Defines.Any) != pkg then
          builder.setNodeProperty(x, PropertyNames.TYPE_FULL_NAME, pkg)
    case x @ (_: Identifier | _: Local | _: MethodParameterIn)
        if x.property(PropertyNames.TYPE_FULL_NAME, Defines.Any) != Defines.Any =>
        val rawTypeFullName = x.property(PropertyNames.TYPE_FULL_NAME, Defines.Any)
        val typeFullName = remapDeclarationType(rawTypeFullName) match
          case Some((remapped, origDecl)) =>
              originalDeclarationTypes.putIfAbsent(x.id(), origDecl)
              builder.setNodeProperty(x, PropertyNames.TYPE_FULL_NAME, remapped)
              remapped
          case None => rawTypeFullName
        // `Box<User>`, a type the checker named, is the class `Box`: imported, or declared here
        val baseName             = typeFullName.takeWhile(_ != '<')
        val typeHints            = symbolTable.get(LocalVar(baseName)) - typeFullName
        lazy val cpgTypeFullName = typeDeclFullNamesByName.getOrElse(baseName, Set.empty)
        val remappedKnown = x.getKnownTypes.map { t =>
            remapDeclarationType(t) match
              case Some((remapped, origDecl)) =>
                  originalDeclarationTypes.putIfAbsent(x.id(), origDecl)
                  remapped
              case None => t
        }
        val resolvedTypeHints =
            if typeHints.nonEmpty then symbolTable.put(x, typeHints)
            else if cpgTypeFullName.nonEmpty then symbolTable.put(x, cpgTypeFullName)
            else symbolTable.put(x, remappedKnown)
        if !resolvedTypeHints.contains(typeFullName) && resolvedTypeHints.sizeIs == 1 then
          builder.setNodeProperty(x, PropertyNames.TYPE_FULL_NAME, resolvedTypeHints.head)
    case x @ (_: Identifier | _: Local | _: MethodParameterIn) =>
        val remappedKnown = x.getKnownTypes.map { t =>
            remapDeclarationType(t) match
              case Some((remapped, origDecl)) =>
                  originalDeclarationTypes.putIfAbsent(x.id(), origDecl)
                  remapped
              case None => t
        }
        symbolTable.put(x, remappedKnown)
    case x: Call =>
        remapDeclarationType(x.typeFullName).foreach { case (remapped, _) =>
            builder.setNodeProperty(x, PropertyNames.TYPE_FULL_NAME, remapped)
        }
        symbolTable.put(x, (x.methodFullName +: x.dynamicTypeHintFullName).toSet)
    case _ =>

  override protected def prepopulateSymbolTable(): Unit =
    super.prepopulateSymbolTable()
    if declarationPackageAliases.nonEmpty then
      cu.ast.isCall.foreach { c =>
          remapDeclarationType(c.typeFullName).foreach { case (remapped, _) =>
              builder.setNodeProperty(c, PropertyNames.TYPE_FULL_NAME, remapped)
          }
      }
    cu.ast.isMethod.foreach(f =>
        symbolTable.put(CallAlias(f.name, Option("this")), Set(f.fullName))
    )
    (cu.ast.isParameter.whereNot(_.nameExact("this")) ++ cu.ast.isMethod.methodReturn).filter(
      hasTypes
    ).foreach { p =>
      val resolvedHints = p.getKnownTypes
          .map(t => remapDeclarationType(t).map(_._1).getOrElse(t))
          .map { t =>
              t.split("\\.").headOption match
                case Some(base) if symbolTable.contains(LocalVar(base)) =>
                    (
                      t,
                      symbolTable.get(LocalVar(base)).map(x => s"$x${t.stripPrefix(base)}")
                    )
                case _ => (t, Set(t))
          }
          .flatMap {
              case (t, ts) if Set(t) == ts => Set(t)
              // the dots of a member path become separators; a file's extension before
              // `::program` stays (`src/model.ts::program:User`, not `src/model:ts::program:User`)
              case (_, ts) =>
                  ts.map(_.replaceAll("\\.(?![A-Za-z]+::program)", pathSep.toString))
          }
      p match
        case _: MethodParameterIn => symbolTable.put(p, resolvedHints)
        case _: MethodReturn if resolvedHints.sizeIs == 1 =>
            builder.setNodeProperty(p, PropertyNames.TYPE_FULL_NAME, resolvedHints.head)
        case _: MethodReturn =>
            builder.setNodeProperty(p, PropertyNames.TYPE_FULL_NAME, Defines.Any)
            builder.setNodeProperty(
              p,
              PropertyNames.DYNAMIC_TYPE_HINT_FULL_NAME,
              resolvedHints
            )
        case _ =>
    }
  end prepopulateSymbolTable

  override protected def isField(i: Identifier): Boolean =
      state.isFieldCache.getOrElseUpdate(
        i.id(),
        exportedIdentifiers.contains(i.name) || super.isField(i)
      )

  override protected def visitIdentifierAssignedToConstructor(
    i: Identifier,
    c: Call
  ): Set[String] =
    val constructorPaths = if c.methodFullName.endsWith(".alloc") then
      val newOp       = c.inAssignment.astSiblings.isCall.nameExact("<operator>.new").headOption
      val newChildren = newOp.astChildren.l
      val possibleImportIdentifier = newChildren.isIdentifier.headOption match
        case Some(i) if GlobalBuiltins.builtins.contains(i.name) => Set(s"__ecma.${i.name}")
        case Some(i) =>
            val typs = symbolTable.get(CallAlias(i.name, Option("this")))
            if typs.nonEmpty then newOp.foreach(symbolTable.put(_, typs))
            symbolTable.get(i)
        case None => Set.empty[String]
      lazy val possibleConstructorPointer =
          newChildren.astChildren.isFieldIdentifier.map(f =>
              CallAlias(f.canonicalName, Some("this"))
          ).headOption match
            case Some(fi) => symbolTable.get(fi)
            case None     => Set.empty[String]

      if possibleImportIdentifier.nonEmpty then possibleImportIdentifier
      else if possibleConstructorPointer.nonEmpty then possibleConstructorPointer
      else Set.empty[String]
    else (symbolTable.get(c) + c.methodFullName).map(t => t.stripSuffix(".factory"))
    associateTypes(i, constructorPaths)
  end visitIdentifierAssignedToConstructor

  override protected def visitIdentifierAssignedToOperator(
    i: Identifier,
    c: Call,
    operation: String
  ): Set[String] =
      operation match
        case "<operator>.new" =>
            c.astChildren.l match
              case ::(fa: Call, ::(i: Identifier, _)) if fa.name == Operators.fieldAccess =>
                  symbolTable.append(
                    c,
                    visitIdentifierAssignedToFieldLoad(i, new FieldAccess(fa)).map(t =>
                        s"$t$pathSep$ConstructorMethodName"
                    )
                  )
              case _ => Set.empty
        case _ => super.visitIdentifierAssignedToOperator(i, c, operation)

  override protected def associateInterproceduralTypes(
    i: Identifier,
    fieldFullName: String,
    fieldName: String,
    globalTypes: Set[String],
    baseTypes: Set[String]
  ): Set[String] =
      if symbolTable.contains(LocalVar(fieldName)) then
        val fieldTypes = symbolTable.get(LocalVar(fieldName))
        symbolTable.append(i, fieldTypes)
      else if symbolTable.contains(CallAlias(fieldName, Option("this"))) then
        symbolTable.get(CallAlias(fieldName, Option("this")))
      else
        super.associateInterproceduralTypes(
          i: Identifier,
          fieldFullName: String,
          fieldName: String,
          globalTypes: Set[String],
          baseTypes: Set[String]
        )

  override protected def visitIdentifierAssignedToCall(i: Identifier, c: Call): Set[String] =
      // Instead of returning empty, this must visit and identify the default export
      if c.name == "require" || c.name == "import" then Set.empty
      else super.visitIdentifierAssignedToCall(i, c)

  override protected def visitIdentifierAssignedToMethodRef(
    i: Identifier,
    m: MethodRef,
    rec: Option[String] = None
  ): Set[String] =
      super.visitIdentifierAssignedToMethodRef(i, m, Option("this"))

  /** Field writes, which is also how class fields are lowered (`x = v` is `this.x = v`):
    *   - `this.x = class X {}` stores the class under the field, as a field assigned a function
    *     reference already is;
    *   - `this.x = f(...)` stores what the call returns, as an identifier assigned the call does.
    *     The base visit stores the callee's own types, so `http = inject(HttpClient)` typed the
    *     field as the function `inject` and `this.http.get()` as `@angular/core:inject:get`.
    */
  override protected def visitAssignments(a: Assignment): Set[String] =
      a.argumentOut.l match
        // the temporary that holds the receiver of a member call (`(_tmp = this.f).g()`), when the
        // frontend typed it from the checker (see `TypeHelper.receiverType`), keeps that type: the
        // field's name is no key of its own, and what the symbol table has under it may be a local
        // of the same name or another class's field (`this.userService.currentUser` beside
        // `this.currentUser`)
        case List(i: Identifier, _) if isTypedReceiverTemporary(a, i) => symbolTable.get(i)
        case List(c: Call, t: TypeRef) if c.name == Operators.fieldAccess =>
            assignTypesToCall(c, Set(t.typeFullName))
        case List(c: Call, v: Call)
            if c.name == Operators.fieldAccess && !v.name.startsWith("<operator>") =>
            // a return nothing is known about is no type: the field keeps the type it has (the
            // declared one, with TypeScript types), as a field written nowhere else does
            assignTypesToCall(
              c,
              returnTypesOf(v).filterNot(_.endsWith(XTypeRecovery.DummyReturnType))
            )
        case _ => super.visitAssignments(a)

  private def isTypedReceiverTemporary(a: Assignment, i: Identifier): Boolean =
      i.name.startsWith("_tmp") && i.typeFullName != Defines.Any && symbolTable.contains(i) &&
          (a.astParent match
            case fa: Call => fa.name == Operators.fieldAccess && a.argumentIndex == 1
            case _        => false
          )

  /** The classes whose member a field access names. `this.f` is a field of the class the method
    * belongs to (or of an ancestor that declares it), not of every class with a member called `f`:
    * with field initialisers lowered as `this.f = v`, `@Output() delete = new EventEmitter()` in
    * one component typed the `delete` method of every other class.
    */
  override protected def getFieldParents(fa: FieldAccess): Set[String] =
    val byName = super.getFieldParents(fa)
    fa.argumentOption(1) match
      // the frontend gives `this` the class it belongs to as its type hint, which becomes its type
      // once the first iteration has set types from hints
      case Some(base: Identifier) if base.name == "this" =>
          (base.typeFullName +: base.dynamicTypeHintFullName)
              .filterNot(t => t == Defines.Any || t == "this")
              .flatMap(t => cpg.typeDecl.fullNameExact(t).l) match
            case td +: _ =>
                val ancestors = td.inheritsFromTypeFullName.map(_.split("[:.]").last).toSet
                byName.filter(t =>
                    t == td.fullName || ancestors.contains(t.split("[:.]").last)
                )
            case _ => byName
      case _ => byName

  /** The types a call returns, by the rules `visitIdentifierAssignedToCall` applies to a local. */
  private def returnTypesOf(c: Call): Set[String] =
      if symbolTable.contains(c) then methodReturnValues(symbolTable.get(c).toSeq)
      else if c.argument.argumentIndex(0).headOption.exists(symbolTable.contains) then
        setCallMethodFullNameFromBase(c)
        if symbolTable.contains(c) then methodReturnValues(symbolTable.get(c).toSeq)
        else Set(s"${c.name}$pathSep${XTypeRecovery.DummyReturnType}")
      else Set(s"${c.name}$pathSep${XTypeRecovery.DummyReturnType}")

  override protected def visitIdentifierAssignedToTypeRef(
    i: Identifier,
    t: TypeRef,
    rec: Option[String] = None
  ): Set[String] =
      super.visitIdentifierAssignedToTypeRef(i, t, Option("this"))

  override protected def setTypes(n: StoredNode, types: Seq[String]): Unit =
    setTypesCalled += n.id()
    val origDecl =
        if state.isFinalIteration then Option(originalDeclarationTypes.get(n.id()))
        else None
    origDecl match
      case Some(declType) =>
          val cleaned = types.filterNot(_ == declType)
          val primary = cleaned
              .find(t => !XTypeRecovery.isDummyType(t) && t != Defines.Any)
              .orElse(cleaned.headOption)
          primary match
            case Some(p) =>
                val hints = (cleaned.filterNot(_ == p) :+ declType).distinct
                builder.setNodeProperty(n, PropertyNames.TYPE_FULL_NAME, p)
                builder.setNodeProperty(n, PropertyNames.DYNAMIC_TYPE_HINT_FULL_NAME, hints)
            case None => super.setTypes(n, types)
      case None => super.setTypes(n, types)

  override protected def postSetTypeInformation(): Unit =
    // often there are "this" identifiers with type hints but this can be set to a type hint if they meet the criteria
    cu.method
        .flatMap(_._identifierViaContainsOut)
        .nameExact("this")
        .where(_.typeFullNameExact(Defines.Any))
        .filterNot(_.dynamicTypeHintFullName.isEmpty)
        .foreach(setTypeFromTypeHints)
    if state.isFinalIteration && !originalDeclarationTypes.isEmpty then
      (cu.ast.isLocal ++ cu.ast.isIdentifier ++ cu.ast.isParameter).foreach { n =>
          if !setTypesCalled.contains(n.id()) then
            Option(originalDeclarationTypes.get(n.id())).foreach { origDecl =>
              val existing = n.property(PropertyNames.DYNAMIC_TYPE_HINT_FULL_NAME, Seq.empty)
              if !existing.contains(origDecl) then
                builder.setNodeProperty(
                  n,
                  PropertyNames.DYNAMIC_TYPE_HINT_FULL_NAME,
                  (existing :+ origDecl).distinct
                )
            }
      }
  end postSetTypeInformation

  protected override def storeIdentifierTypeInfo(i: Identifier, types: Seq[String]): Unit =
      super.storeIdentifierTypeInfo(
        i,
        types.map(_.stripSuffix(s"$pathSep${XDefines.ConstructorMethodName}"))
      )

  protected override def storeLocalTypeInfo(i: Local, types: Seq[String]): Unit =
      super.storeLocalTypeInfo(
        i,
        types.map(_.stripSuffix(s"$pathSep${XDefines.ConstructorMethodName}"))
      )
end RecoverForJavaScriptFile
