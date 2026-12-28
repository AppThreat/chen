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
  private val typeNames                = new ProjectTypeNames(cpg)

  override protected def generateRecoveryPass(state: XTypeRecoveryState): XTypeRecovery[File] =
      new JavaScriptTypeRecovery(
        cpg,
        state,
        declarationPackageAliases,
        originalDeclarationTypes,
        typeNames
      )

private object JavaScriptTypeRecovery:

  /** The npm package an imported entity (`express`, `express:Router`, `lodash/fp`, `node:fs`)
    * belongs to, by [[JsModules.packageOf]]; None for relative paths, path aliases (`#lib/db`,
    * `~/db`, `$lib/x`, `@/x`) and the framework pseudo-packages `packageOf` reports for them.
    */
  private[passes] def externalPackageOf(entity: String): Option[String] =
      if entity.contains("::program") then None
      else
        val module =
            if entity.startsWith("node:") then "node:" + entity.drop(5).takeWhile(_ != ':')
            else entity.takeWhile(_ != ':')
        JsModules.packageOf(module).filterNot(p => p.startsWith("#") || p.startsWith("$"))

  /** True when `entity` names a package itself (`express`, `@scope/pkg`, `node:fs`), not one of its
    * members (`express:Router`) or subpaths (`lodash/fp`).
    */
  private[passes] def isBareExternalPackage(entity: String): Boolean =
      externalPackageOf(entity).contains(entity.stripPrefix("node:"))

  /** Maps declaration-only backing packages (such as `express-serve-static-core`, introduced by
    * `@types/express`) to the runtime package imported by the project (`express`) when calls on
    * that imported package unambiguously return types from the unimported declaration package.
    */
  def computeDeclarationPackageAliases(cpg: Cpg): Map[String, String] =
    val allImportedPackages = cpg.imports.importedEntity.flatMap(externalPackageOf).toSet
    // a subpath the project imports (`@angular/material/dialog`) declares no types on behalf of
    // another package
    val importedModules = cpg.imports.importedEntity.map(ImportSpecifiers.modulePathOf).toSet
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
                // `app.get()` names its receiver as argument 0; a plain `express()` has a
                // synthetic `this` there and the binding as its receiver. A member call on any
                // other expression (`res.status(200).send()`) is not a call on the binding.
                val invokedPkg = c.argumentOption(0) match
                  case Some(id: Identifier) if id.name != "this" => bindingToPkg.get(id.name)
                  case _ =>
                      c._receiverOut.collectFirst { case id: Identifier => id.name }
                          .flatMap(bindingToPkg.get)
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
                        !importedModules.contains(declPkg) &&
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
  originalDeclarationTypes: ConcurrentHashMap[Long, String],
  typeNames: ProjectTypeNames
) extends XTypeRecovery[File](cpg, state):

  override def compilationUnit: Iterator[File] = cpg.file.iterator

  /** The classes and interfaces of the graph: the types that have a constructor. */
  private lazy val typesWithConstructor: Set[String] =
    val suffix = s":${ConstructorMethodName}"
    cpg.method.fullName(s".*$suffix").fullName.map(_.stripSuffix(suffix)).toSet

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
      typesWithConstructor,
      declarationPackageAliases,
      originalDeclarationTypes,
      typeNames
    )
end JavaScriptTypeRecovery

private class RecoverForJavaScriptFile(
  cpg: Cpg,
  cu: File,
  builder: DiffGraphBuilder,
  state: XTypeRecoveryState,
  typeDeclFullNamesByName: Map[String, Set[String]],
  typesWithConstructor: Set[String],
  declarationPackageAliases: Map[String, String],
  originalDeclarationTypes: ConcurrentHashMap[Long, String],
  typeNames: ProjectTypeNames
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

  /** The class or interface `this` is the instance of in a node, where there is one: the one that
    * declares the method the node is in, or the method its closure is written in. The symbol table
    * is keyed by name for the whole file, so the `this` of a class's or an interface's constructor
    * was also the `this` of the module, and a plain call `next()` became a call of that type.
    */
  private def thisScope(node: AstNode): Option[String] =
      enclosingMethod(node).filterNot(_ => isReceiverOfPlainCall(node)).flatMap(method =>
          Iterator.iterate(method)(name => name.substring(0, math.max(name.lastIndexOf(':'), 0)))
              .takeWhile(_.nonEmpty)
              .find(typesWithConstructor.contains)
      )

  /** `f()` has a `this` of its own among its arguments, which is not the instance: the call is on
    * nothing, also where it is written in a method of a class.
    */
  private def isReceiverOfPlainCall(node: AstNode): Boolean = node match
    case i: Identifier if i.argumentIndex == 0 =>
        i.inCall.headOption.exists(call =>
            call.name != "super" && !call._receiverOut.exists(_.isInstanceOf[Call])
        )
    case _ => false

  private def thisKey(node: AstNode): Option[LocalKey] =
      Some(LocalVar(thisScope(node).fold("this")(t => s"this@$t")))

  override protected def localKeyOf(node: AstNode): Option[LocalKey] = node match
    case i: Identifier if i.name == "this"        => thisKey(i)
    case p: MethodParameterIn if p.name == "this" => thisKey(p)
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
    * requires (`const { Router } = require("express")`) and property accesses: the ids of their
    * import nodes, and the package of each local that is assigned only that require, so a binding
    * reassigned later (`e = require("./mock")`) keeps the types the checker gave it.
    */
  private lazy val directRequires: (Set[Long], Map[Long, String]) =
    val imports = mutable.HashSet.empty[Long]
    val locals  = mutable.HashMap.empty[Long, String]
    importNodes.foreach { imp =>
        if imp.call.nameExact("require").nonEmpty then
          for
            entity <- imp.importedEntity if JavaScriptTypeRecovery.isBareExternalPackage(entity)
            alias  <- imp.importedAs
            lhs    <- imp.call.inAssignment.target.isIdentifier.headOption if lhs.name == alias
          do
            imports += imp.id()
            lhs.refsTo.collectAll[Local].foreach { local =>
              val assignedTimes = local.referencingIdentifiers.count(id =>
                  id.inAssignment.target.isIdentifier.exists(_ == id)
              )
              if assignedTimes == 1 then locals.put(local.id(), entity)
            }
    }
    (imports.toSet, locals.toMap)

  private def directRequireImports: Set[Long]        = directRequires._1
  private def directRequireLocals: Map[Long, String] = directRequires._2

  private def directRequirePackageOf(node: AstNode): Option[String] =
      if directRequireLocals.isEmpty then None
      else
        node match
          case l: Local => directRequireLocals.get(l.id())
          case i: Identifier =>
              i.refsTo.collectAll[Local].headOption.flatMap(l => directRequireLocals.get(l.id()))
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

  /** A name bound to something a project module passes on from a package (`export { LRUCache as Lru
    * } from 'lru-cache'`, `export type Cache = LRUCache<K, V>`) is that package's name, not the
    * project module's.
    */
  override protected def visitImport(i: Import): Unit =
    val passedOn =
        for
          alias <- i.importedAs
          named <- typeNames.packageTypeOf(cu.name, alias) if !i.importedEntity.contains(named)
        yield alias -> named
    passedOn match
      case Some((alias, named)) =>
          symbolTable.append(LocalVar(alias), named)
          symbolTable.append(CallAlias(alias, Option("this")), named)
      case None => super.visitImport(i)

  /** What the methods return, one name per type: an instance is named by its class, not by the
    * constructor, and a bare name beside its qualified form (`Store` and `lib.ts::program:Store`)
    * says nothing more.
    */
  override protected def methodReturnValues(methodFullNames: Seq[String]): Set[String] =
    val values = super.methodReturnValues(methodFullNames)
        .map(_.stripSuffix(s"$pathSep$ConstructorMethodName"))
    val qualified = values.filter(_.contains(pathSep)).map(_.split(pathSep).last)
    values.filterNot(qualified.contains)

  /** A member declared with a type of a package keeps it: what is assigned to it (a mock, `new
    * UntypedFormControl()` typed as its constructor) says less than the declaration.
    */
  override protected def persistMemberWithTypeDecl(
    typeFullName: String,
    memberName: String,
    types: Set[String]
  ): Unit =
    val typedByPackage = typeDeclIterator(typeFullName).member.nameExact(memberName).headOption
        .map(_.typeFullName)
        .exists(t =>
            t.contains(':') && !XTypeRecovery.isDummyType(t) &&
                JavaScriptTypeRecovery.externalPackageOf(t).isDefined
        )
    if !typedByPackage then super.persistMemberWithTypeDecl(typeFullName, memberName, types)

  /** The default export of a directly required package is what calling the binding invokes, so
    * `express()` resolves to `express:default` rather than to the package itself.
    */
  override protected def visitResolvedImport(
    i: Import,
    alias: String,
    resolved: ImportsPass.ResolvedImport
  ): Unit = resolved match
    case ImportsPass.UnknownMethod(fullName, callAlias, receiver, _)
        if directRequireImports.contains(i.id()) && i.importedEntity.contains(fullName) =>
        symbolTable.append(CallAlias(callAlias, receiver), s"$fullName${pathSep}default")
    case _ => super.visitResolvedImport(i, alias, resolved)

  /** `x`'s known types with declaration-package types remapped to their runtime package; the first
    * original type is remembered for the type hints.
    */
  private def remappedKnownTypes(x: AstNode): Set[String] =
      x.getKnownTypes.map { t =>
          remapDeclarationType(t) match
            case Some((remapped, origDecl)) =>
                originalDeclarationTypes.putIfAbsent(x.id(), origDecl)
                remapped
            case None => t
      }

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
        val resolvedTypeHints =
            if typeHints.nonEmpty then symbolTable.put(x, typeHints)
            else if cpgTypeFullName.nonEmpty then symbolTable.put(x, cpgTypeFullName)
            else symbolTable.put(x, remappedKnownTypes(x))
        if !resolvedTypeHints.contains(typeFullName) && resolvedTypeHints.sizeIs == 1 then
          builder.setNodeProperty(x, PropertyNames.TYPE_FULL_NAME, resolvedTypeHints.head)
    case x @ (_: Identifier | _: Local | _: MethodParameterIn) =>
        symbolTable.put(x, remappedKnownTypes(x))
    case x: Call =>
        // the call's own type is remapped for every call in prepopulateSymbolTable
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
        case Some(i)                                             =>
            // the instance of an imported class has the class's name, whatever the checker
            // called the type of the constructor value (`UntypedFormControlCtor`)
            val imported = typeNames.packageTypeOf(cu.name, i.name).toSet
            val typs =
                if imported.nonEmpty then imported
                else symbolTable.get(CallAlias(i.name, Option("this")))
            if typs.nonEmpty then newOp.foreach(symbolTable.put(_, typs))
            if imported.nonEmpty then imported else symbolTable.get(i)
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
          // The graph has the runtime package's names only once the iteration that renamed them
          // ends, so in a first and only iteration `types` still hold the declared names. Written
          // back as they are, they would undo the rename; they stay as hints.
          val declared = types.filter(remapDeclarationType(_).isDefined)
          val cleaned = types.map(t => remapDeclarationType(t).fold(t)(_._1)).distinct
              .filterNot(_ == declType)
          val primary = cleaned
              .find(t => !XTypeRecovery.isDummyType(t) && t != Defines.Any)
              .orElse(cleaned.headOption)
          primary match
            case Some(p) =>
                val hints = (cleaned.filterNot(_ == p) ++ declared :+ declType).distinct
                builder.setNodeProperty(n, PropertyNames.TYPE_FULL_NAME, p)
                builder.setNodeProperty(n, PropertyNames.DYNAMIC_TYPE_HINT_FULL_NAME, hints)
            case None => super.setTypes(n, types)
      case None => super.setTypes(n, types)
  end setTypes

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
